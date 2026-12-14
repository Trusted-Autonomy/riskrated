"""Static mapping: which source symbols can a test reach, and how do we know (no execution).

Per test the engine starts from the test function, the fixtures it explicitly requests (autouse
fixtures apply to every test and say nothing about this one, so they are not followed) and the
module-level statements of the test file, then follows calls into helper code that lives outside
the source roots (up to `HELPER_DEPTH`). Every call/request/reference/patch that lands on a
source symbol becomes a `Link` with its kind and strength (see `model.py`). The links are then
extended through the source call graph (`TRANSITIVE_DEPTH`) as `transitive-call`, a may-call
over-approximation that is weak by construction.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from riskrated.mapping.model import STRENGTH_RANK, Link, Symbol, strength_at_least
from riskrated.mapping.pyindex import FuncFacts, ProjectIndex
from riskrated.mapping.routes import Route, match_request
from riskrated.mapping.sandbox import symbol_text

HELPER_DEPTH = 4
TRANSITIVE_DEPTH = 3

_KIND_ORDER = {
    "direct-call": 0,
    "route-match": 1,
    "transitive-call": 2,
    "reference": 3,
    "patched": 4,
    "import-only": 5,
    "name-heuristic": 6,
}


def better(a: Link, b: Link) -> bool:
    """True if `a` is the more informative link."""
    ka = (-STRENGTH_RANK[a.strength], _KIND_ORDER[a.kind], len(a.via), a.line)
    kb = (-STRENGTH_RANK[b.strength], _KIND_ORDER[b.kind], len(b.via), b.line)
    return ka < kb


def downgrade(link: Link, strength: str, note: str) -> Link:
    if STRENGTH_RANK[link.strength] <= STRENGTH_RANK[strength]:
        return link
    return Link(
        link.file,
        link.qual,
        link.kind,
        strength,
        link.reach,
        f"{link.detail}; {note}",
        link.via,
        link.line,
    )


class StaticMapper:
    def __init__(self, index: ProjectIndex, routes: list[Route]) -> None:
        self.index = index
        self.routes = routes
        self._closures: dict[Symbol, list[tuple[Symbol, int, tuple[Symbol, ...]]]] = {}
        self._callees: dict[Symbol, tuple[Symbol, ...]] = {}
        self._names: dict[str, list[Symbol]] | None = None
        self._stems: dict[str, list[str]] | None = None

    # ------------------------------------------------------------------ per-test links

    def links_for(self, roots: list[tuple[Symbol, str]], module_file: str) -> list[Link]:
        """Links for one test. `roots` are (function symbol, reach) starting points."""
        raw: list[Link] = []
        patched: set[Symbol] = set()
        visited: set[Symbol] = set()
        for sym, reach in roots:
            facts = self.index.facts(sym)
            if facts is not None:
                self._consume(facts, reach, (), raw, patched, visited, 0)
        if module_file in self.index.files:
            self._consume(
                self.index.module_facts(module_file), "module", (), raw, patched, visited, 0
            )
        links = self._dedupe(raw)
        # a patched symbol is replaced in this test; the real body probably does not run
        adjusted = [
            downgrade(lk, "weak", "the same test patches this symbol, so the real code may not run")
            if lk.symbol() in patched and lk.kind != "patched"
            else lk
            for lk in links
        ]
        seeds = [
            lk
            for lk in adjusted
            if lk.kind in ("direct-call", "route-match")
            and strength_at_least(lk.strength, "medium")
        ]
        adjusted.extend(self._transitive(seeds, patched))
        return sorted(self._dedupe(adjusted), key=Link.sort_key)

    def _consume(
        self,
        facts: FuncFacts,
        reach: str,
        via: tuple[str, ...],
        raw: list[Link],
        patched: set[Symbol],
        visited: set[Symbol],
        depth: int,
    ) -> None:
        index = self.index
        for call in facts.calls:
            f, q = call.target
            if index.files[f].is_source:
                strength = "strong" if reach == "body" else "medium"
                raw.append(
                    Link(
                        f, q, "direct-call", strength, reach, f"calls {call.detail}", via, call.line
                    )
                )
            else:
                self._expand_support(
                    call.target, call.is_class, reach, via, raw, patched, visited, depth
                )
        for req in facts.requests:
            matched = match_request(self.routes, req.method, req.segments)
            for route in matched:
                unique = reach == "body" and len(matched) == 1 and route.mounted
                strength = "strong" if unique else "medium"
                verb = req.method or "ANY"
                note = "" if route.mounted else " (router not included in a visible app)"
                raw.append(
                    Link(
                        route.handler[0],
                        route.handler[1],
                        "route-match",
                        strength,
                        reach,
                        f"{verb} {req.text!r} matches route {route.method} {route.template}{note}",
                        via,
                        req.line,
                    )
                )
        for sym, line in facts.refs:
            if index.files[sym[0]].is_source:
                raw.append(
                    Link(
                        sym[0],
                        sym[1],
                        "reference",
                        "weak",
                        reach,
                        f"names {sym[1]} without calling it",
                        via,
                        line,
                    )
                )
        for patch in facts.patches:
            if patch.target is not None and index.files[patch.target[0]].is_source:
                patched.add(patch.target)
                raw.append(
                    Link(
                        patch.target[0],
                        patch.target[1],
                        "patched",
                        "weak",
                        reach,
                        f"replaces {patch.dotted}",
                        via,
                        patch.line,
                    )
                )
        for target, _ in facts.imports:
            if target.kind == "symbol" and index.files[target.path].is_source:
                raw.append(
                    Link(
                        target.path,
                        target.qual,
                        "import-only",
                        "weak",
                        reach,
                        f"imports {target.qual} inside the function",
                        via,
                        0,
                    )
                )
            elif (
                target.kind == "module"
                and target.path in index.files
                and index.files[target.path].is_source
            ):
                raw.append(
                    Link(
                        target.path,
                        "",
                        "import-only",
                        "weak",
                        reach,
                        "imports the module inside the function",
                        via,
                        0,
                    )
                )

    def _expand_support(
        self,
        sym: Symbol,
        is_class: bool,
        reach: str,
        via: tuple[str, ...],
        raw: list[Link],
        patched: set[Symbol],
        visited: set[Symbol],
        depth: int,
    ) -> None:
        if depth >= HELPER_DEPTH:
            return
        if is_class:
            sym = (sym[0], f"{sym[1]}.__init__")
        if sym in visited:
            return
        visited.add(sym)
        facts = self.index.facts(sym)
        if facts is None:
            return
        new_reach = "helper" if reach == "body" else reach
        self._consume(facts, new_reach, (*via, sym[1]), raw, patched, visited, depth + 1)

    # ------------------------------------------------------------------ source call graph

    def callees(self, sym: Symbol) -> tuple[Symbol, ...]:
        cached = self._callees.get(sym)
        if cached is not None:
            return cached
        out: list[Symbol] = []
        info = self.index.files.get(sym[0])
        d = info.defs.get(sym[1]) if info else None
        if info is not None and d is not None and d.kind == "class":
            out += [
                (sym[0], f"{sym[1]}.{m}")
                for m in ("__init__", "__post_init__")
                if f"{sym[1]}.{m}" in info.defs
            ]
        else:
            facts = self.index.facts(sym)
            if facts is not None:
                for call in facts.calls:
                    if self.index.files[call.target[0]].is_source:
                        out.append(call.target)
                out.extend(facts.nested)
        result = tuple(dict.fromkeys(out))
        self._callees[sym] = result
        return result

    def closure(self, sym: Symbol) -> list[tuple[Symbol, int, tuple[Symbol, ...]]]:
        cached = self._closures.get(sym)
        if cached is not None:
            return cached
        found: list[tuple[Symbol, int, tuple[Symbol, ...]]] = []
        seen = {sym}
        frontier: list[tuple[Symbol, tuple[Symbol, ...]]] = [(sym, ())]
        for depth in range(1, TRANSITIVE_DEPTH + 1):
            nxt: list[tuple[Symbol, tuple[Symbol, ...]]] = []
            for node, path in frontier:
                for callee in self.callees(node):
                    if callee in seen:
                        continue
                    seen.add(callee)
                    found.append((callee, depth, (*path, node)))
                    nxt.append((callee, (*path, node)))
            frontier = nxt
        self._closures[sym] = found
        return found

    def _transitive(self, seeds: Iterable[Link], patched: set[Symbol]) -> list[Link]:
        out: list[Link] = []
        for seed in seeds:
            for callee, depth, path in self.closure(seed.symbol()):
                if patched and (callee in patched or any(p in patched for p in path)):
                    continue
                out.append(
                    Link(
                        callee[0],
                        callee[1],
                        "transitive-call",
                        "weak",
                        seed.reach,
                        f"depth {depth} below {symbol_text(seed.symbol())} ({seed.kind})",
                        tuple(symbol_text(p) for p in path),
                        0,
                    )
                )
        return out

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _dedupe(links: list[Link]) -> list[Link]:
        best: dict[Symbol, Link] = {}
        for link in links:
            key = link.symbol()
            cur = best.get(key)
            if cur is None or better(link, cur):
                best[key] = link
        return list(best.values())

    # ------------------------------------------------------------------ name heuristic

    def _build_names(self) -> None:
        names: dict[str, list[Symbol]] = {}
        stems: dict[str, list[str]] = {}
        for path, info in sorted(self.index.files.items()):
            if not info.is_source:
                continue
            stem = path.rsplit("/", 1)[-1][:-3]
            if stem != "__init__" and len(stem) >= 4:
                stems.setdefault(stem, []).append(path)
            for qual, d in info.defs.items():
                if d.kind != "function":
                    continue
                simple = qual.rsplit(".", 1)[-1].strip("_")
                parent = qual.rpartition(".")[0]
                if parent and info.defs[parent].kind == "function":
                    continue  # nested closure: reached through its owner
                if "_" not in simple or simple.startswith("test"):
                    continue
                names.setdefault(simple, []).append((path, qual))
        self._names = names
        self._stems = stems

    def heuristic_links(self, test_file: str | None, function: str | None) -> list[Link]:
        if self._names is None or self._stems is None:
            self._build_names()
        assert self._names is not None and self._stems is not None
        out: list[Link] = []
        if function:
            tokens = [t for t in re.split(r"_+", function) if t and t != "test"]
            for n in range(len(tokens), 1, -1):
                for i in range(0, len(tokens) - n + 1):
                    cand = "_".join(tokens[i : i + n])
                    for sym in self._names.get(cand, ())[:3]:
                        out.append(
                            Link(
                                sym[0],
                                sym[1],
                                "name-heuristic",
                                "heuristic",
                                "body",
                                f"test name contains {cand!r}",
                                (),
                                0,
                            )
                        )
        if test_file:
            stem = test_file.rsplit("/", 1)[-1]
            if stem.startswith("test_") and stem.endswith(".py"):
                core = stem[5:-3]
                for path in self._stems.get(core, ())[:3]:
                    out.append(
                        Link(
                            path,
                            "",
                            "name-heuristic",
                            "heuristic",
                            "module",
                            f"test file name matches {path.rsplit('/', 1)[-1]}",
                            (),
                            0,
                        )
                    )
        return sorted(self._dedupe(out), key=Link.sort_key)
