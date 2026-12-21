"""The code graph: definitions, call edges with a confidence label, and the file it is written to.

Spike (PLAN v0.0.0.16). Nothing in a gate reads this. Every edge says how it was resolved; an
edge made from a name alone is never labelled as if it were exact.

Labels, strongest first:

    exact-local      bare name bound to a definition in the same file (module level or nested)
    imported         name or `module.name` bound by an import that resolves to a project file
    self-method      `self.m()` / `cls.m()` / `this.m()` / `super().m()` found in the enclosing
                     class or a base class resolved by name (subclass overrides are not seen)
    string-table     the target is a string the code holds in a table (`import_module(T[k])`,
                     `getattr(mod, "main")`); a hint like the two below, never counted as exact
    function-by-name bare name with no local or import binding, one project-wide candidate
    method-by-name   `obj.m()` with unknown receiver, one project-wide method called `m`
    ambiguous:N      the name matches N > 1 candidates; one edge to each, all labelled alike

Calls whose target cannot be named statically are kept apart from the edges as `dynamic_sites`.

Schema `rr-code-graph` version 2 (provisional). Version 1 had no `dynamic_sites` and no
`string-table` label.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from typing import Any

from ..errors import RiskratedError

SCHEMA = "rr-code-graph"
SCHEMA_VERSION = 2
DEFAULT_GRAPH = ".riskrated/code-graph.json"

EXACT_LOCAL = "exact-local"
IMPORTED = "imported"
SELF_METHOD = "self-method"
STRING_TABLE = "string-table"
FUNCTION_BY_NAME = "function-by-name"
METHOD_BY_NAME = "method-by-name"
AMBIGUOUS = "ambiguous"

_RANK = {
    EXACT_LOCAL: 0, IMPORTED: 1, SELF_METHOD: 2, STRING_TABLE: 3, FUNCTION_BY_NAME: 4,
    METHOD_BY_NAME: 5,
}
_AMBIGUOUS_RANK = 6
KNOWN_BASE_LABELS = (
    EXACT_LOCAL, IMPORTED, SELF_METHOD, STRING_TABLE, FUNCTION_BY_NAME, METHOD_BY_NAME,
)

# How far a dynamic call site was resolved through string tables.
RESOLVED = "resolved"  # every candidate string is known; edges cover all of them
PARTIAL = "partial"  # some candidate strings known, others not; edges cover the known ones
UNRESOLVED = "unresolved"  # no candidate known (or `eval`-like: nothing to look up)
RESOLUTIONS = (RESOLVED, PARTIAL, UNRESOLVED)
IMPORT_KINDS = frozenset({"import-module", "dunder-import", "dynamic-import", "require"})

MODULE_NAME = "<module>"  # the pseudo-definition that holds a file's module-level code


class GraphError(RiskratedError):
    """The graph file or a query on it is not usable. Maps to exit code 2."""


def ambiguous_label(n: int) -> str:
    return f"{AMBIGUOUS}:{n}"


def base_label(label: str) -> str:
    """`ambiguous:3` -> `ambiguous`; every other label is its own base."""
    return AMBIGUOUS if label.startswith(AMBIGUOUS + ":") else label


def label_rank(label: str) -> int:
    """0 is the strongest. An ambiguous edge is weaker the more candidates it has."""
    base = base_label(label)
    if base == AMBIGUOUS:
        return _AMBIGUOUS_RANK + int(label.split(":", 1)[1])
    return _RANK[base]


def valid_label(label: str) -> bool:
    if label in _RANK:
        return True
    head, _, n = label.partition(":")
    return head == AMBIGUOUS and n.isdigit() and int(n) > 1


@dataclass(frozen=True, slots=True)
class EntryTag:
    kind: str  # route-file, route-decorator, route-registration, route-convention, ...
    evidence: str  # what was seen, short and literal
    declared: bool  # True: stated by the project's own config; False: a name-based heuristic


@dataclass(slots=True)
class Definition:
    id: str  # "path::qualname"
    path: str
    language: str
    name: str
    qualname: str
    kind: str  # function | method | constructor | module | callback
    start: int  # first line (decorators included)
    end: int  # last line
    name_line: int  # line and column (0-based) of the name token, where an index would point
    name_col: int
    class_name: str | None = None
    in_test: bool = False
    entry: list[EntryTag] = field(default_factory=list)


@dataclass(slots=True)
class Edge:
    caller: str
    callee: str
    label: str
    lines: list[int]


@dataclass(slots=True)
class DynamicSite:
    """A call whose target cannot be named statically. Not an edge."""

    path: str
    line: int
    col: int
    function: str  # id of the enclosing definition (`path::<module>` for module-level code)
    kind: str  # import-module, getattr, subscript-call, eval, ...
    expr: str  # the source text, whitespace collapsed, cut at 120 characters
    resolution: str  # one of RESOLUTIONS
    candidates: list[str] = field(default_factory=list)  # strings a table gave, sorted, capped
    sources: list[dict[str, Any]] = field(default_factory=list)  # {path, line, what}
    targets: list[str] = field(default_factory=list)  # definition ids the edges point to

    def as_json(self) -> dict[str, Any]:
        return {
            "path": self.path, "line": self.line, "col": self.col, "function": self.function,
            "kind": self.kind, "expr": self.expr, "resolution": self.resolution,
            "candidates": self.candidates, "sources": self.sources, "targets": self.targets,
        }


@dataclass
class CodeGraph:
    files: dict[str, str] = field(default_factory=dict)  # path -> sha256 of its bytes
    definitions: dict[str, Definition] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    parse_failures: list[dict[str, str]] = field(default_factory=list)
    dynamic_sites: list[DynamicSite] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._callers_of: dict[str, list[Edge]] | None = None

    # --- lookups ---------------------------------------------------------------------------------

    def callers_index(self) -> dict[str, list[Edge]]:
        if self._callers_of is None:
            index: dict[str, list[Edge]] = defaultdict(list)
            for e in self.edges:
                index[e.callee].append(e)
            self._callers_of = dict(index)
        return self._callers_of

    def find(self, spec: str) -> list[Definition]:
        """Definitions a target names: `path::qualname`, a qualified name, or a bare name."""
        if spec in self.definitions:
            return [self.definitions[spec]]
        if "::" in spec:
            path, _, qual = spec.partition("::")
            return [
                d for d in self.definitions.values()
                if d.path == path and (d.qualname == qual or d.qualname.endswith("." + qual))
            ]
        return [
            d for d in self.definitions.values()
            if d.qualname == spec or d.qualname.endswith("." + spec)
        ]

    def entry_points(self) -> list[Definition]:
        return [d for d in self.definitions.values() if d.entry]

    def is_exported(self, definition: Definition) -> bool:
        """A module's top-level code, a public top-level function or class, or a public method of
        a top-level class: what code in another file can reach by name or string."""
        if definition.kind == "module":
            return True
        if definition.name.startswith("_"):
            return False
        return definition.qualname.count(".") == (1 if definition.class_name else 0)

    def unresolved_sites(self) -> list[DynamicSite]:
        """Sites not resolved completely: `unresolved` and `partial`."""
        return [x for x in self.dynamic_sites if x.resolution != RESOLVED]

    def relevant_sites(self, target: str, chain: Iterable[str] = ()) -> list[DynamicSite]:
        """The unresolved or partly resolved dynamic sites that could change the answer for
        `target`: a site in a file that holds the target or one of its callers, and a dynamic
        import anywhere when the target is exported (it can load the target's module). A site
        resolved completely never counts."""
        ids = {target, *chain}
        paths = {self.definitions[i].path for i in ids}
        exported = self.is_exported(self.definitions[target])
        return [
            site for site in self.dynamic_sites
            if site.resolution != RESOLVED
            and (site.path in paths or (exported and site.kind in IMPORT_KINDS))
        ]

    # --- queries ---------------------------------------------------------------------------------

    def callers(
        self,
        target: str,
        depth: int,
        labels: Collection[str] | None = None,
        include_tests: bool = True,
    ) -> list[Reached]:
        """Who calls `target`, directly and through other callers, to `depth` hops.

        Breadth first, so each caller is reported at its shortest distance; among the callers'
        edges at that distance the chain whose weakest edge is strongest wins. Recursion and
        cycles are walked once. `labels` keeps only edges of those base labels (`ambiguous`
        stands for every `ambiguous:N`).
        """
        if target not in self.definitions:
            raise GraphError(f"no definition {target!r} in the graph")
        if depth < 1:
            raise GraphError("depth must be 1 or more")
        index = self.callers_index()
        allowed = None if labels is None else set(labels)
        best: dict[str, Reached] = {}
        frontier: dict[str, tuple[int, tuple[str, ...]]] = {target: (-1, ())}
        seen = {target}
        for hop in range(1, depth + 1):
            found: dict[str, tuple[int, tuple[str, ...], str]] = {}
            for node in sorted(frontier):
                weakest, chain = frontier[node]
                for edge in index.get(node, ()):
                    if allowed is not None and base_label(edge.label) not in allowed:
                        continue
                    caller = edge.caller
                    if caller in seen:
                        continue
                    if not include_tests and self.definitions[caller].in_test:
                        continue
                    strength = max(weakest, label_rank(edge.label))
                    labels_chain = (*chain, edge.label)
                    prior = found.get(caller)
                    if prior is None or (strength, labels_chain) < (prior[0], prior[1]):
                        found[caller] = (strength, labels_chain, node)
            if not found:
                break
            frontier = {}
            for caller in sorted(found):
                strength, labels_chain, via = found[caller]
                seen.add(caller)
                tail = best[via].path if via in best else (target,)
                best[caller] = Reached(caller, hop, labels_chain, (caller, *tail))
                frontier[caller] = (strength, labels_chain)
        return sorted(best.values(), key=lambda r: (r.depth, r.id))

    def reach(
        self,
        target: str,
        depth: int,
        labels: Collection[str] | None = None,
        include_tests: bool = True,
    ) -> list[Reached]:
        """The entry points that reach `target` (the target itself when it is one)."""
        return self.entries_among(target, self.callers(target, depth, labels, include_tests))

    def entries_among(self, target: str, reached: Iterable[Reached]) -> list[Reached]:
        out = [r for r in reached if self.definitions[r.id].entry]
        if self.definitions[target].entry:
            out.insert(0, Reached(target, 0, (), (target,)))
        return out

    # --- the file --------------------------------------------------------------------------------

    def to_json(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "schema_version": SCHEMA_VERSION,
            "files": dict(sorted(self.files.items())),
            "definitions": [
                {
                    "id": d.id, "path": d.path, "language": d.language, "name": d.name,
                    "qualname": d.qualname, "kind": d.kind, "start": d.start, "end": d.end,
                    "name_line": d.name_line, "name_col": d.name_col, "class": d.class_name,
                    "in_test": d.in_test,
                    "entry": [
                        {"kind": t.kind, "evidence": t.evidence, "declared": t.declared}
                        for t in d.entry
                    ],
                }
                for d in sorted(self.definitions.values(), key=lambda d: d.id)
            ],
            "edges": [
                {"caller": e.caller, "callee": e.callee, "label": e.label, "lines": e.lines}
                for e in sorted(self.edges, key=lambda e: (e.caller, e.callee, e.label))
            ],
            "dynamic_sites": [
                x.as_json()
                for x in sorted(self.dynamic_sites, key=lambda x: (x.path, x.line, x.col, x.kind))
            ],
            "stats": self.stats,
            "parse_failures": sorted(self.parse_failures, key=lambda f: f["path"]),
        }

    @classmethod
    def from_json(cls, data: object, where: str) -> CodeGraph:
        if not isinstance(data, dict) or data.get("schema") != SCHEMA:
            raise GraphError(f"{where}: not a {SCHEMA!r} file (top-level `schema` is wrong)")
        if data.get("schema_version") == 1:
            raise GraphError(
                f"{where}: written by an older rr (schema_version 1, no dynamic call sites); "
                "regenerate with `rr graph build`"
            )
        if data.get("schema_version") != SCHEMA_VERSION or isinstance(
            data.get("schema_version"), bool
        ):
            raise GraphError(f"{where}: `schema_version` must be {SCHEMA_VERSION}")
        try:
            graph = cls(
                files=dict(data["files"]),
                stats=dict(data["stats"]),
                parse_failures=[dict(f) for f in data["parse_failures"]],
            )
            for d in data["definitions"]:
                graph.definitions[d["id"]] = Definition(
                    id=d["id"], path=d["path"], language=d["language"], name=d["name"],
                    qualname=d["qualname"], kind=d["kind"], start=d["start"], end=d["end"],
                    name_line=d["name_line"], name_col=d["name_col"], class_name=d["class"],
                    in_test=d["in_test"],
                    entry=[EntryTag(t["kind"], t["evidence"], t["declared"]) for t in d["entry"]],
                )
            for x in data["dynamic_sites"]:
                if x["resolution"] not in RESOLUTIONS or x["function"] not in graph.definitions:
                    raise GraphError(f"{where}: a dynamic site is malformed")
                graph.dynamic_sites.append(DynamicSite(
                    x["path"], x["line"], x["col"], x["function"], x["kind"], x["expr"],
                    x["resolution"], list(x["candidates"]), [dict(c) for c in x["sources"]],
                    list(x["targets"]),
                ))
            for e in data["edges"]:
                if not valid_label(e["label"]):
                    raise GraphError(f"{where}: edge has unknown label {e['label']!r}")
                if e["caller"] not in graph.definitions or e["callee"] not in graph.definitions:
                    raise GraphError(f"{where}: an edge names a definition that is not listed")
                graph.edges.append(Edge(e["caller"], e["callee"], e["label"], list(e["lines"])))
        except (KeyError, TypeError, ValueError) as exc:
            raise GraphError(
                f"{where}: malformed graph file ({type(exc).__name__}: {exc})"
            ) from exc
        return graph


@dataclass(frozen=True, slots=True)
class Reached:
    id: str
    depth: int
    labels: tuple[str, ...]  # the label of each edge on the chosen chain, nearest the target first
    path: tuple[str, ...]  # this definition, then each callee down to the target

    @property
    def weakest(self) -> str:
        return max(self.labels, key=label_rank) if self.labels else "-"


def count_labels(edges: Iterable[Edge]) -> dict[str, int]:
    out: dict[str, int] = defaultdict(int)
    for e in edges:
        out[base_label(e.label)] += 1
    return dict(sorted(out.items()))
