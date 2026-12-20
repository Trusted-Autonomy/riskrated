"""The code graph: definitions, call edges with a confidence label, and the file it is written to.

Spike (PLAN v0.0.0.16). Nothing in a gate reads this. Every edge says how it was resolved; an
edge made from a name alone is never labelled as if it were exact.

Labels, strongest first:

    exact-local      bare name bound to a definition in the same file (module level or nested)
    imported         name or `module.name` bound by an import that resolves to a project file
    self-method      `self.m()` / `cls.m()` / `this.m()` / `super().m()` found in the enclosing
                     class or a base class resolved by name (overrides in subclasses are not seen)
    function-by-name bare name with no local or import binding, one project-wide candidate
    method-by-name   `obj.m()` with unknown receiver, one project-wide method called `m`
    ambiguous:N      the name matches N > 1 candidates; one edge to each, all labelled alike

Schema `rr-code-graph` version 1 (provisional).
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from typing import Any

from ..errors import RiskratedError

SCHEMA = "rr-code-graph"
SCHEMA_VERSION = 1
DEFAULT_GRAPH = ".riskrated/code-graph.json"

EXACT_LOCAL = "exact-local"
IMPORTED = "imported"
SELF_METHOD = "self-method"
FUNCTION_BY_NAME = "function-by-name"
METHOD_BY_NAME = "method-by-name"
AMBIGUOUS = "ambiguous"

_RANK = {EXACT_LOCAL: 0, IMPORTED: 1, SELF_METHOD: 2, FUNCTION_BY_NAME: 3, METHOD_BY_NAME: 4}
_AMBIGUOUS_RANK = 5
KNOWN_BASE_LABELS = (EXACT_LOCAL, IMPORTED, SELF_METHOD, FUNCTION_BY_NAME, METHOD_BY_NAME)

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


@dataclass
class CodeGraph:
    files: dict[str, str] = field(default_factory=dict)  # path -> sha256 of its bytes
    definitions: dict[str, Definition] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    parse_failures: list[dict[str, str]] = field(default_factory=list)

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
        out = [r for r in self.callers(target, depth, labels, include_tests)
               if self.definitions[r.id].entry]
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
            "stats": self.stats,
            "parse_failures": sorted(self.parse_failures, key=lambda f: f["path"]),
        }

    @classmethod
    def from_json(cls, data: object, where: str) -> CodeGraph:
        if not isinstance(data, dict) or data.get("schema") != SCHEMA:
            raise GraphError(f"{where}: not a {SCHEMA!r} file (top-level `schema` is wrong)")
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
