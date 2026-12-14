"""Test inventory (every collected test and every manifest scenario) and citation resolution.

Citation resolution mirrors the traceability gate (docs/how-it-checks-coverage.md): a `pytest:`
citation matches a node id exactly, or the base name of a parametrized test, or (without `::`)
every test of a file; the layer's `root` prefix is stripped; a `functional:`-style citation
matches a scenario name exactly. A citation that matches nothing is dead.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from riskrated.config import Layer
from riskrated.mapping.model import TestCase
from riskrated.mapping.pyindex import ProjectIndex
from riskrated.register import Row


def _strip_root(layer: Layer, path: str) -> str:
    root = layer.root.rstrip("/")
    if root in ("", "."):
        return path
    prefix = root + "/"
    return path[len(prefix) :] if path.startswith(prefix) else path


def join_root(layer: Layer, path: str) -> str:
    root = layer.root.rstrip("/")
    return path if root in ("", ".") else f"{root}/{path}"


def pytest_cases(layer: Layer, doc: dict[str, Any]) -> tuple[list[TestCase], list[str]]:
    cases: list[TestCase] = []
    warnings: list[str] = []
    mismatched = 0
    for item in doc.get("items", []):
        nodeid = str(item["nodeid"])
        file = item.get("file")
        expected = join_root(layer, nodeid.split("::", 1)[0])
        if file is not None and file != expected:
            mismatched += 1
        cases.append(
            TestCase(
                id=nodeid,
                layer=layer.name,
                kind="pytest",
                file=file,
                cls=item.get("class"),
                function=item.get("function"),
                params=item.get("params"),
                line=item.get("line"),
                markers=list(item.get("markers") or []),
                fixtures=item.get("fixtures"),
                nodeid=nodeid,
            )
        )
        if item.get("fixture_error"):
            warnings.append(f"{nodeid}: fixtures not resolved ({item['fixture_error']})")
    if mismatched:
        warnings.append(
            f"layer {layer.name!r}: {mismatched} test(s) are collected from a path that differs "
            f"from `{layer.root}/<node id path>`; pytest's rootdir is not the layer root, so "
            "citations may not match these node ids"
        )
    return sorted(cases, key=lambda c: c.id), sorted(set(warnings))


def scenario_cases(
    layer: Layer, names: list[str], index: ProjectIndex
) -> tuple[list[TestCase], list[str]]:
    """Scenario names -> cases. The scenario's module is `<layer root>/**/<name>.py`, if unique."""
    cases: list[TestCase] = []
    warnings: list[str] = []
    root = layer.root.rstrip("/")
    for name in sorted(set(names)):
        found = [
            p
            for p in index.files
            if p.rsplit("/", 1)[-1] == f"{name}.py"
            and (root in ("", ".") or p.startswith(root + "/"))
            and "/tests/" not in f"/{p}"
        ]
        file: str | None = None
        if len(found) == 1:
            file = found[0]
        elif len(found) > 1:
            preferred = [p for p in found if "scenario" in p]
            if len(preferred) == 1:
                file = preferred[0]
            else:
                warnings.append(
                    f"scenario {name!r}: {len(found)} candidate modules "
                    f"({', '.join(sorted(found))}); static mapping skipped for it"
                )
        else:
            warnings.append(
                f"scenario {name!r}: no module named {name}.py under {layer.root!r}; "
                "static mapping skipped for it"
            )
        cases.append(
            TestCase(
                id=name,
                layer=layer.name,
                kind="scenario",
                file=file,
                cls=None,
                function="run",
                params=None,
                line=None,
                nodeid=name,
            )
        )
    return cases, warnings


@dataclass(frozen=True, slots=True)
class Citation:
    row_id: str
    entry: str
    layer: str | None
    status: str  # "live" | "dead"
    tests: tuple[str, ...]  # test ids
    reason: str = ""


@dataclass(slots=True)
class Inventory:
    cases: dict[str, TestCase] = field(default_factory=dict)  # key: "<layer>\x00<id>"
    by_layer: dict[str, list[TestCase]] = field(default_factory=dict)

    def add(self, cases: list[TestCase]) -> None:
        for case in cases:
            self.cases[f"{case.layer}\x00{case.id}"] = case
            self.by_layer.setdefault(case.layer, []).append(case)


def resolve_citations(
    rows: tuple[Row, ...], layers: tuple[Layer, ...], inv: Inventory
) -> list[Citation]:
    out: list[Citation] = []
    for row in rows:
        for entry in row.covering_tests:
            layer = next((ly for ly in layers if entry.startswith(ly.prefix)), None)
            if layer is None:
                out.append(
                    Citation(
                        row.id,
                        entry,
                        None,
                        "dead",
                        (),
                        "starts with none of the configured layer prefixes",
                    )
                )
                continue
            cases = inv.by_layer.get(layer.name, [])
            ref = entry[len(layer.prefix) :]
            if layer.kind == "pytest":
                ref = _strip_root(layer, ref)
                if "::" in ref:
                    hits = [c.id for c in cases if c.id == ref or c.id.startswith(ref + "[")]
                else:
                    hits = [c.id for c in cases if c.id.split("::", 1)[0] == ref]
            else:
                hits = [c.id for c in cases if c.id == ref]
            if hits:
                out.append(Citation(row.id, entry, layer.name, "live", tuple(sorted(hits))))
            else:
                out.append(
                    Citation(
                        row.id,
                        entry,
                        layer.name,
                        "dead",
                        (),
                        "no such test or scenario is currently collectible",
                    )
                )
    return out
