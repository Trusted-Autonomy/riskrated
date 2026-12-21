"""TypeScript value-coupling and the gate: an infeasible vector is never required.

`n >= 1 && n !== 0 && strict` has the vector "n >= 1 true, n !== 0 false" (TFU) in its raw truth
table, but no value of `n` produces it. With value-coupling the lock lists it as infeasible and
does not select it, so a suite that shows every vector a program can produce passes the gate; before
the change the lock required TFU and no test could ever satisfy it. Real `node --test` runs, the
real tracer and gate; the project is invented.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.tracing.gate import DecisionResult, GateResult

from .ts_fixture import requires_node, suite, trace, write_project

pytest.importorskip(
    "tree_sitter_typescript", reason="install the typescript extra: uv sync --extra typescript"
)

RULES = """\
export function grade(n: number, strict: boolean): string {
  if (n >= 1 && n !== 0 && strict) {
    return "high";
  }
  return "low";
}

export function kind(role: string, ok: boolean): number {
  if ((role === "admin" || role === "owner") && ok) {
    return 1;
  }
  return 0;
}
"""

GRADE_ID = "rules.ts::grade::1"
KIND_ID = "rules.ts::kind::1"

GRADE_CASES = {
    "high": "assert.equal(grade(1, true), 'high');",
    "not strict": "assert.equal(grade(1, false), 'low');",
    "zero": "assert.equal(grade(0, true), 'low');",
}
KIND_CASES = {
    "admin": "assert.equal(kind('admin', true), 1);",
    "owner": "assert.equal(kind('owner', true), 1);",
    "guest": "assert.equal(kind('guest', true), 0);",
    "admin not ok": "assert.equal(kind('admin', false), 0);",
}


def suite_text(drop: tuple[str, ...] = ()) -> str:
    def make(cases: dict[str, str]) -> list[str]:
        return [
            f"// vv: req:REQ-1\nit({n!r}, () => {{ {b} }});"
            for n, b in cases.items()
            if n not in drop
        ]

    return suite(
        "import { grade, kind } from '../src/rules.ts';",
        ("grade", make(GRADE_CASES)),
        ("kind", make(KIND_CASES)),
    )


def entry(lock: Path, decision_id: str) -> dict[str, object]:
    data = json.loads(lock.read_text(encoding="utf-8"))
    (found,) = [d for d in data["decisions"] if d["id"] == decision_id]
    assert isinstance(found, dict)
    return found


def result(gate: GateResult, decision_id: str) -> DecisionResult:
    return next(d for d in gate.decisions if d.decision_id == decision_id)


def test_lock_records_the_coupling_and_does_not_select_the_infeasible_vector(
    tmp_path: Path,
) -> None:
    lock = write_project(tmp_path, rules=RULES, tests=suite_text())
    grade = entry(lock, GRADE_ID)
    assert grade["coupling_class"] == "value-coupled"
    assert entry(lock, KIND_ID)["coupling_class"] == "value-coupled"
    excluded = grade["non_feasible_vectors_not_selected"]
    assert isinstance(excluded, list)
    assert [(v["values"], v["feasibility"]) for v in excluded] == [
        ({"A": "T", "B": "F", "C": "U"}, "infeasible-by-coupling")
    ]
    selected = [v["values"] for v in grade["vectors"]]
    assert {"A": "T", "B": "F", "C": "U"} not in selected
    assert [u["condition"] for u in grade["uncovered_conditions"]] == ["B"]


@requires_node
def test_the_gate_never_asks_for_the_infeasible_vector(tmp_path: Path) -> None:
    lock = write_project(tmp_path, rules=RULES, tests=suite_text())
    _, gate = trace(tmp_path, lock)
    assert gate.findings == []
    assert result(gate, KIND_ID).status == "PASS"
    grade = result(gate, GRADE_ID)
    assert grade.trace is not None
    by_condition = {c.condition: c for c in grade.trace.conditions}
    assert by_condition["A"].status == "PAIR" and by_condition["C"].status == "PAIR"
    # B is the one condition no test can ever show independently; the gate says why, and the
    # only reason the decision is not PASS is that recorded gap
    assert by_condition["B"].status == "MISSING"
    assert "infeasible by coupling" in by_condition["B"].solver_note
    assert len(grade.reasons) == 1 and grade.reasons[0].startswith("condition B:")
    assert grade.trace.required and all(r.covered for r in grade.trace.required)
    assert all(r.vector.values != ("T", "F", "U") for r in grade.trace.required)


@requires_node
def test_a_feasible_vector_is_still_required(tmp_path: Path) -> None:
    lock = write_project(tmp_path, rules=RULES, tests=suite_text(drop=("zero",)))
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    grade = result(gate, GRADE_ID)
    assert grade.trace is not None
    assert [r.vector.values for r in grade.trace.required if not r.covered] == [("F", "U", "U")]
    assert result(gate, KIND_ID).status == "PASS"
