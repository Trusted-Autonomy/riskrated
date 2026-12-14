"""End to end on a fixture project: real pytest subprocesses, real probes, real gate."""

from __future__ import annotations

from pathlib import Path

import pytest

from riskrated.tracing import evidence as ev
from riskrated.tracing.gate import DecisionResult, GateResult

from .fixture_project import ALLOW_ID, PICK_ID, TESTS_FULL, trace, write_project


def by_id(gate: GateResult, did: str) -> DecisionResult:
    return next(d for d in gate.decisions if d.decision_id == did)


@pytest.fixture(scope="module")
def green(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, GateResult]:
    root = tmp_path_factory.mktemp("green")
    lock = write_project(root)
    run_dir, gate = trace(root, lock)
    return root, run_dir, gate


def test_full_pair_coverage_passes(green: tuple[Path, Path, GateResult]) -> None:
    _, _, gate = green
    assert gate.findings == []
    assert [d.status for d in gate.decisions] == ["PASS", "PASS"]
    assert gate.passed
    allow = by_id(gate, ALLOW_ID)
    assert allow.trace is not None
    assert all(c.status == "PAIR" for c in allow.trace.conditions)
    # the witnesses are the real tests
    tests = {t for c in allow.trace.conditions for t in c.true_tests + c.false_tests}
    assert "tests/test_rules.py::test_allow_both" in tests
    assert all(r.covered for r in allow.trace.required)


def test_target_tree_untouched(green: tuple[Path, Path, GateResult]) -> None:
    root, _, _ = green
    assert "__rr_rt__" not in (root / "src" / "app" / "rules.py").read_text(encoding="utf-8")


def test_instrumented_equals_plain(green: tuple[Path, Path, GateResult]) -> None:
    _, run_dir, _ = green
    record = ev.load_record(run_dir)
    plain, p1 = ev.load_run(run_dir, record, "plain")
    traced, p2 = ev.load_run(run_dir, record, "traced")
    assert not p1 and not p2 and plain is not None and traced is not None
    assert {n: (r.phases, r.xfail) for n, r in plain.results.items()} == {
        n: (r.phases, r.xfail) for n, r in traced.results.items()
    }
    assert len(plain.results) == 7
    assert plain.trace == {}  # the plain run recorded no probe data at all


def test_deleted_test_turns_gate_red_and_names_vector(tmp_path: Path) -> None:
    tests = TESTS_FULL.replace(
        '@pytest.mark.req("REQ-1")\ndef test_allow_not_admin():\n'
        '    assert allow(True, False) == "no"\n\n\n',
        "",
    )
    assert tests != TESTS_FULL
    lock = write_project(tmp_path, tests=tests)
    _, gate = trace(tmp_path, lock)
    assert not gate.passed
    allow = by_id(gate, ALLOW_ID)
    assert allow.status == "FAIL"
    assert pick_ok(gate)
    assert allow.trace is not None
    missing = [c.condition for c in allow.trace.conditions if c.status == "MISSING"]
    assert missing == ["B"]  # B can no longer be shown to matter: vector TF is gone
    uncovered = [r.label for r in allow.trace.required if not r.covered]
    assert len(uncovered) == 1
    text = " ".join(allow.reasons)
    assert "condition B" in text and "no independence pair" in text


def pick_ok(gate: GateResult) -> bool:
    return by_id(gate, PICK_ID).status == "PASS"
