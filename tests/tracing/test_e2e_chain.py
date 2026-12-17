"""End to end: chained comparisons are traced link by link (real pytest, real probes, real gate)."""

from __future__ import annotations

from pathlib import Path

from riskrated.tracing.gate import DecisionResult, GateResult

from .fixture_project import trace, write_project

RULES = """\
CALLS = []


def probe(name, value):
    CALLS.append(name)
    return value


def in_range(x):
    if 0 <= x <= 100:
        return "in"
    return "out"


def ladder(a, b, c, d):
    if a < b < c < d:
        return 1
    return 0


def gated(ok, x):
    if ok and 0 < x < 10:
        return 1
    return 0


def counted(a, b, c):
    CALLS.clear()
    if probe("a", a) < probe("b", b) < probe("c", c):
        return 1
    return 0
"""

TESTS = """\
import pytest

from app import rules
from app.rules import counted, gated, in_range, ladder


@pytest.mark.req("REQ-1")
@pytest.mark.parametrize("x", [50, -1, 101])
def test_in_range(x):
    assert in_range(x) == ("in" if x == 50 else "out")


@pytest.mark.req("REQ-1")
@pytest.mark.parametrize("v", [(1, 2, 3, 4), (2, 1, 3, 4), (1, 2, 4, 3), (1, 3, 2, 4)])
def test_ladder(v):
    assert ladder(*v) == (1 if v == (1, 2, 3, 4) else 0)


@pytest.mark.req("REQ-1")
@pytest.mark.parametrize("v", [(True, 5), (False, 5), (True, 0), (True, 20)])
def test_gated(v):
    assert gated(*v) == (1 if v == (True, 5) else 0)


@pytest.mark.req("REQ-1")
def test_counted_evaluates_each_operand_once_in_order():
    assert counted(1, 2, 3) == 1
    assert rules.CALLS == ["a", "b", "c"]
    assert counted(5, 2, 3) == 0
    assert rules.CALLS == ["a", "b"]  # first link false: the last operand is not evaluated
    assert counted(1, 2, 0) == 0
    assert rules.CALLS == ["a", "b", "c"]
"""


def by_name(gate: GateResult, fn: str) -> DecisionResult:
    return next(d for d in gate.decisions if f"::{fn}::" in d.decision_id)


def test_chained_decisions_are_traced_and_pass(tmp_path: Path) -> None:
    lock = write_project(tmp_path, rules=RULES, tests=TESTS)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not any("not traceable" in f for f in gate.findings), gate.findings
    for fn in ("in_range", "ladder", "gated", "counted"):
        result = by_name(gate, fn)
        assert result.trace is not None, (fn, result.status)
        assert all(c.status == "PAIR" for c in result.trace.conditions), (fn, result.reasons)
        assert result.status == "PASS"
    assert len(by_name(gate, "in_range").trace.conditions) == 2  # type: ignore[union-attr]
    assert len(by_name(gate, "ladder").trace.conditions) == 3  # type: ignore[union-attr]
    assert gate.passed


def test_missing_vector_is_reported_for_the_right_link(tmp_path: Path) -> None:
    tests = TESTS.replace('"x", [50, -1, 101]', '"x", [50, -1]')
    lock = write_project(tmp_path, rules=RULES, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    result = by_name(gate, "in_range")
    assert result.trace is not None
    # without x=101 the last link never fails while the first holds: only that link is missing
    assert {c.condition: c.status for c in result.trace.conditions} == {"A": "PAIR", "B": "MISSING"}
    assert result.status == "FAIL" and not gate.passed
