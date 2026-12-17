"""End to end: a boolean assigned in one statement and tested in the next is traced at the
assignment (real pytest, real probes, real gate)."""

from __future__ import annotations

from pathlib import Path

import pytest

from riskrated.tracing.gate import DecisionResult, GateResult

from .fixture_project import trace, write_project

RULES = """\
def via_if(a, b):
    ok = a and b
    if ok:
        return "yes"
    return "no"


def via_not(a, b):
    ok = a and b
    if not ok:
        return "no"
    return "yes"


def via_return(a, b):
    ok = a and b
    return ok


def via_return_not(a, b):
    ok = a or b
    return not ok


def via_assert(a, b):
    ok = a and b
    assert ok
    return "yes"


def via_ternary(a, b):
    ok = a or b
    return 1 if not ok else 2


def in_range(x):
    ok = 0 <= x <= 100
    if ok:
        return "in"
    return "out"


def in_range_not(x):
    ok = 0 <= x <= 100
    if not ok:
        return "out"
    return "in"
"""

AND = "[(True, True), (False, True), (True, False)]"
AND_WITHOUT_B = "[(True, True), (False, True)]"  # B never decides: its pair is missing
OR = "[(False, False), (True, False), (False, True)]"

TESTS = f"""\
import pytest

from app import rules


@pytest.mark.req("REQ-1")
@pytest.mark.parametrize("a,b", {AND})
def test_via_if(a, b):
    assert rules.via_if(a, b) == ("yes" if a and b else "no")


@pytest.mark.req("REQ-1")
@pytest.mark.parametrize("a,b", {AND})
def test_via_not(a, b):
    assert rules.via_not(a, b) == ("yes" if a and b else "no")


@pytest.mark.req("REQ-1")
@pytest.mark.parametrize("a,b", {AND})
def test_via_return(a, b):
    assert rules.via_return(a, b) is (a and b)


@pytest.mark.req("REQ-1")
@pytest.mark.parametrize("a,b", {OR})
def test_via_return_not(a, b):
    assert rules.via_return_not(a, b) is (not (a or b))


@pytest.mark.req("REQ-1")
@pytest.mark.parametrize("a,b", {AND})
def test_via_assert(a, b):
    if a and b:
        assert rules.via_assert(a, b) == "yes"
    else:
        with pytest.raises(AssertionError):
            rules.via_assert(a, b)


@pytest.mark.req("REQ-1")
@pytest.mark.parametrize("a,b", {OR})
def test_via_ternary(a, b):
    assert rules.via_ternary(a, b) == (2 if a or b else 1)


@pytest.mark.req("REQ-1")
@pytest.mark.parametrize("x", [50, -1, 101])
def test_in_range(x):
    assert rules.in_range(x) == ("in" if x == 50 else "out")


@pytest.mark.req("REQ-1")
@pytest.mark.parametrize("x", [50, -1, 101])
def test_in_range_not(x):
    assert rules.in_range_not(x) == ("in" if x == 50 else "out")
"""

FUNCTIONS = (
    "via_if",
    "via_not",
    "via_return",
    "via_return_not",
    "via_assert",
    "via_ternary",
    "in_range",
    "in_range_not",
)


def by_name(gate: GateResult, fn: str) -> DecisionResult:
    return next(d for d in gate.decisions if f"::{fn}::" in d.decision_id)


def why(gate: GateResult, fn: str) -> str:
    return " | ".join(by_name(gate, fn).reasons) + " | " + " | ".join(gate.findings)


@pytest.fixture(scope="module")
def green(tmp_path_factory: pytest.TempPathFactory) -> GateResult:
    root = tmp_path_factory.mktemp("merged-green")
    lock = write_project(root, rules=RULES, tests=TESTS)
    _, gate = trace(root, lock, flake_reruns=0)
    return gate


def test_merged_decisions_are_traced_and_pass(green: GateResult) -> None:
    assert not any("not traceable" in f for f in green.findings), green.findings
    assert len(green.decisions) == len(FUNCTIONS)
    for fn in FUNCTIONS:
        result = by_name(green, fn)
        assert result.trace is not None, (fn, result.status, result.reasons)
        assert all(c.status == "PAIR" for c in result.trace.conditions), (fn, result.reasons)
        assert result.status == "PASS", (fn, result.reasons)
    assert len(by_name(green, "in_range").trace.conditions) == 2  # type: ignore[union-attr]
    assert green.passed


@pytest.mark.parametrize("fn", ["via_if", "via_not"])
def test_dropped_test_names_the_missing_condition(tmp_path: Path, fn: str) -> None:
    tests = TESTS.replace(f"{AND})\ndef test_{fn}(", f"{AND_WITHOUT_B})\ndef test_{fn}(")
    assert tests != TESTS
    lock = write_project(tmp_path, rules=RULES, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    result = by_name(gate, fn)
    assert result.trace is not None
    assert {c.condition: c.status for c in result.trace.conditions} == {"A": "PAIR", "B": "MISSING"}
    assert result.status == "FAIL" and not gate.passed
    for other in FUNCTIONS:
        if other != fn:
            assert by_name(gate, other).status == "PASS", other


def test_custom_truthiness_stays_tainted_and_is_never_evidence(tmp_path: Path) -> None:
    tests = (
        "import pytest\n\nfrom app import rules\n\n\n"
        "class Flag:\n    def __init__(self, v):\n        self.v = v\n\n"
        "    def __bool__(self):\n        return self.v\n\n\n"
        '@pytest.mark.req("REQ-1")\n'
        '@pytest.mark.parametrize("a,b", [(True, True), (False, True), (True, False)])\n'
        "def test_via_if(a, b):\n"
        '    assert rules.via_if(Flag(a), Flag(b)) == ("yes" if a and b else "no")\n'
    )
    rules = RULES.split("\n\n\n")[0] + "\n"
    lock = write_project(tmp_path, rules=rules, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    result = by_name(gate, "via_if")
    assert not gate.passed and result.status != "PASS"
    assert "tainted" in why(gate, "via_if")


def test_unsound_shape_stays_red_with_its_reason(tmp_path: Path) -> None:
    rules = (
        "def spans_a_call(a, b, log):\n    ok = a and b\n    log()\n    if ok:\n"
        '        return "yes"\n    return "no"\n\n\n'
        "def with_another_condition(a, b, c):\n    ok = a and b\n    if ok and c:\n"
        '        return "yes"\n    return "no"\n\n\n'
        "def loop_test(a, b):\n    ok = a and b\n    while ok:\n        return 1\n    return 0\n"
    )
    tests = (
        "import pytest\n\nfrom app import rules\n\n\n"
        '@pytest.mark.req("REQ-1")\ndef test_all():\n'
        '    assert rules.spans_a_call(True, True, lambda: None) == "yes"\n'
        '    assert rules.with_another_condition(True, True, True) == "yes"\n'
        "    assert rules.loop_test(True, True) == 1\n"
    )
    lock = write_project(tmp_path, rules=rules, tests=tests)
    _, gate = trace(tmp_path, lock, flake_reruns=0)
    assert not gate.passed
    assert "can raise or leave" in why(gate, "spans_a_call")
    assert "merged from two statements" in why(gate, "with_another_condition")
    assert "`while` test" in why(gate, "loop_test")


def test_mutation_of_a_merged_decision_is_killed(tmp_path: Path) -> None:
    lock = write_project(tmp_path, rules=RULES, tests=TESTS)
    ids = tuple(f"app/rules.py::{fn}::1" for fn in ("via_if", "via_not", "in_range_not"))
    _, gate = trace(tmp_path, lock, flake_reruns=0, mutation="listed", mutation_decisions=ids)
    assert gate.passed, gate.findings
    for fn in ("via_if", "via_not", "in_range_not"):
        m = by_name(gate, fn).mutation
        assert m is not None and {v["status"] for v in m["conditions"].values()} == {"killed"}
