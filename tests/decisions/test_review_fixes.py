"""Regression tests for the independent review's analyzer / solver / coupling findings.

Each test names the review item it pins. The 16 tests that assert the new behaviour fail on the code
before the fix (checked by stashing `src`); the rest are controls that pass either way (an
infeasible-stays-infeasible case, the non-decision negatives, unchanged ids).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from riskrated.decisions import analyzer_python as ap
from riskrated.decisions import solver as solver_module
from riskrated.decisions.engine import Config, DecisionAnalysis, analyze_decision
from riskrated.decisions.ir import And, Cond, Or, render
from riskrated.decisions.scan import scan_path
from riskrated.decisions.solver import Criterion, EvalModel, Feasibility, solve


def analyze(expr: str) -> DecisionAnalysis:
    (d,) = ap.extract(f"def f():\n    if {expr}:\n        pass\n", "t.py")
    return analyze_decision(d, Config(criterion=Criterion.MASKING))


def shape(d) -> str:  # type: ignore[no-untyped-def]
    return render(d.expression, d.texts)


def verdicts(a: DecisionAnalysis) -> dict[str, Feasibility]:
    assert a.result is not None
    return {"".join(u.vector.values): u.feasibility for u in a.result.universe}


# --------------------------------------------------------------------------------------------
# item 5: `not x` is a Not node, so x and `not x` are one condition
# --------------------------------------------------------------------------------------------


def test_item5_mux_pattern_is_three_conditions_with_a_not_node_and_every_condition_covered() -> (
    None
):
    a = analyze("(a and b) or (not a and c)")
    assert [c.normalized for c in a.decision.conditions] == ["a", "b", "c"]
    assert shape(a.decision) == "(a and b) or (not a and c)"
    assert a.coupling.coupling_class == "identical-condition-repeat"
    assert a.result is not None
    assert a.result.uncovered == ()  # before the fix: ['C'] "infeasible by coupling"
    assert all(v is not Feasibility.INFEASIBLE for v in verdicts(a).values())


def test_item5_plain_not_leaf_is_not_its_own_condition() -> None:
    (d,) = ap.extract("def f(a, b):\n    if not a and b:\n        pass\n", "t.py")
    assert [c.normalized for c in d.conditions] == ["a", "b"]
    assert shape(d) == "not a and b"


def test_item5_double_negation_cancels() -> None:
    (d,) = ap.extract("def f(a, b):\n    if not not a and b:\n        pass\n", "t.py")
    assert shape(d) == "a and b"


def test_item5_merged_assigned_boolean_keeps_its_negation_structurally() -> None:
    src = (
        "def f(a, b, c):\n"
        "    ok = a and b\n"
        "    if not ok and c:\n"
        "        pass\n"
        "    ok2 = a or b\n"
        "    if not (not ok2):\n"  # not a decision (single leaf after merge): must not crash
        "        pass\n"
    )
    found = ap.extract(src, "t.py")
    first = next(d for d in found if d.span.start_line == 3)
    assert shape(first) == "not (a and b) and c"
    assert first.merged_from


def test_item5_sqlalchemy_not_and_invert_over_a_plain_operand_are_not_nodes() -> None:
    header = "from sqlalchemy import or_, and_, not_\n"
    src = (
        header
        + "def f(A):\n    return or_(and_(A.x == 1, A.y == 2), and_(not_(A.x == 1), A.z == 3))\n"
    )
    found = ap.extract(src, "q.py")
    top = next(d for d in found if d.form == "return")
    assert [c.normalized for c in top.conditions] == ["A.x == 1", "A.y == 2", "A.z == 3"]
    src2 = header + "def f(A):\n    return (A.x == 1) | ~(A.y == 2)\n"
    (d2,) = ap.extract(src2, "q.py")
    assert shape(d2) == "A.x == 1 or not A.y == 2"


# --------------------------------------------------------------------------------------------
# item 6: coupling assumes neither == for `is` nor a total order
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("expr", ["a < b or a >= b", "x > 0 or x <= 0", "x > 5 or x <= 5"])
def test_item6_unordered_operands_make_the_ff_vector_unknown_not_infeasible(expr: str) -> None:
    a = analyze(expr)
    assert verdicts(a)["FF"] is Feasibility.UNKNOWN
    assert a.result is not None
    assert a.result.uncovered == ()  # both conditions still get a pair (flagged as using unknown)
    info = next(u for u in a.result.universe if "".join(u.vector.values) == "FF")
    assert "NaN" in info.note or "unordered" in info.note


@pytest.mark.parametrize(
    ("expr", "vector"),
    [
        ("a < b and a >= b", "TT"),
        ("a < b and a > b", "TT"),
        ("a == b and a != b", "TT"),
        ("x > 5 and x < 3", "TT"),
        ("x == 1 or x != 1", "FF"),
        ("a is b and a is not b", "TT"),
        ("x is None and x == 5", "TT"),
    ],
)
def test_item6_contradictions_that_hold_for_unordered_operands_stay_infeasible(
    expr: str, vector: str
) -> None:
    a = analyze(expr)
    assert verdicts(a)[vector] is Feasibility.INFEASIBLE


def test_item6_identity_is_not_equality() -> None:
    # two equal lists: `a == b` is True while `a is b` is False, so TT is reachable
    a = analyze("a is not b and a == b")
    assert verdicts(a)["TT"] is Feasibility.FEASIBLE
    # and `a is b and a != b` is reachable for objects with an inconsistent __ne__ only; under the
    # documented well-behaved-== assumption the identity/equality families are simply unrelated
    b = analyze("a is b and a != b")
    assert verdicts(b)["TT"] is Feasibility.FEASIBLE


def test_item6_identity_against_a_non_singleton_constant_is_opaque() -> None:
    a = analyze("x is 5 and x == 6")  # noqa: F632 - parsed, never executed
    assert verdicts(a)["TT"] is Feasibility.FEASIBLE


# --------------------------------------------------------------------------------------------
# item 7: deep nesting is a per-file failure, not a traceback
# --------------------------------------------------------------------------------------------

DEEP = "def f(a, b):\n    if a and b:\n        y = " + " + ".join(["1"] * 1500) + "\n"


def test_item7_extract_raises_parse_failure_for_a_file_that_exhausts_recursion() -> None:
    with pytest.raises(ap.ParseFailure, match="nesting too deep|cannot parse"):
        ap.extract(DEEP, "deep.py")


def test_item7_scan_path_records_the_failure_and_continues(tmp_path: Path) -> None:
    (tmp_path / "deep.py").write_text(DEEP, encoding="utf-8")
    (tmp_path / "ok.py").write_text(
        "def g(a, b):\n    if a and b:\n        pass\n", encoding="utf-8"
    )
    result = scan_path(tmp_path)
    assert [rel for rel, _ in result.failures] == ["deep.py"]
    assert [d.path for d in result.decisions] == ["ok.py"]


# --------------------------------------------------------------------------------------------
# item 8: bitwise & / | between boolean-valued operands without a SQL import
# --------------------------------------------------------------------------------------------


def test_item8_bitwise_and_of_comparisons_is_a_decision_without_sqlalchemy() -> None:
    (d,) = ap.extract("def f(x, y):\n    return (x > 0) & (y > 0)\n", "t.py")
    assert shape(d) == "x > 0 and y > 0"
    assert d.id.endswith("::bit1")
    assert any("bitwise" in note for note in d.semantic_notes)
    assert d.analyzable


def test_item8_nested_bitwise_or_with_not_is_read() -> None:
    (d,) = ap.extract("def f(x, y, z):\n    return ((x > 0) & (y > 0)) | (not z == 1)\n", "t.py")
    assert shape(d) == "(x > 0 and y > 0) or not z == 1"


@pytest.mark.parametrize(
    "src",
    [
        "def f(flags, MASK):\n    return flags & MASK\n",
        "def f(a, b):\n    return set(a) & set(b)\n",
        "def f(x, mask):\n    return (x > 0) & mask\n",  # one operand not boolean by syntax
        "def f(x):\n    return x & 0xFF | 1\n",
    ],
)
def test_item8_integer_and_set_bit_operations_are_not_decisions(src: str) -> None:
    assert ap.extract(src, "t.py") == []


def test_item8_existing_sqlalchemy_bitwise_ids_are_unchanged() -> None:
    src = "from sqlalchemy import select\ndef f(a, b):\n    return (a.x == 1) | (b.y == 2)\n"
    (d,) = ap.extract(src, "q.py")
    assert d.id.endswith("::sql1")


# --------------------------------------------------------------------------------------------
# P3: solver cost bound and self-check
# --------------------------------------------------------------------------------------------


def _or_of_pairs(n: int) -> tuple[list[str], Or]:
    ids = [chr(65 + i) for i in range(n)]
    return ids, Or(tuple(And((Cond(ids[i]), Cond(ids[i + 1]))) for i in range(0, n, 2)))


def test_p3_full_evaluation_with_ten_conditions_terminates_quickly() -> None:
    import time

    ids, expr = _or_of_pairs(10)
    start = time.monotonic()
    r = solve(expr, ids, model=EvalModel.FULL_EVALUATION, cap=16)
    assert time.monotonic() - start < 20  # was ~146 s
    assert r.uncovered == ()
    assert r.minimality in ("minimum", "irreducible")


def test_p3_select_stops_on_the_work_budget_and_says_irreducible() -> None:
    cover = {0: [(0, 1), (0, 2)], 1: [(2, 3), (1, 3)]}
    chosen, exact = solver_module._select(cover, False, 10**9, 1)
    assert not exact
    assert chosen  # the greedy-and-pruned result is still returned
    chosen_full, exact_full = solver_module._select(cover, False, 10**9, 10**9)
    assert exact_full
    assert len(chosen_full) <= len(chosen)


def test_p3_completion_witness_is_not_an_assert(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(solver_module, "_completion_witness", lambda *a, **k: False)
    with pytest.raises(solver_module.SolverInvariantError):
        solve(And((Cond("A"), Cond("B"))), ["A", "B"])
