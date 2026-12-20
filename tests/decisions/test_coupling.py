"""T7: coupling classes, infeasible vectors, and the criterion fallback."""

from __future__ import annotations

import pytest

from riskrated.decisions import analyzer_python as ap
from riskrated.decisions.engine import Config, DecisionAnalysis, analyze_decision
from riskrated.decisions.solver import Criterion, Feasibility


def analyze(expr: str, criterion: Criterion = Criterion.MASKING) -> DecisionAnalysis:
    (d,) = ap.extract(f"def f():\n    if {expr}:\n        pass\n", "t.py")
    return analyze_decision(d, Config(criterion=criterion))


def table(a: DecisionAnalysis) -> dict[str, tuple[bool, Feasibility]]:
    assert a.result is not None
    out: dict[str, tuple[bool, Feasibility]] = {}
    for i in a.result.selected:
        info = a.result.universe[i]
        out["".join(info.vector.values)] = (info.vector.outcome, info.feasibility)
    return out


def not_selected_non_feasible(a: DecisionAnalysis) -> dict[str, Feasibility]:
    assert a.result is not None
    return {
        "".join(u.vector.values): u.feasibility
        for j, u in enumerate(a.result.universe)
        if j not in a.result.selected and u.feasibility is not Feasibility.FEASIBLE
    }


@pytest.mark.parametrize(
    ("expr", "coupling_class"),
    [
        ("a and b", "uncoupled"),
        ("a > 0 and b > 0", "uncoupled"),
        ("account is None or account.status != 'active'", "shared-variable"),
        ("x == 1 or x == 2", "value-coupled"),
        ("x > 5 and x < 3", "value-coupled"),
        ("f(x) and f(x)", "identical-condition-repeat"),
    ],
)
def test_coupling_class(expr: str, coupling_class: str) -> None:
    assert analyze(expr).coupling.coupling_class == coupling_class


@pytest.mark.parametrize(
    ("expr", "vector"),
    [
        ("x > 5 and x < 3", "TT"),
        ("x == 1 and x == 2", "TT"),
        ("x in (1, 2) and x == 3", "TT"),
        ("s == 'a' or s != 'a'", "FF"),
        ("x == 1 or x != 1", "FF"),
        ("a == b and a != b", "TT"),
    ],
)
def test_contradictory_vector_is_reported_infeasible_with_its_constraint(
    expr: str, vector: str
) -> None:
    a = analyze(expr)
    assert not_selected_non_feasible(a).get(vector) is Feasibility.INFEASIBLE
    assert a.result is not None
    info = next(u for u in a.result.universe if "".join(u.vector.values) == vector)
    assert info.note, "an infeasible vector must say which constraint rules it out"
    # No selected vector may be infeasible.
    assert all(f is not Feasibility.INFEASIBLE for _, f in table(a).values())


def test_conditions_that_cannot_be_independent_are_uncovered_with_the_reason() -> None:
    a = analyze("x == 1 or x != 1")
    assert a.result is not None
    assert {u.condition for u in a.result.uncovered} == {"A", "B"}
    assert all("infeasible by coupling" in u.reason for u in a.result.uncovered)


def test_partially_coupled_decision_still_covers_what_it_can() -> None:
    a = analyze("x > 5 and x > 3")
    assert a.result is not None
    assert table(a) == {"TT": (True, Feasibility.FEASIBLE), "FU": (False, Feasibility.FEASIBLE)}
    assert [u.condition for u in a.result.uncovered] == ["B"]


def test_none_check_followed_by_dereference_in_and_is_infeasible() -> None:
    a = analyze("x is None and x.foo")
    non_feasible = not_selected_non_feasible(a)
    assert non_feasible == {"TT": Feasibility.INFEASIBLE, "TF": Feasibility.INFEASIBLE}


def test_guarded_dereference_is_the_normal_feasible_idiom() -> None:
    a = analyze("x is None or x.foo")
    assert set(table(a)) == {"TU", "FT", "FF"}
    assert all(f is Feasibility.FEASIBLE for _, f in table(a).values())


def test_integer_only_unknown_is_not_silently_called_feasible_or_infeasible() -> None:
    a = analyze("x > 0 and x < 1")
    assert table(a)["TT"][1] is Feasibility.UNKNOWN
    assert a.result is not None and a.result.uncovered == ()


def test_transitive_relation_chain_is_unknown_not_claimed() -> None:
    a = analyze("a < b and b < c and c < a")
    assert table(a)["TTT"][1] is Feasibility.UNKNOWN


def test_a_three_condition_value_coupling_is_visible_but_does_not_block_vectors() -> None:
    a = analyze("lic.p and lic.p != '*' and lic.p != r.p")
    assert a.coupling.coupling_class == "value-coupled"
    assert all(f is Feasibility.FEASIBLE for _, f in table(a).values())


@pytest.mark.parametrize(
    "expr",
    ["account is None or account.status != 'active'", "x == 1 or x == 2", "f(x) and f(x)"],
)
def test_unique_cause_falls_back_to_masking_on_coupled_decisions_and_says_so(expr: str) -> None:
    a = analyze(expr, Criterion.UNIQUE_CAUSE)
    assert a.result is not None
    assert a.result.criterion_requested is Criterion.UNIQUE_CAUSE
    assert a.result.criterion_applied is Criterion.MASKING
    assert any("masking MC/DC applied" in n for n in a.result.notes)


def test_unique_cause_is_kept_on_uncoupled_decisions() -> None:
    a = analyze("a and b", Criterion.UNIQUE_CAUSE)
    assert a.result is not None
    assert a.result.criterion_applied is Criterion.UNIQUE_CAUSE
    assert a.result.notes == ()
    assert [u.condition for u in a.result.uncovered] == ["A"]


def test_condition_cap_overflow_is_reported_not_truncated() -> None:
    (d,) = ap.extract("def f(a, b, c):\n    if a and b and c:\n        pass\n", "t.py")
    a = analyze_decision(d, Config(cap=2))
    assert a.result is None and a.skipped_reason is not None and "cap" in a.skipped_reason


def test_condition_text_with_a_foreign_literal_suffix_does_not_warn() -> None:
    import warnings

    from riskrated.decisions.coupling import atom_of

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert atom_of("handle == - 1isize").kind == "opaque"
    assert not caught
