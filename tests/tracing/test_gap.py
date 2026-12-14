"""Observation replay, forged-trace rejection and pair logic (checked against the oracle)."""

from __future__ import annotations

import itertools
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from riskrated.decisions.ir import And, Cond, Expr, Not, Or
from riskrated.decisions.solver import Vector
from riskrated.tracing.gap import (
    EventError,
    analyze_decision,
    event_to_vector,
    pair_valid,
    parse_event,
)
from riskrated.tracing.rewriter import DecisionPlan, Leaf
from tests.decisions import mcdc_oracle as oracle


def plan_and() -> DecisionPlan:
    return DecisionPlan(
        k=0,
        decision_id="d",
        path="m.py",
        source_hash="h",
        context="branch",
        leaves=(Leaf(0, "A", "a"), Leaf(1, "B", "b")),
        tree=["and", [["c", 0], ["c", 1]]],
    )


IDS = ["A", "B"]


def vec(text: str) -> Vector:
    return event_to_vector(plan_and(), IDS, parse_event(text))


def test_valid_observations_become_vectors() -> None:
    assert vec("0T,1T>T") == Vector(("T", "T"), True)
    assert vec("0F>F") == Vector(("F", "U"), False)  # B short-circuited: unknown, not false
    assert vec("0T,1F>F") == Vector(("T", "F"), False)


@pytest.mark.parametrize(
    "text, why",
    [
        ("0T>T", "never recorded"),  # B was needed but never recorded
        ("0F,1T>F", "different order or set"),  # B evaluated although A was false
        ("1T,0T>T", "different order or set"),
        ("0T,0T,1T>T", "recorded twice"),
        ("0T,1T>F", "outcome differs"),
        ("0F>T", "outcome differs"),
        ("0T,1T>T!custom-truthiness:Foo", "tainted"),
        ("0?,1T>T", "tainted"),
        ("0T,1T>?", "tainted"),
        ("0T,2T>T", "never recorded"),  # unknown position instead of B
    ],
)
def test_forged_or_garbled_observations_are_rejected(text: str, why: str) -> None:
    with pytest.raises(EventError, match=why):
        vec(text)


@pytest.mark.parametrize("text", ["", ">T", "0T", "0X>T", "T>T", "0T>X", "a0T>T"])
def test_malformed_text_rejected(text: str) -> None:
    with pytest.raises(EventError):
        vec(text)


def test_repeated_condition_must_agree_within_one_evaluation() -> None:
    plan = DecisionPlan(
        k=0,
        decision_id="d",
        path="m.py",
        source_hash="h",
        context="branch",
        leaves=(Leaf(0, "A", "a"), Leaf(1, "A", "a")),
        tree=["or", [["c", 0], ["c", 1]]],
    )
    # a repeated condition that takes two values inside one evaluation is contradictory
    with pytest.raises(EventError, match="different values"):
        event_to_vector(plan, ["A"], parse_event("0F,1T>T"))


# --------------------------------------------------------------------------------------------
# pair_valid against the independent brute-force oracle
# --------------------------------------------------------------------------------------------


def to_expr(tree: Any) -> Expr:
    kind = tree[0]
    if kind == "c":
        return Cond(f"c{tree[1]}")
    if kind == "not":
        return Not(to_expr(tree[1]))
    kids = tuple(to_expr(t) for t in tree[1])
    return And(kids) if kind == "and" else Or(kids)


TREES: list[tuple[Any, int]] = [
    (("and", [("c", 0), ("c", 1)]), 2),
    (("or", [("c", 0), ("c", 1)]), 2),
    (("or", [("c", 0), ("and", [("c", 1), ("c", 2)])]), 3),
    (("and", [("or", [("c", 0), ("c", 1)]), ("c", 2)]), 3),
    (("not", ("and", [("c", 0), ("c", 1)])), 2),
    (("and", [("c", 0), ("or", [("c", 1), ("not", ("and", [("c", 2), ("c", 3)]))])]), 4),
]


def check_against_oracle(tree: Any, n: int) -> int:
    expr = to_expr(tree)
    ids = [f"c{j}" for j in range(n)]
    universe = sorted(oracle.vectors(tree, n, True))
    checked = 0
    for criterion in ("masking", "unique-cause"):
        for i in range(n):
            for a, b in itertools.product(universe, repeat=2):
                if a[0][i] != "T":
                    continue
                want = oracle.valid_pair(tree, n, i, a, b, criterion, True)
                got = pair_valid(
                    expr,
                    ids,
                    i,
                    Vector(a[0], a[1]),
                    Vector(b[0], b[1]),
                    unique_cause=criterion == "unique-cause",
                )
                assert got == want, (tree, criterion, i, a, b)
                checked += 1
    return checked


@pytest.mark.parametrize("tree, n", TREES)
def test_pair_check_agrees_with_oracle_on_known_shapes(tree: Any, n: int) -> None:
    assert check_against_oracle(tree, n) > 0


@st.composite
def random_trees(draw: st.DrawFn) -> tuple[Any, int]:
    n = draw(st.integers(2, 5))
    items: list[Any] = [("c", j) for j in range(n)]
    draw(st.randoms()).shuffle(items)

    def build(parts: list[Any]) -> Any:
        if len(parts) == 1:
            return ("not", parts[0]) if draw(st.booleans()) else parts[0]
        cut = draw(st.integers(1, len(parts) - 1))
        node = (draw(st.sampled_from(["and", "or"])), [build(parts[:cut]), build(parts[cut:])])
        return ("not", node) if draw(st.booleans()) else node

    return build(items), n


@settings(max_examples=80, deadline=None)
@given(random_trees())
def test_pair_check_agrees_with_oracle_on_random_trees(case: tuple[Any, int]) -> None:
    check_against_oracle(*case)


def test_masking_pair_needs_the_completion_witness() -> None:
    # (A and B) or C: A=T B=T ->T and A=F B=U C=F ->F look like an A-pair under the cell rule
    # (B is U on one side) and are one: completing B=T on the false side differs only in A.
    expr = Or((And((Cond("A"), Cond("B"))), Cond("C")))
    ids = ["A", "B", "C"]
    assert pair_valid(
        expr,
        ids,
        0,
        Vector(("T", "T", "U"), True),
        Vector(("F", "U", "F"), False),
        unique_cause=False,
    )
    # but a forged pair whose outcomes the structure cannot produce is refused
    assert not pair_valid(
        expr,
        ids,
        0,
        Vector(("T", "T", "U"), True),
        Vector(("F", "U", "T"), False),
        unique_cause=False,
    )
    assert not pair_valid(
        expr,
        ids,
        0,
        Vector(("T", "F", "F"), False),
        Vector(("F", "U", "F"), True),
        unique_cause=False,
    )


# --------------------------------------------------------------------------------------------
# analyze_decision: who may supply what
# --------------------------------------------------------------------------------------------


def analysis(observed: dict[str, dict[str, int]], bad: frozenset[str] = frozenset()) -> Any:
    expr = And((Cond("A"), Cond("B")))
    return analyze_decision(
        plan=plan_and(),
        expr=expr,
        condition_ids=IDS,
        criterion="masking",
        observed=observed,
        qualify=lambda test, _v: ["disqualified"] if test in bad else [],
        known_tests=lambda label: "@" not in label,
    )


FULL = {
    "t_tt": {"0T,1T>T": 1},
    "t_fu": {"0F>F": 1},
    "t_tf": {"0T,1F>F": 1},
}


def test_pairs_found_from_three_tests() -> None:
    result = analysis(FULL)
    assert [c.status for c in result.conditions] == ["PAIR", "PAIR"]
    assert result.conditions[0].true_tests == ("t_tt",)
    assert result.conditions[0].false_tests == ("t_fu",)


def test_a_disqualified_test_never_supplies_a_vector() -> None:
    result = analysis(FULL, bad={"t_tf"})
    assert [c.status for c in result.conditions] == ["PAIR", "MISSING"]
    dq = [o for o in result.observed if o.disqualified]
    assert dq and dq[0].disqualified[0][0] == "t_tf"


def test_fixture_time_evaluations_do_not_count() -> None:
    observed = {**{k: v for k, v in FULL.items() if k != "t_tf"}, "t_tf@setup": {"0T,1F>F": 3}}
    result = analysis(observed)
    assert result.conditions[1].status == "MISSING"
    assert result.fixture_time_evaluations == 3


def test_rejected_observations_are_counted_not_used() -> None:
    result = analysis({**FULL, "t_bad": {"0T>T": 2, "0F,1T>F": 1}})
    assert sum(result.rejected.values()) == 3
    assert [c.status for c in result.conditions] == ["PAIR", "PAIR"]


def test_one_test_cannot_pair_with_itself_unless_it_really_ran_both_vectors() -> None:
    # a single test that evaluated both vectors (e.g. a loop) legitimately supplies both halves
    result = analysis({"t_loop": {"0T,1T>T": 1, "0F>F": 1, "0T,1F>F": 1}})
    assert [c.status for c in result.conditions] == ["PAIR", "PAIR"]
