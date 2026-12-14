"""`independence_pairs`: the same pair rule `solve` uses, applied to a GIVEN set of vectors."""

from __future__ import annotations

from riskrated.decisions.ir import And, Cond, Or
from riskrated.decisions.solver import (
    Criterion,
    Vector,
    enumerate_vectors,
    independence_pairs,
    solve,
)

EXPR = And((Cond("A"), Or((Cond("B"), Cond("C")))))  # A and (B or C)
IDS = ["A", "B", "C"]


def vec(values: str, outcome: bool) -> Vector:
    return Vector(tuple(values), outcome)  # type: ignore[arg-type]


def test_the_solvers_own_selection_pairs_every_condition() -> None:
    result = solve(EXPR, IDS)
    chosen = [result.universe[i].vector for i in result.selected]
    assert set(independence_pairs(EXPR, IDS, chosen)) == set(IDS)


def test_a_condition_without_a_partner_has_no_pair() -> None:
    declared = [vec("TTU", True), vec("TFF", False), vec("FUU", False)]
    pairs = independence_pairs(EXPR, IDS, declared)
    assert set(pairs) == {"A", "B"}  # C needs TFT -> T against TFF -> F
    assert pairs["B"] == ((0, 1),)  # (index of the true side, index of the false side)


def test_masking_is_at_least_as_permissive_as_unique_cause() -> None:
    universe = enumerate_vectors(EXPR, IDS)
    masking = independence_pairs(EXPR, IDS, universe, criterion=Criterion.MASKING)
    unique = independence_pairs(EXPR, IDS, universe, criterion=Criterion.UNIQUE_CAUSE)
    for cid, pairs in unique.items():
        assert set(pairs) <= set(masking[cid])
    declared = [vec("TTU", True), vec("FUU", False)]
    assert "A" in independence_pairs(EXPR, IDS, declared, criterion=Criterion.MASKING)


def test_empty_and_outcome_mismatch_give_no_pairs() -> None:
    assert independence_pairs(EXPR, IDS, []) == {}
    same_outcome = [vec("TTU", True), vec("TFT", True)]
    assert independence_pairs(EXPR, IDS, same_outcome) == {}
