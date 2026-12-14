"""Solver tests (T2) and solver-versus-independent-oracle agreement (T2b)."""

from __future__ import annotations

import time
from itertools import product
from typing import Any

import mcdc_oracle as oracle
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from riskrated.decisions.ir import And, Cond, Expr, Not, Or, condition_label, leaf_ids
from riskrated.decisions.solver import (
    ConditionCapExceeded,
    Criterion,
    EvalModel,
    Feasibility,
    SolveResult,
    Vector,
    enumerate_vectors,
    solve,
)


def to_expr(tree: Any) -> Expr:
    kind = tree[0]
    if kind == "c":
        return Cond(condition_label(tree[1]))
    if kind == "not":
        return Not(to_expr(tree[1]))
    kids = tuple(to_expr(t) for t in tree[1])
    return And(kids) if kind == "and" else Or(kids)


def rows(result: SolveResult) -> set[tuple[str, bool]]:
    return {("".join(v.values), v.outcome) for v in result.selected_vectors()}


A, B, C = Cond("A"), Cond("B"), Cond("C")


# --- classic shapes --------------------------------------------------------------------------


def test_and2_masking_is_the_three_row_short_circuit_table() -> None:
    result = solve(And((A, B)))
    assert rows(result) == {("TT", True), ("TF", False), ("FU", False)}
    assert result.uncovered == ()
    assert result.minimality == "minimum"


def test_or2_masking_is_the_three_row_short_circuit_table() -> None:
    result = solve(Or((A, B)))
    assert rows(result) == {("FF", False), ("TU", True), ("FT", True)}


def test_and3_needs_n_plus_one_vectors() -> None:
    result = solve(And((A, B, C)))
    assert rows(result) == {("TTT", True), ("FUU", False), ("TFU", False), ("TTF", False)}


def test_vector_universe_marks_unevaluated_conditions() -> None:
    values = {"".join(v.values) for v in enumerate_vectors(And((A, B)), ["A", "B"])}
    assert values == {"TT", "TF", "FU"}


def test_not_over_group_is_handled_by_the_tree() -> None:
    result = solve(Not(And((A, B))))
    assert rows(result) == {("TT", False), ("TF", True), ("FU", True)}


def test_unique_cause_is_unavailable_for_the_short_circuited_condition() -> None:
    # B has the fully evaluated pair (TT, TF); A can only be flipped by short-circuiting B.
    result = solve(And((A, B)), criterion=Criterion.UNIQUE_CAUSE)
    assert {u.condition for u in result.uncovered} == {"A"}
    assert "short-circuit" in result.uncovered[0].reason


def test_unique_cause_exists_under_full_evaluation() -> None:
    result = solve(And((A, B)), criterion=Criterion.UNIQUE_CAUSE, model=EvalModel.FULL_EVALUATION)
    assert result.uncovered == ()
    assert rows(result) == {("TT", True), ("TF", False), ("FT", False)}


def test_masking_under_full_evaluation_uses_sensitization() -> None:
    result = solve(Or((A, B)), model=EvalModel.FULL_EVALUATION)
    assert result.uncovered == ()
    assert len(result.selected) == 3


def test_redundant_condition_is_reported_uncovered() -> None:
    # A or (A and B): B never affects the outcome.
    result = solve(Or((A, And((A, B)))))
    assert [u.condition for u in result.uncovered] == ["B"]
    assert "never independently" in result.uncovered[0].reason


def test_identical_condition_repeat_shares_one_condition() -> None:
    # (A and B) or (not A and C): A occurs twice but is one condition.
    result = solve(Or((And((A, B)), And((Not(A), C)))))
    assert result.condition_ids == ("A", "B", "C")
    assert result.uncovered == ()
    # A and (B or A) == A: B is redundant and reported, not silently covered.
    assert [u.condition for u in solve(And((A, Or((B, A))))).uncovered] == ["B"]


def test_infeasible_vectors_route_to_uncovered_with_reason() -> None:
    # x > 0 or x <= 0 : A=F,B=F is infeasible, so neither condition has a feasible pair.
    def feas(v: Vector) -> tuple[Feasibility, str]:
        if v.values == ("F", "F"):
            return Feasibility.INFEASIBLE, "not(x > 0) and not(x <= 0)"
        return Feasibility.FEASIBLE, ""

    result = solve(Or((A, B)), feasibility=feas)
    assert {u.condition for u in result.uncovered} == {"A", "B"}
    assert all("infeasible by coupling" in u.reason for u in result.uncovered)
    assert any(i.feasibility is Feasibility.INFEASIBLE for i in result.universe)


def test_unknown_vectors_are_usable_but_flagged() -> None:
    def feas(v: Vector) -> tuple[Feasibility, str]:
        return Feasibility.UNKNOWN, "relational constraint not analyzed"

    result = solve(And((A, B)), feasibility=feas)
    assert result.uncovered == ()
    assert all(p.uses_unknown for p in result.pairs)


def test_condition_cap_is_enforced() -> None:
    expr = And(tuple(Cond(condition_label(i)) for i in range(13)))
    with pytest.raises(ConditionCapExceeded):
        solve(expr)
    assert solve(expr, cap=13).uncovered == ()


def test_cap_size_decisions_finish_quickly() -> None:
    chain = And(tuple(Cond(condition_label(i)) for i in range(12)))
    mixed = And(
        tuple(
            Or((Cond(condition_label(2 * i)), Cond(condition_label(2 * i + 1)))) for i in range(6)
        )
    )
    start = time.monotonic()
    r1, r2 = solve(chain), solve(mixed)
    assert time.monotonic() - start < 30
    assert len(r1.selected) == 13
    assert r2.uncovered == ()


def test_result_is_deterministic() -> None:
    expr = Or((And((A, B)), And((C, Not(A)))))
    assert solve(expr) == solve(expr)


# --- oracle agreement ------------------------------------------------------------------------


def _check(tree: Any, criterion: Criterion, model: EvalModel, banned: set[Any]) -> list[str]:
    expr = to_expr(tree)
    ids = leaf_ids(expr)
    n = len(ids)
    short = model is EvalModel.SHORT_CIRCUIT

    def feas(v: Vector) -> tuple[Feasibility, str]:
        key = (v.values, v.outcome)
        if key in banned:
            return Feasibility.INFEASIBLE, "banned"
        return Feasibility.FEASIBLE, ""

    result = solve(expr, ids, criterion=criterion, model=model, feasibility=feas)
    selected = [(v.values, v.outcome) for v in result.selected_vectors()]
    uncovered = {ids.index(u.condition) for u in result.uncovered}
    return oracle.check_result(
        tree,
        n,
        criterion.value,
        short,
        lambda vec: vec in banned,
        selected,
        uncovered,
        claims_minimum=result.minimality == "minimum",
    )


def _relabel(tree: Any) -> Any:
    order: dict[int, int] = {}

    def walk(t: Any) -> Any:
        if t[0] == "c":
            return ("c", order.setdefault(t[1], len(order)))
        if t[0] == "not":
            return ("not", walk(t[1]))
        return (t[0], [walk(x) for x in t[1]])

    return walk(tree)


def trees(max_leaf: int) -> st.SearchStrategy[Any]:
    leaf = st.integers(0, max_leaf - 1).map(lambda i: ("c", i))
    return st.recursive(
        leaf,
        lambda inner: st.one_of(
            inner.map(lambda t: ("not", t)),
            st.tuples(st.sampled_from(["and", "or"]), st.lists(inner, min_size=2, max_size=3)),
        ),
        max_leaves=7,
    ).map(_relabel)


CRITERIA = [
    (Criterion.MASKING, EvalModel.SHORT_CIRCUIT),
    (Criterion.UNIQUE_CAUSE, EvalModel.SHORT_CIRCUIT),
    (Criterion.MASKING, EvalModel.FULL_EVALUATION),
    (Criterion.UNIQUE_CAUSE, EvalModel.FULL_EVALUATION),
]


@settings(
    max_examples=300,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
@given(tree=trees(5), which=st.integers(0, 3))
def test_solver_agrees_with_oracle_on_generated_trees(tree: Any, which: int) -> None:
    criterion, model = CRITERIA[which]
    if oracle_leaf_count(tree) > 5:
        return
    assert _check(tree, criterion, model, set()) == []


@settings(
    max_examples=200,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
@given(tree=trees(4), data=st.data())
def test_solver_agrees_with_oracle_under_random_infeasibility(
    tree: Any, data: st.DataObject
) -> None:
    n = oracle_leaf_count(tree)
    universe = sorted(oracle.vectors(tree, n, True))
    banned = set(data.draw(st.lists(st.sampled_from(universe), max_size=3)))
    assert _check(tree, Criterion.MASKING, EvalModel.SHORT_CIRCUIT, banned) == []


def oracle_leaf_count(tree: Any) -> int:
    seen: set[int] = set()

    def walk(t: Any) -> None:
        if t[0] == "c":
            seen.add(t[1])
        elif t[0] == "not":
            walk(t[1])
        else:
            for x in t[1]:
                walk(x)

    walk(tree)
    return len(seen)


def _all_binary_trees(k: int, start: int = 0) -> list[Any]:
    """Every binary and/or tree over leaves start..start+k-1 in order, leaves optionally negated."""
    if k == 1:
        leaf = ("c", start)
        return [leaf, ("not", leaf)]
    out: list[Any] = []
    for split in range(1, k):
        for left in _all_binary_trees(split, start):
            for right in _all_binary_trees(k - split, start + split):
                for op in ("and", "or"):
                    out.append((op, [left, right]))
    return out


@pytest.mark.parametrize("k", [1, 2, 3, 4])
def test_exhaustive_small_trees_agree_with_oracle(k: int) -> None:
    checked = 0
    for tree in _all_binary_trees(k):
        # full-evaluation vectors at k=4 make the oracle's exhaustive minimum search slow
        for criterion, model in CRITERIA[:2] if k == 4 else CRITERIA[:3]:
            assert _check(tree, criterion, model, set()) == [], (tree, criterion, model)
            checked += 1
    assert checked > 0


def test_exhaustive_trees_with_repeated_conditions_agree_with_oracle() -> None:
    # all and/or shapes over a 3-leaf sequence drawn from 2 distinct conditions
    for seq in product((0, 1), repeat=3):
        for ops in product(("and", "or"), repeat=2):
            for shape in ("left", "right"):
                a, b, c = (("c", i) for i in seq)
                tree = (
                    (ops[1], [(ops[0], [a, b]), c])
                    if shape == "left"
                    else (ops[0], [a, (ops[1], [b, c])])
                )
                tree = _relabel(tree)
                assert _check(tree, Criterion.MASKING, EvalModel.SHORT_CIRCUIT, set()) == []
