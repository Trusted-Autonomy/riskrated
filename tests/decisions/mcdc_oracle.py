"""Independent brute-force MC/DC oracle (plan 02 T2b).

Deliberately imports NOTHING from `riskrated`. It re-derives vectors, pair validity, coverability,
irreducibility and (for small inputs) true minimum size straight from the definitions in plan 02
section 5, using different machinery from the solver (tuples of "T"/"F"/"U" and existence of full
completions instead of bit masks).

Trees are nested tuples: ("c", index) | ("not", tree) | ("and", [trees]) | ("or", [trees]).
A vector is (values, outcome) with values a tuple of "T" | "F" | "U".
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from itertools import combinations, product
from typing import Any

Tree = Any
Vec = tuple[tuple[str, ...], bool]


def _run(tree: Tree, assign: tuple[bool, ...], short: bool) -> tuple[bool, frozenset[int]]:
    kind = tree[0]
    if kind == "c":
        return assign[tree[1]], frozenset([tree[1]])
    if kind == "not":
        value, seen = _run(tree[1], assign, short)
        return (not value), seen
    seen_all: frozenset[int] = frozenset()
    if kind == "and":
        outcome = True
        for child in tree[1]:
            value, seen = _run(child, assign, short)
            seen_all |= seen
            if not value:
                outcome = False
                if short:
                    break
        return outcome, seen_all
    outcome = False
    for child in tree[1]:
        value, seen = _run(child, assign, short)
        seen_all |= seen
        if value:
            outcome = True
            if short:
                break
    return outcome, seen_all


def full_outcome(tree: Tree, assign: tuple[bool, ...]) -> bool:
    return _run(tree, assign, short=False)[0]


def vectors(tree: Tree, n: int, short: bool) -> set[Vec]:
    result: set[Vec] = set()
    for assign in product((False, True), repeat=n):
        outcome, seen = _run(tree, assign, short)
        if not short:
            seen = frozenset(range(n))
        values = tuple(("T" if assign[j] else "F") if j in seen else "U" for j in range(n))
        result.add((values, outcome))
    return result


def _consistent(full: tuple[bool, ...], vec: Vec) -> bool:
    return all(v == "U" or (v == "T") == full[j] for j, v in enumerate(vec[0]))


def valid_pair(tree: Tree, n: int, i: int, a: Vec, b: Vec, criterion: str, short: bool) -> bool:
    """Is (a, b) a valid pair for condition i? Definitions straight from plan 02 section 5."""
    if a[0][i] == "U" or b[0][i] == "U" or a[0][i] == b[0][i] or a[1] == b[1]:
        return False
    if criterion == "unique-cause":
        if "U" in a[0] or "U" in b[0]:
            return False
        return all(a[0][j] == b[0][j] for j in range(n) if j != i)
    if short:
        # masking: every other condition equal, or unevaluated in at least one vector ...
        for j in range(n):
            if j == i:
                continue
            if a[0][j] != b[0][j] and "U" not in (a[0][j], b[0][j]):
                return False
        # ... and the tree confirms it: some pair of fully evaluated assignments that differ only
        # in condition i, agree with each vector's evaluated values, and reproduce both outcomes.
        for full in product((False, True), repeat=n):
            other = tuple((not x) if j == i else x for j, x in enumerate(full))
            if (
                _consistent(full, a)
                and _consistent(other, b)
                and full_outcome(tree, full) == a[1]
                and full_outcome(tree, other) == b[1]
            ):
                return True
        return False
    # full-evaluation masking: condition i sensitized in both vectors.
    for vec in (a, b):
        assign = tuple(v == "T" for v in vec[0])
        flipped = tuple((not x) if j == i else x for j, x in enumerate(assign))
        if full_outcome(tree, assign) == full_outcome(tree, flipped):
            return False
    return True


def usable_pairs(
    tree: Tree,
    n: int,
    i: int,
    universe: Iterable[Vec],
    criterion: str,
    short: bool,
    infeasible: Callable[[Vec], bool],
) -> list[tuple[Vec, Vec]]:
    pool = [v for v in universe if not infeasible(v)]
    return [
        (a, b)
        for a in pool
        for b in pool
        if a[0][i] == "T" and valid_pair(tree, n, i, a, b, criterion, short)
    ]


def coverable(
    tree: Tree,
    n: int,
    criterion: str,
    short: bool,
    infeasible: Callable[[Vec], bool],
) -> set[int]:
    universe = vectors(tree, n, short)
    return {i for i in range(n) if usable_pairs(tree, n, i, universe, criterion, short, infeasible)}


def satisfies(
    tree: Tree,
    n: int,
    selected: Iterable[Vec],
    criterion: str,
    short: bool,
    need: set[int],
    memo: dict[tuple[int, Vec, Vec], bool] | None = None,
) -> set[int]:
    """Return the subset of `need` conditions that has NO valid pair inside `selected`."""
    chosen = list(selected)
    cache = memo if memo is not None else {}

    def vp(i: int, a: Vec, b: Vec) -> bool:
        key = (i, a, b)
        if key not in cache:
            cache[key] = valid_pair(tree, n, i, a, b, criterion, short)
        return cache[key]

    missing: set[int] = set()
    for i in need:
        ok = any(a[0][i] == "T" and vp(i, a, b) for a in chosen for b in chosen)
        if not ok:
            missing.add(i)
    return missing


def check_result(
    tree: Tree,
    n: int,
    criterion: str,
    short: bool,
    infeasible: Callable[[Vec], bool],
    selected: list[Vec],
    uncovered: set[int],
    claims_minimum: bool,
    exhaustive_limit: int = 16,
) -> list[str]:
    """Return a list of disagreements (empty = the oracle accepts the solver's answer)."""
    problems: list[str] = []
    universe = vectors(tree, n, short)
    for vec in selected:
        if vec not in universe:
            problems.append(f"selected vector {vec} is not reachable")
        elif infeasible(vec):
            problems.append(f"selected vector {vec} is infeasible")
    if len(set(selected)) != len(selected):
        problems.append("selected set has duplicates")

    must = coverable(tree, n, criterion, short, infeasible)
    if uncovered != set(range(n)) - must:
        problems.append(f"uncovered {sorted(uncovered)} != oracle {sorted(set(range(n)) - must)}")
    missing = satisfies(tree, n, selected, criterion, short, must)
    if missing:
        problems.append(f"selected set lacks a valid pair for conditions {sorted(missing)}")

    # irreducible
    for k in range(len(selected)):
        smaller = selected[:k] + selected[k + 1 :]
        if not satisfies(tree, n, smaller, criterion, short, must):
            problems.append(f"vector {selected[k]} is removable: set is not irreducible")

    if claims_minimum:
        pool = sorted(v for v in universe if not infeasible(v))
        if len(pool) > exhaustive_limit:
            pass  # minimum claim not independently verifiable at this size; irreducibility still is
        else:
            memo: dict[tuple[int, Vec, Vec], bool] = {}
            for size in range(len(selected)):
                for subset in combinations(pool, size):
                    if not satisfies(tree, n, subset, criterion, short, must, memo):
                        problems.append(
                            f"claimed minimum {len(selected)} but {size} vectors suffice: {subset}"
                        )
                        return problems
    return problems
