"""MC/DC solver (plan 02 section 5, task T2).

Method: enumerate every assignment of the (distinct) conditions, evaluate the expression tree under
a short-circuit model, and record the resulting *vectors* ``(v_1..v_n, d)`` with ``v_i`` in
``T / F / U`` (``U`` = never evaluated because of short-circuit). Then, per condition, find the
pairs that show it independently affects the outcome, and choose a smallest set of vectors that
contains a pair for every condition that has one.

Pair definitions (plan section 5; bit tricks below are just a fast encoding of these rules):

* **unique-cause pair for c_i**: two feasible vectors, ``v_i`` is T in one and F in the other, all
  other conditions have identical values in both with none ``U``, and the outcome differs.
* **masking pair for c_i** (short-circuit model): two feasible vectors, ``v_i`` evaluated in both
  and different, outcome differs, and for every other condition either the values are equal or it
  is ``U`` in at least one vector. Soundness of the ``U`` rule: an unevaluated condition cannot
  have influenced the outcome of the vector it is unevaluated in, so completing every ``U`` with
  the other vector's value yields two *fully evaluated* vectors that differ only in c_i with the
  same outcomes. `_completion_witness` re-checks exactly that for every pair this module returns.
* **masking pair, full-evaluation model**: nothing is ``U``; c_i must be sensitized in both vectors
  (flipping c_i alone flips the outcome) and the outcomes must differ.

The returned set is **irreducible** (no vector can be dropped without losing the pair of some
condition). It is called **minimum** only when an exhaustive search finished within its budget.
This module imports nothing but `riskrated.decisions.ir`; its independent oracle lives in
``tests/decisions/mcdc_oracle.py`` and imports nothing from the package.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from enum import StrEnum

from riskrated.decisions.ir import And, Cond, Expr, Not, leaf_ids

DEFAULT_CONDITION_CAP = 12
HARD_CONDITION_CAP = 16
PAIR_MATERIALIZE_LIMIT = 20_000
SEARCH_NODE_BUDGET = 200_000
SEARCH_WORK_BUDGET = 4_000_000

T = "T"
F = "F"
U = "U"


class Criterion(StrEnum):
    MASKING = "masking"
    UNIQUE_CAUSE = "unique-cause"


class EvalModel(StrEnum):
    """The language's evaluation semantics for boolean operators."""

    SHORT_CIRCUIT = "short-circuit"
    FULL_EVALUATION = "full-evaluation"


class Feasibility(StrEnum):
    FEASIBLE = "feasible"
    INFEASIBLE = "infeasible-by-coupling"
    UNKNOWN = "unknown"


class ConditionCapExceeded(ValueError):
    """The decision has more distinct conditions than the configured cap (plan 10a)."""


@dataclass(frozen=True, slots=True)
class Vector:
    values: tuple[str, ...]  # per condition, in condition order: "T" | "F" | "U"
    outcome: bool

    def sort_key(self) -> tuple[tuple[int, ...], int]:
        order = {T: 0, F: 1, U: 2}
        return tuple(order[v] for v in self.values), (0 if self.outcome else 1)


FeasibilityFn = Callable[[Vector], tuple[Feasibility, str]]


@dataclass(frozen=True, slots=True)
class VectorInfo:
    vector: Vector
    feasibility: Feasibility
    note: str


@dataclass(frozen=True, slots=True)
class PairChoice:
    condition: str
    true_vector: int  # index into SolveResult.universe (condition is T)
    false_vector: int  # index into SolveResult.universe (condition is F)
    uses_unknown: bool


@dataclass(frozen=True, slots=True)
class Uncovered:
    condition: str
    reason: str


@dataclass(frozen=True, slots=True)
class SolveResult:
    condition_ids: tuple[str, ...]
    model: EvalModel
    criterion_requested: Criterion
    criterion_applied: Criterion
    universe: tuple[VectorInfo, ...]
    selected: tuple[int, ...]  # indices into universe, canonical order; rank + 1 is the v-number
    pairs: tuple[PairChoice, ...]
    uncovered: tuple[Uncovered, ...]
    minimality: str  # "minimum" | "irreducible"
    notes: tuple[str, ...]

    def selected_vectors(self) -> list[Vector]:
        return [self.universe[i].vector for i in self.selected]

    def vector_label(self, universe_index: int) -> str | None:
        if universe_index in self.selected:
            return f"v{self.selected.index(universe_index) + 1}"
        return None


# --------------------------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------------------------

_Node = tuple[object, ...]


def _compile(expr: Expr, index: dict[str, int]) -> _Node:
    if isinstance(expr, Cond):
        return ("c", index[expr.id])
    if isinstance(expr, Not):
        return ("not", _compile(expr.child, index))
    kind = "and" if isinstance(expr, And) else "or"
    return (kind, tuple(_compile(c, index) for c in expr.children))


def _eval(node: _Node, assign: int, short_circuit: bool, ev: list[int]) -> bool:
    """Evaluate under `assign` (bit j = condition j); `ev[0]` accumulates the evaluated set."""
    kind = node[0]
    if kind == "c":
        j = node[1]
        assert isinstance(j, int)
        ev[0] |= 1 << j
        return bool(assign >> j & 1)
    if kind == "not":
        child = node[1]
        assert isinstance(child, tuple)
        return not _eval(child, assign, short_circuit, ev)
    children = node[1]
    assert isinstance(children, tuple)
    if kind == "and":
        result = True
        for child in children:
            if not _eval(child, assign, short_circuit, ev):
                result = False
                if short_circuit:
                    return False
        return result
    result = False
    for child in children:
        if _eval(child, assign, short_circuit, ev):
            result = True
            if short_circuit:
                return True
    return result


# A raw vector: (evaluated-mask, values-mask restricted to evaluated, outcome)
_Raw = tuple[int, int, bool]


def _enumerate(tree: _Node, n: int, model: EvalModel) -> list[_Raw]:
    short = model is EvalModel.SHORT_CIRCUIT
    seen: dict[_Raw, None] = {}
    for assign in range(1 << n):
        ev = [0]
        outcome = _eval(tree, assign, short, ev)
        if not short:
            ev[0] = (1 << n) - 1
        seen.setdefault((ev[0], assign & ev[0], outcome), None)
    return list(seen)


def _to_vector(raw: _Raw, n: int) -> Vector:
    ev, val, out = raw
    values = tuple((T if val >> j & 1 else F) if ev >> j & 1 else U for j in range(n))
    return Vector(values, out)


# --------------------------------------------------------------------------------------------
# Pairs
# --------------------------------------------------------------------------------------------


def _pair_ok(
    a: _Raw,
    b: _Raw,
    i: int,
    criterion: Criterion,
    model: EvalModel,
    full: int,
    sens: Callable[[_Raw, int], bool],
) -> bool:
    bit = 1 << i
    if not (a[0] & bit and b[0] & bit):
        return False
    diff = a[1] ^ b[1]
    if not diff & bit or a[2] == b[2]:
        return False
    if criterion is Criterion.UNIQUE_CAUSE:
        return a[0] == full and b[0] == full and diff == bit
    if model is EvalModel.SHORT_CIRCUIT:
        return (a[0] & b[0] & diff & ~bit) == 0
    return sens(a, i) and sens(b, i)


def _completion_witness(a: _Raw, b: _Raw, i: int, tree: _Node, n: int) -> bool:
    """Re-derive pair soundness structurally: complete every unevaluated condition with the other
    vector's value (or F when unevaluated in both) and check the two *fully evaluated* completions
    differ only in condition i and have the recorded, different, outcomes."""

    def complete(x: _Raw, y: _Raw) -> int:
        value = 0
        for j in range(n):
            source = x if x[0] >> j & 1 else y
            if source[0] >> j & 1:
                value |= (source[1] >> j & 1) << j
        return value

    ca, cb = complete(a, b), complete(b, a)
    if ca ^ cb != 1 << i:
        return False
    ev = [0]
    ra = _eval(tree, ca, False, ev)
    rb = _eval(tree, cb, False, ev)
    return ra == a[2] and rb == b[2] and ra != rb


# --------------------------------------------------------------------------------------------
# Selection
# --------------------------------------------------------------------------------------------


def _greedy(cover: dict[int, list[tuple[int, int]]], order: list[int]) -> set[int]:
    chosen: set[int] = set()
    for c in order:
        pairs = cover[c]
        if any(a in chosen and b in chosen for a, b in pairs):
            continue
        best = min(pairs, key=lambda p: (len({p[0], p[1]} - chosen), p))
        chosen |= {best[0], best[1]}
    return chosen


def _prune(chosen: set[int], cover: dict[int, list[tuple[int, int]]]) -> set[int]:
    result = set(chosen)
    for v in sorted(result, reverse=True):
        trial = result - {v}
        if all(any(a in trial and b in trial for a, b in ps) for ps in cover.values()):
            result = trial
    return result


class _Abort(Exception):
    pass


class SolverInvariantError(RuntimeError):
    """The solver's own soundness re-check failed. Never expected; never to be swallowed."""


def _select(
    cover: dict[int, list[tuple[int, int]]], truncated: bool, budget: int, work_budget: int
) -> tuple[set[int], bool]:
    """Return (vector index set, proven_minimum).

    The exhaustive search stops (result stays irreducible, not proven minimum) after `budget`
    nodes or after `work_budget` pair comparisons, whichever comes first: a node costs time
    proportional to the pair lists, so a node budget alone is not a time bound."""
    if not cover:
        return set(), True
    order = sorted(cover, key=lambda c: (len(cover[c]), c))
    best = sorted(_prune(_greedy(cover, order), cover))
    nodes = 0
    work = 0
    visited: set[frozenset[int]] = set()

    def first_uncovered(s: frozenset[int]) -> int | None:
        nonlocal work
        for c in order:
            work += len(cover[c])
            if not any(a in s and b in s for a, b in cover[c]):
                return c
        return None

    def dfs(s: frozenset[int]) -> None:
        nonlocal nodes, best
        if s in visited:
            return
        visited.add(s)
        nodes += 1
        if nodes > budget or work > work_budget:
            raise _Abort
        c = first_uncovered(s)
        if c is None:
            ordered = sorted(s)
            if len(ordered) < len(best) or (len(ordered) == len(best) and ordered < best):
                best = ordered
            return
        if len(s) + 1 > len(best):
            return
        for a, b in cover[c]:
            grown = s | {a, b}
            if len(grown) > len(best):
                continue
            dfs(grown)

    exact = not truncated
    try:
        dfs(frozenset())
    except _Abort:
        exact = False
    return set(best), exact


# --------------------------------------------------------------------------------------------
# Public entry points
# --------------------------------------------------------------------------------------------


def enumerate_vectors(
    expr: Expr, condition_ids: Sequence[str], model: EvalModel = EvalModel.SHORT_CIRCUIT
) -> list[Vector]:
    """Every distinct reachable vector, in canonical order."""
    ids = list(condition_ids)
    index = {cid: j for j, cid in enumerate(ids)}
    tree = _compile(expr, index)
    vectors = [_to_vector(r, len(ids)) for r in _enumerate(tree, len(ids), model)]
    return sorted(vectors, key=Vector.sort_key)


def independence_pairs(
    expr: Expr,
    condition_ids: Sequence[str],
    vectors: Sequence[Vector],
    *,
    criterion: Criterion = Criterion.MASKING,
    model: EvalModel = EvalModel.SHORT_CIRCUIT,
) -> dict[str, tuple[tuple[int, int], ...]]:
    """Independence pairs found among the GIVEN vectors, by condition id.

    Each pair is `(index_of_true_side, index_of_false_side)` into `vectors`, judged by the same
    rule `solve` uses (`_pair_ok`, so masking, unique-cause and the full-evaluation model agree
    with the required set). A condition with no pair is absent from the result. The vectors
    must be reachable vectors of `expr` (as `enumerate_vectors` returns them); this does not
    check that.
    """
    ids = list(condition_ids)
    n = len(ids)
    index = {cid: j for j, cid in enumerate(ids)}
    tree = _compile(expr, index)
    full = (1 << n) - 1
    short = model is EvalModel.SHORT_CIRCUIT
    raws: list[_Raw] = []
    for vec in vectors:
        ev = sum(1 << j for j, v in enumerate(vec.values) if v != U)
        val = sum(1 << j for j, v in enumerate(vec.values) if v == T)
        raws.append((ev, val, vec.outcome))

    def sens(raw: _Raw, i: int) -> bool:
        return _eval(tree, raw[1] ^ (1 << i), short, [0]) != raw[2]

    found: dict[str, tuple[tuple[int, int], ...]] = {}
    for i, cid in enumerate(ids):
        bit = 1 << i
        pairs = tuple(
            (a, b)
            for a, ra in enumerate(raws)
            if ra[0] & bit and ra[1] & bit
            for b, rb in enumerate(raws)
            if rb[0] & bit and not rb[1] & bit and _pair_ok(ra, rb, i, criterion, model, full, sens)
        )
        if pairs:
            found[cid] = pairs
    return found


def solve(
    expr: Expr,
    condition_ids: Sequence[str] | None = None,
    *,
    criterion: Criterion = Criterion.MASKING,
    model: EvalModel = EvalModel.SHORT_CIRCUIT,
    feasibility: FeasibilityFn | None = None,
    cap: int = DEFAULT_CONDITION_CAP,
    criterion_requested: Criterion | None = None,
    notes: Sequence[str] = (),
) -> SolveResult:
    ids = list(condition_ids) if condition_ids is not None else leaf_ids(expr)
    n = len(ids)
    if n > min(cap, HARD_CONDITION_CAP):
        raise ConditionCapExceeded(
            f"{n} conditions exceed the cap of {min(cap, HARD_CONDITION_CAP)}"
        )
    if n == 0:
        raise ValueError("a decision needs at least one condition")
    index = {cid: j for j, cid in enumerate(ids)}
    tree = _compile(expr, index)
    full = (1 << n) - 1
    short = model is EvalModel.SHORT_CIRCUIT

    raws = _enumerate(tree, n, model)
    ordered = sorted(raws, key=lambda r: _to_vector(r, n).sort_key())
    vectors = [_to_vector(r, n) for r in ordered]
    infos: list[VectorInfo] = []
    for vec in vectors:
        if feasibility is None:
            infos.append(VectorInfo(vec, Feasibility.FEASIBLE, ""))
        else:
            verdict, note = feasibility(vec)
            infos.append(VectorInfo(vec, verdict, note))

    sens_cache: dict[tuple[_Raw, int], bool] = {}

    def sens(raw: _Raw, i: int) -> bool:
        key = (raw, i)
        if key not in sens_cache:
            ev = [0]
            flipped = _eval(tree, raw[1] ^ (1 << i), short, ev)
            sens_cache[key] = flipped != raw[2]
        return sens_cache[key]

    usable = [k for k, info in enumerate(infos) if info.feasibility is not Feasibility.INFEASIBLE]
    feasible_only = {k for k, info in enumerate(infos) if info.feasibility is Feasibility.FEASIBLE}

    def pairs_for(i: int, pool: Sequence[int]) -> Iterator[tuple[int, int]]:
        bit = 1 << i
        t_side = [k for k in pool if ordered[k][0] & bit and ordered[k][1] & bit]
        f_side = [k for k in pool if ordered[k][0] & bit and not ordered[k][1] & bit]
        if criterion is Criterion.UNIQUE_CAUSE:
            # the only partner differs in this bit alone: look it up instead of trying all pairs
            by_key = {(ordered[k][0], ordered[k][1]): k for k in f_side}
            for a in t_side:
                b = by_key.get((ordered[a][0], ordered[a][1] ^ bit))
                if b is not None and _pair_ok(
                    ordered[a], ordered[b], i, criterion, model, full, sens
                ):
                    yield (a, b)
            return
        if model is EvalModel.FULL_EVALUATION:
            t_side = [k for k in t_side if sens(ordered[k], i)]
            f_side = [k for k in f_side if sens(ordered[k], i)]
        for a in t_side:
            for b in f_side:
                if _pair_ok(ordered[a], ordered[b], i, criterion, model, full, sens):
                    yield (a, b)

    cover: dict[int, list[tuple[int, int]]] = {}
    uses_unknown: dict[int, bool] = {}
    uncovered: list[Uncovered] = []
    truncated = False
    all_idx = list(range(len(ordered)))
    for i, cid in enumerate(ids):
        picked: list[tuple[int, int]] = []
        for pool, unknown_flag in ((sorted(feasible_only), False), (usable, True)):
            picked = []
            for pair in pairs_for(i, pool):
                picked.append(pair)
                if len(picked) >= PAIR_MATERIALIZE_LIMIT:
                    truncated = True
                    break
            if picked:
                uses_unknown[i] = unknown_flag
                break
        if picked:
            cover[i] = picked
            continue
        # Explain why: is there any pair at all if feasibility is ignored?
        any_pair = next(pairs_for(i, all_idx), None)
        if any_pair is None:
            if criterion is Criterion.UNIQUE_CAUSE and short:
                reason = (
                    "no unique-cause pair exists under short-circuit evaluation: every pair "
                    "that flips this condition leaves another condition unevaluated"
                )
            else:
                reason = (
                    "this condition never independently affects the outcome in any reachable "
                    "vector (redundant, or fully masked by the rest of the expression)"
                )
        else:
            blocked = sorted(
                {
                    infos[k].note or str(infos[k].feasibility)
                    for k in any_pair
                    if infos[k].feasibility is Feasibility.INFEASIBLE
                }
            )
            reason = "every pair depends on a vector that is infeasible by coupling: " + "; ".join(
                blocked
            )
        uncovered.append(Uncovered(cid, reason))

    chosen, exact = _select(cover, truncated, SEARCH_NODE_BUDGET, SEARCH_WORK_BUDGET)
    selected = tuple(sorted(chosen))
    pair_choices: list[PairChoice] = []
    for i in sorted(cover):
        for a, b in cover[i]:
            if a in chosen and b in chosen:
                pair_choices.append(PairChoice(ids[i], a, b, uses_unknown[i]))
                break

    if criterion is Criterion.MASKING and short:  # every pair returned must be structurally sound
        for choice in pair_choices:
            i = index[choice.condition]
            if not _completion_witness(
                ordered[choice.true_vector], ordered[choice.false_vector], i, tree, n
            ):
                # not an `assert`: `python -O` must not remove the self-check
                raise SolverInvariantError(
                    f"solver returned a pair for {choice.condition} that fails the completion "
                    "witness"
                )

    return SolveResult(
        condition_ids=tuple(ids),
        model=model,
        criterion_requested=criterion_requested or criterion,
        criterion_applied=criterion,
        universe=tuple(infos),
        selected=selected,
        pairs=tuple(pair_choices),
        uncovered=tuple(uncovered),
        minimality="minimum" if exact else "irreducible",
        notes=tuple(notes),
    )
