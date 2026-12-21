"""Structural gap analysis from observed vectors (plan 04 section 3, task T7).

Input: the raw observations the probes recorded (``"0T,1F>F"`` strings, see the runtime), the
decision's evaluation structure, and a per-test qualification function. Output: per condition either
an independence pair shown by real passing tests or ``MISSING``.

Nothing the runtime wrote is trusted as a vector. Each raw observation is **replayed** against the
expression structure under Python's short-circuit rules: the probes must have fired in exactly the
order the structure prescribes, no condition may be missing or repeated, and the outcome must be the
one the structure computes from the recorded condition values. An observation that fails the replay
is rejected and counted, so a garbled, duplicated, reordered or hand-written observation cannot
become a vector. Pairs are then checked by the masking rule of plan 02 section 5 (or unique-cause
where the lock applied it) **and** by a completion witness: every unevaluated condition is completed
with the other vector's value and the two fully evaluated completions must differ in the condition
alone and produce the two recorded outcomes. `tests/tracing/` re-checks this module against the
brute-force oracle of the decision-engine tests, which shares no code with it.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

from riskrated.decisions.ir import And, Cond, Expr, Not
from riskrated.decisions.solver import F, T, U, Vector
from riskrated.tracing.plan import DecisionPlan, PosTree

REASON_NOT_PASSING = "test did not pass in the traced run"
REASON_PLAIN_MISMATCH = "test did not pass in the uninstrumented run"


class EventError(ValueError):
    """A raw observation is malformed or inconsistent with the decision's structure."""


class FoldFault(Exception):
    """An observation contradicts a literal operand the scan folded out of the decision, or the
    folded expression cannot be evaluated from what was observed. The lock and the tracer then
    disagree about the decision, which is an internal fault, not a bad test: it is never counted
    as an ordinary rejected observation."""


@dataclass(frozen=True, slots=True)
class RawEvent:
    sequence: tuple[tuple[int, bool | None], ...]
    outcome: bool | None
    taints: tuple[str, ...]


def parse_event(text: str) -> RawEvent:
    head, sep, rest = text.partition(">")
    if not sep or not rest:
        raise EventError(f"malformed observation {text!r}")
    taints: tuple[str, ...] = ()
    outcome_char = rest
    if "!" in rest:
        outcome_char, _, taint_text = rest.partition("!")
        taints = tuple(sorted(t for t in taint_text.split("+") if t))
    if outcome_char not in {"T", "F", "?"}:
        raise EventError(f"malformed outcome in {text!r}")
    sequence: list[tuple[int, bool | None]] = []
    for part in head.split(",") if head else []:
        if len(part) < 2 or not part[:-1].isdigit() or part[-1] not in "TF?":
            raise EventError(f"malformed condition record {part!r} in {text!r}")
        value: bool | None = None if part[-1] == "?" else part[-1] == "T"
        sequence.append((int(part[:-1]), value))
    if not sequence:
        raise EventError(f"observation without condition records: {text!r}")
    return RawEvent(tuple(sequence), None if outcome_char == "?" else outcome_char == "T", taints)


def _replay(tree: PosTree, values: Mapping[int, bool], order: list[int]) -> bool:
    kind = tree[0]
    if kind == "c":
        pos = tree[1]
        if pos not in values:
            raise EventError(f"condition at position {pos} was needed but never recorded")
        order.append(pos)
        return values[pos]
    if kind == "not":
        return not _replay(tree[1], values, order)
    if kind == "and":
        for child in tree[1]:
            if not _replay(child, values, order):
                return False
        return True
    for child in tree[1]:
        if _replay(child, values, order):
            return True
    return False


def _folded_outcome(expr: Expr, seen: Mapping[str, bool]) -> bool:
    """The folded expression's outcome under short-circuit rules from the conditions observed.
    It never needs a condition the probes did not record: a literal operand cannot change which
    other operands run. A needed condition that is missing is a `FoldFault`."""
    if isinstance(expr, Cond):
        if expr.id not in seen:
            raise FoldFault(
                f"condition {expr.id} is needed by the folded expression but was never recorded"
            )
        return seen[expr.id]
    if isinstance(expr, Not):
        return not _folded_outcome(expr.child, seen)
    if isinstance(expr, And):
        return all(_folded_outcome(c, seen) for c in expr.children)
    return any(_folded_outcome(c, seen) for c in expr.children)


def event_to_vector(
    plan: DecisionPlan,
    condition_ids: Sequence[str],
    event: RawEvent,
    expr: Expr | None = None,
) -> Vector:
    """Replay `event` against `plan.tree` and return its vector over `condition_ids`.

    The tree is the source's own evaluation structure, literal operands included. When the scan
    folded literals out of the decision (`Leaf.const`), the observation is projected onto the
    remaining conditions: each recorded literal must equal its folded value, and the outcome is the
    folded expression `expr` evaluated on the remaining conditions (for a literal default such as
    `a ?? ''` that is "a real operand was selected", not the always-true value of the whole).

    Raises `EventError` with the reason when the observation is tainted or inconsistent, and
    `FoldFault` when it contradicts the fold."""
    if event.taints:
        raise EventError("tainted: " + ", ".join(event.taints))
    if event.outcome is None or any(v is None for _, v in event.sequence):
        raise EventError("tainted: truthiness unknown")
    values: dict[int, bool] = {}
    for pos, value in event.sequence:
        if pos in values:
            raise EventError(f"condition position {pos} recorded twice in one evaluation")
        assert value is not None
        values[pos] = value
    order: list[int] = []
    expected = _replay(plan.tree, values, order)
    if order != [pos for pos, _ in event.sequence]:
        raise EventError(
            "probes fired in a different order or set than the expression prescribes "
            f"(expected positions {order}, recorded {[p for p, _ in event.sequence]})"
        )
    folded = [leaf for leaf in plan.leaves if leaf.const is not None]
    for leaf in folded:
        if leaf.pos in values and values[leaf.pos] != leaf.const:
            raise FoldFault(
                f"literal operand `{leaf.text}` was folded to {leaf.const} but the probe recorded "
                f"{values[leaf.pos]}"
            )
    if expected != event.outcome:
        raise EventError("recorded outcome differs from the outcome the recorded conditions imply")
    per_cond: dict[str, set[bool]] = {}
    for leaf in plan.leaves:
        if leaf.const is None and leaf.pos in values:
            per_cond.setdefault(leaf.cond, set()).add(values[leaf.pos])
    cells: list[str] = []
    for cid in condition_ids:
        seen = per_cond.get(cid)
        if seen is None:
            cells.append(U)
        elif len(seen) > 1:
            raise EventError(
                f"repeated condition {cid} took different values within one evaluation"
            )
        else:
            cells.append(T if True in seen else F)
    outcome = event.outcome
    if folded:
        if expr is None:
            raise FoldFault("the plan has folded literal operands but no folded expression")
        outcome = _folded_outcome(expr, {c: True in v for c, v in per_cond.items()})
        if outcome != event.outcome and not any(leaf.default for leaf in folded):
            raise FoldFault(
                "the folded expression and the source expression disagree on the outcome "
                f"(source {event.outcome}, folded {outcome}) and no literal default explains it"
            )
    return Vector(tuple(cells), outcome)


# --------------------------------------------------------------------------------------------
# Pairs
# --------------------------------------------------------------------------------------------


def _full(expr: Expr, assign: Mapping[str, bool]) -> bool:
    if isinstance(expr, Cond):
        return assign[expr.id]
    if isinstance(expr, Not):
        return not _full(expr.child, assign)
    if isinstance(expr, And):
        return all(_full(c, assign) for c in expr.children)
    return any(_full(c, assign) for c in expr.children)


def pair_valid(
    expr: Expr,
    condition_ids: Sequence[str],
    index: int,
    a: Vector,
    b: Vector,
    *,
    unique_cause: bool,
) -> bool:
    """Is (a, b) an independence pair for condition `index` (a has it T, b has it F)?"""
    if a.values[index] != T or b.values[index] != F or a.outcome == b.outcome:
        return False
    for j, (x, y) in enumerate(zip(a.values, b.values, strict=True)):
        if j == index:
            continue
        if unique_cause:
            if x == U or y == U or x != y:
                return False
        elif x != U and y != U and x != y:
            return False
    ca: dict[str, bool] = {}
    cb: dict[str, bool] = {}
    for j, cid in enumerate(condition_ids):
        x, y = a.values[j], b.values[j]
        ca[cid] = (x == T) if x != U else (y == T)
        cb[cid] = (y == T) if y != U else (x == T)
    if [c for c in condition_ids if ca[c] != cb[c]] != [condition_ids[index]]:
        return False
    return _full(expr, ca) == a.outcome and _full(expr, cb) == b.outcome


# --------------------------------------------------------------------------------------------
# Per-decision analysis
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class VectorObservation:
    vector: Vector
    qualifying: tuple[str, ...]
    disqualified: tuple[tuple[str, tuple[str, ...]], ...]


@dataclass(frozen=True, slots=True)
class ConditionVerdict:
    condition: str
    status: str  # "PAIR" | "MISSING"
    true_vector: Vector | None = None
    false_vector: Vector | None = None
    true_tests: tuple[str, ...] = ()
    false_tests: tuple[str, ...] = ()
    solver_note: str = ""


@dataclass(frozen=True, slots=True)
class RequiredVector:
    label: str
    vector: Vector
    feasibility: str
    qualifying: tuple[str, ...]

    @property
    def covered(self) -> bool:
        return bool(self.qualifying)


@dataclass(slots=True)
class DecisionTrace:
    decision_id: str
    condition_ids: tuple[str, ...]
    criterion: str
    observed: list[VectorObservation] = field(default_factory=list)
    required: list[RequiredVector] = field(default_factory=list)
    conditions: list[ConditionVerdict] = field(default_factory=list)
    rejected: dict[str, int] = field(default_factory=dict)
    faults: list[str] = field(default_factory=list)  # fold contradictions: internal, never ordinary
    fixture_time_evaluations: int = 0
    evaluations: int = 0

    @property
    def all_conditions_paired(self) -> bool:
        return bool(self.conditions) and all(c.status == "PAIR" for c in self.conditions)


Qualify = Callable[[str, Vector], Sequence[str]]
EventReason = Callable[[str, str], Sequence[str]]


def analyze_decision(
    *,
    plan: DecisionPlan,
    expr: Expr,
    condition_ids: Sequence[str],
    criterion: str,
    observed: Mapping[str, Mapping[str, int]],
    qualify: Qualify,
    required_vectors: Sequence[tuple[str, Vector, str]] = (),
    uncoverable: Mapping[str, str] | None = None,
    known_tests: Callable[[str], bool] = lambda _t: True,
    event_reason: EventReason = lambda _t, _e: (),
) -> DecisionTrace:
    """`observed`: test label -> raw observation text -> count. `qualify(test, vector)` returns the
    reasons the test may NOT supply that vector (empty = qualifies); `event_reason(test, text)` does
    the same per raw observation (flake reproduction). A test supplies a vector when at least one of
    its observations of that vector qualifies."""
    trace = DecisionTrace(plan.decision_id, tuple(condition_ids), criterion)
    by_vector: dict[Vector, dict[str, list[str]]] = {}
    for label, events in sorted(observed.items()):
        is_test = known_tests(label)
        for text, count in sorted(events.items()):
            trace.evaluations += count
            if not is_test:
                trace.fixture_time_evaluations += count
                continue
            try:
                vector = event_to_vector(plan, condition_ids, parse_event(text), expr)
            except FoldFault as exc:
                trace.faults.append(str(exc))
                continue
            except EventError as exc:
                key = str(exc).split(" (")[0]
                trace.rejected[key] = trace.rejected.get(key, 0) + count
                continue
            reasons = [*qualify(label, vector), *event_reason(label, text)]
            slot = by_vector.setdefault(vector, {})
            if label not in slot or not reasons:
                slot[label] = reasons
    for vector in sorted(by_vector, key=Vector.sort_key):
        per_test = by_vector[vector]
        trace.observed.append(
            VectorObservation(
                vector,
                tuple(sorted(t for t, r in per_test.items() if not r)),
                tuple(sorted((t, tuple(r)) for t, r in per_test.items() if r)),
            )
        )
    qualifying = {o.vector: o.qualifying for o in trace.observed if o.qualifying}
    unique = criterion == "unique-cause"
    notes = uncoverable or {}
    for index, cid in enumerate(condition_ids):
        verdict = ConditionVerdict(cid, "MISSING", solver_note=notes.get(cid, ""))
        found = False
        for va in sorted(qualifying, key=Vector.sort_key):
            if found:
                break
            for vb in sorted(qualifying, key=Vector.sort_key):
                if pair_valid(expr, condition_ids, index, va, vb, unique_cause=unique):
                    verdict = ConditionVerdict(
                        cid, "PAIR", va, vb, qualifying[va], qualifying[vb], notes.get(cid, "")
                    )
                    found = True
                    break
        trace.conditions.append(verdict)
    for label, vector, feasibility in required_vectors:
        trace.required.append(
            RequiredVector(label, vector, feasibility, qualifying.get(vector, ()))
        )
    return trace


def vector_text(vector: Vector, condition_ids: Sequence[str]) -> str:
    cells = " ".join(f"{c}={v}" for c, v in zip(condition_ids, vector.values, strict=True))
    return f"{cells} -> {'T' if vector.outcome else 'F'}"
