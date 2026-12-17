"""Python merged assigned booleans (`ok = a and b` ... `if ok:`) are traced at the assignment.

Rewrite level: every traceable shape is instrumented, behaves like the original, and records one
evaluation whose outcome is what the reader tested (negated for `not ok`); every unsound shape stays
not traceable with its own reason; a merge claim the analyzer should not have made is refused by the
rewriter's own proof (forged decisions). The end-to-end run (real pytest, real gate) is in
`test_e2e_py_merged.py`.
"""

from __future__ import annotations

import ast
import builtins
import dataclasses
import itertools
import os
from collections.abc import Iterator
from typing import Any

import pytest

from riskrated.decisions.analyzer_python import extract
from riskrated.decisions.ir import Decision, Span
from riskrated.tracing.gap import EventError, event_to_vector, parse_event
from riskrated.tracing.hook import riskrated_trace_runtime as rt
from riskrated.tracing.plan import RewriteResult
from riskrated.tracing.rewriter import Mutation, rewrite_source, strip_probes


@pytest.fixture(autouse=True)
def runtime() -> Iterator[None]:
    rt._counts.clear()
    rt._open.clear()
    rt._anomalies.clear()
    rt.set_current("T")
    setattr(builtins, "__rr_rt__", rt)  # noqa: B010
    yield
    delattr(builtins, "__rr_rt__")
    rt.set_current(rt.OUTSIDE)


def instrument(
    source: str, decisions: list[Decision] | None = None
) -> tuple[str, list[Decision], RewriteResult]:
    decisions = extract(source, "m.py") if decisions is None else decisions
    k_of = {d.id: i for i, d in enumerate(sorted(decisions, key=lambda d: d.id))}
    result = rewrite_source(source, decisions, k_of)
    rt.configure({p.k: (os.path.realpath("m.py"), p.line_start, p.line_end) for p in result.plans})
    return result.source, decisions, result


def load(source: str) -> dict[str, Any]:
    ns: dict[str, Any] = {"__name__": "m"}
    exec(compile(source, "m.py", "exec"), ns)  # noqa: S102
    return ns


def reason(source: str, decisions: list[Decision] | None = None) -> str:
    _, found, result = instrument(source, decisions)
    assert found and not result.plans, "expected the decision to be refused"
    assert len(result.untraceable) == 1
    return next(iter(result.untraceable.values()))


class Spy:
    """Operand whose truthiness is observable: logs every __bool__ call."""

    def __init__(self, name: str, value: bool, log: list[str]) -> None:
        self.name, self.value, self.log = name, value, log

    def __bool__(self) -> bool:
        self.log.append(self.name)
        return self.value


# --------------------------------------------------------------------------------------------
# Traceable shapes. Each function returns something truthy exactly when the reader's whole test
# (including its `not`s) is true; an `assert` shape is true when it does not raise.
# --------------------------------------------------------------------------------------------

BODY = "    ok = a and b\n"
SHAPES = {
    "if": (BODY + "    if ok:\n        return 1\n    return 0\n", False),
    "if-not": (BODY + "    if not ok:\n        return 1\n    return 0\n", True),
    "if-not-not": (BODY + "    if not not ok:\n        return 1\n    return 0\n", False),
    "if-not-parens": (BODY + "    if (not (ok)):\n        return 1\n    return 0\n", True),
    "return": (BODY + "    return ok\n", False),
    "return-not": (BODY + "    return not ok\n", True),
    "assert": (BODY + "    assert ok\n    return 1\n", False),
    "assert-not": (BODY + "    assert not ok, 'x'\n    return 1\n", True),
    "ternary-return": (BODY + "    return 1 if ok else 0\n", False),
    "ternary-not-return": (BODY + "    return 1 if not ok else 0\n", True),
    "ternary-assign": (BODY + "    y = 1 if not ok else 0\n    return y\n", True),
    "ternary-assign-plain": (BODY + "    y = 1 if ok else 0\n    return y\n", False),
    "pass-between": (BODY + "    pass\n    if ok:\n        return 1\n    return 0\n", False),
    "constants-between": (
        BODY + "    x = 1\n    'text'\n    pass\n    if not ok:\n        return 1\n    return 0\n",
        True,
    ),
    "annotated": ("    ok: bool = a and b\n    if not ok:\n        return 1\n    return 0\n", True),
    "in-loop": (
        "    for _ in range(1):\n        ok = a and b\n        if not ok:\n            return 1\n"
        "    return 0\n",
        True,
    ),
    "in-branch-body": (
        "    if True:\n        ok = a and b\n        if ok:\n            return 1\n    return 0\n",
        False,
    ),
    "in-try": (
        "    try:\n        ok = a and b\n        if ok:\n            return 1\n"
        "    except KeyError:\n        return 0\n    return 0\n",
        False,
    ),
    "in-with": (
        "    import contextlib\n    with contextlib.nullcontext():\n        ok = a and b\n"
        "        if not ok:\n            return 1\n    return 0\n",
        True,
    ),
    "or": ("    ok = a or b\n    if not ok:\n        return 1\n    return 0\n", True),
    "mixed": (
        "    ok = (a and b) or not a\n    if not ok:\n        return 1\n    return 0\n",
        True,
    ),
    "chain": ("    ok = 0 <= a <= 10\n    if not ok:\n        return 1\n    return 0\n", True),
    "chain-in-boolop": (
        "    ok = 0 <= a <= 10 and b\n    if ok:\n        return 1\n    return 0\n",
        False,
    ),
}
INPUTS = [(a, b) for a in (0, 1, 5, 11, "", "x") for b in (0, 1, 7, "", "y")]
NUMERIC = [(a, b) for a in (-1, 0, 5, 10, 11) for b in (0, 1, "", "y")]


def func(body: str) -> str:
    return "def f(a, b):\n" + body


@pytest.mark.parametrize("name", sorted(SHAPES))
def test_shape_is_traced_and_behaves_like_the_original(name: str) -> None:
    body, negated = SHAPES[name]
    source = func(body)
    new_source, decisions, result = instrument(source)
    assert result.untraceable == {}, result.untraceable
    (decision,) = decisions
    assert decision.merged_from
    (plan,) = result.plans
    assert new_source.count("\n") == source.count("\n")  # no line added or removed
    assert ast.dump(strip_probes(ast.parse(new_source))) == ast.dump(ast.parse(source))
    assert ("__rr_rt__.ovn(" in new_source) == negated
    assert (plan.tree[0] == "not") == negated
    ids = [c.id for c in decision.conditions]
    ns_orig, ns_new = load(source), load(new_source)
    for a, b in NUMERIC if name.startswith("chain") else INPUTS:
        rt._counts.clear()
        rt._open.clear()
        try:
            expected: Any = ("ok", ns_orig["f"](a, b))
        except AssertionError:
            expected = ("raised", None)
        try:
            got: Any = ("ok", ns_new["f"](a, b))
        except AssertionError:
            got = ("raised", None)
        assert got == expected
        truth = expected[0] == "ok" and bool(expected[1])
        events = [e for per_k in rt.snapshot().get("T", {}).values() for e in per_k]
        assert len(events) == 1 and rt._anomalies == {}, (a, b, events)
        # the recorded vector replays against the plan, and its outcome is what the reader tested
        vector = event_to_vector(plan, ids, parse_event(events[0]))
        assert vector.outcome == truth, (name, a, b, events)


def test_ternary_that_is_a_whole_expression_statement_is_traced() -> None:
    _, _, result = instrument(func(BODY + "    1 if ok else 0\n    return 1\n"))
    assert result.untraceable == {} and len(result.plans) == 1


def test_each_probe_shape_records_the_expected_event_text() -> None:
    new_source, _, _ = instrument(func(BODY + "    if not ok:\n        return 1\n    return 0\n"))
    ns = load(new_source)
    ns["f"](1, 1)  # ok truthy -> the reader's `not ok` is false
    ns["f"](0, 1)
    ns["f"](1, 0)
    assert rt.snapshot()["T"]["0"] == {"0T,1T>F": 1, "0F>T": 1, "0T,1F>T": 1}


def test_return_value_is_the_original_object_for_every_probe() -> None:
    new_source, _, _ = instrument(func(BODY + "    return ok\n"))
    a, b = [1], [2]
    assert load(new_source)["f"](a, b) is b
    assert rt.ovn(0, a) is a  # the negating probe hands the object back too


@pytest.mark.parametrize("name", ["if", "if-not", "return", "return-not", "ternary-return"])
def test_custom_truthiness_is_called_as_often_as_in_the_original_and_stays_tainted(
    name: str,
) -> None:
    source = func(SHAPES[name][0])
    new_source, _, _ = instrument(source)
    for av, bv in itertools.product([False, True], repeat=2):
        rt._counts.clear()
        rt._open.clear()
        l1: list[str] = []
        l2: list[str] = []
        r1 = load(source)["f"](Spy("a", av, l1), Spy("b", bv, l1))
        r2 = load(new_source)["f"](Spy("a", av, l2), Spy("b", bv, l2))
        assert (type(r1), l1) == (type(r2), l2)  # the same __bool__ calls, in the same order
        events = [e for per_k in rt.snapshot()["T"].values() for e in per_k]
        assert len(events) == 1 and "!custom-truthiness:Spy" in events[0], events
    # a tainted evaluation never becomes a vector
    plan = instrument(source)[2].plans[0]
    with pytest.raises(EventError, match="tainted"):
        event_to_vector(plan, ["A", "B"], parse_event("0?,1?>?!custom-truthiness:Spy"))


def test_negating_probe_taints_what_it_cannot_read_safely() -> None:
    new_source, _, _ = instrument(func(BODY + "    if not ok:\n        return 1\n    return 0\n"))
    log: list[str] = []
    load(new_source)["f"](1, Spy("b", True, log))
    (event,) = (e for per_k in rt.snapshot()["T"].values() for e in per_k)
    assert event == "0T,1?>?!custom-truthiness:Spy"
    assert log == ["b"]  # only the reader's own `not ok` asked the object for its truth value


def test_mutant_of_a_merged_decision_negates_the_condition_at_the_assignment() -> None:
    source = func(SHAPES["if-not"][0])
    decisions = extract(source, "m.py")
    (decision,) = decisions
    mutant = rewrite_source(
        source, decisions, {decision.id: 0}, mutation=Mutation(decision.id, "A")
    ).source
    assert "__rr_rt__" not in mutant
    assert mutant.splitlines()[1] == "    ok = (not (a)) and b"
    # the mutant flips what the reader sees for (1, 1) and (0, 1)
    assert (load(source)["f"](1, 1), load(mutant)["f"](1, 1)) == (0, 1)
    assert (load(source)["f"](0, 1), load(mutant)["f"](0, 1)) == (1, 0)


# --------------------------------------------------------------------------------------------
# Not traceable: each with its own reason
# --------------------------------------------------------------------------------------------

H = "def f(a, b, c, xs):\n"
REFUSED = {
    "while": (
        H + BODY + "    while ok:\n        return 1\n    return 2\n",
        "`while` test",
    ),
    "while-not": (
        H + BODY + "    while not ok:\n        c()\n    return 2\n",
        "`while` test",
    ),
    "elif": (
        H + BODY + "    if c:\n        return 0\n    elif ok:\n        return 1\n    return 2\n",
        "inside another statement",
    ),
    "else-branch": (
        H
        + BODY
        + "    if c:\n        return 0\n    else:\n        if ok:\n            return 1\n"
        + "    return 2\n",
        "inside another statement",
    ),
    "inside-if-body": (
        H + BODY + "    if c:\n        if ok:\n            return 1\n    return 2\n",
        "inside another statement",
    ),
    "inside-loop-body": (
        H + BODY + "    for x in xs:\n        if ok:\n            return 1\n    return 2\n",
        "inside another statement",
    ),
    "call-between": (
        H + BODY + "    c()\n    if ok:\n        return 1\n    return 2\n",
        "can raise or leave",
    ),
    "attribute-between": (
        H + BODY + "    c.x\n    if ok:\n        return 1\n    return 2\n",
        "can raise or leave",
    ),
    "subscript-between": (
        H + BODY + "    y = xs[0]\n    if ok:\n        return 1\n    return 2\n",
        "can raise or leave",
    ),
    "await-between": (
        "async def f(a, b, c):\n"
        + BODY
        + "    await c\n    if ok:\n        return 1\n    return 2\n",
        "can raise or leave",
    ),
    "yield-between": (
        H + BODY + "    yield 1\n    if ok:\n        return 1\n    return 2\n",
        "can raise or leave",
    ),
    "with-between": (
        H + BODY + "    with c:\n        pass\n    if ok:\n        return 1\n    return 2\n",
        "can raise or leave",
    ),
    "try-between": (
        H
        + BODY
        + "    try:\n        pass\n    finally:\n        pass\n    if ok:\n        return 1\n"
        + "    return 2\n",
        "can raise or leave",
    ),
    "return-between": (
        H + BODY + "    if c:\n        return 9\n    if ok:\n        return 1\n    return 2\n",
        "can raise or leave",
    ),
    "continue-between": (
        H
        + "    for x in xs:\n        ok = a and b\n        if x:\n            continue\n"
        + "        if ok:\n            return 1\n    return 2\n",
        "can raise or leave",
    ),
    "raise-between": (
        H + BODY + "    raise ValueError\n    if ok:\n        return 1\n",
        "can raise or leave",
    ),
    "ok-and-c": (
        H + BODY + "    if ok and c:\n        return 1\n    return 2\n",
        "merged from two statements",
    ),
    "chain-of-assignments": (
        H + BODY + "    ok2 = ok or c\n    if ok2:\n        return 1\n    return 2\n",
        "merged from two statements",
    ),
    "comprehension-filter": (
        H + BODY + "    return [x for x in xs if ok]\n",
        "comprehension filter",
    ),
    "match-guard": (
        H + BODY + "    match c:\n        case 1 if ok:\n            return 1\n    return 2\n",
        "`match` guard",
    ),
    "ternary-argument": (
        H + BODY + "    return c(xs.pop(), 1 if ok else 2)\n",
        "not the whole value of its statement",
    ),
    "ternary-operand": (
        H + BODY + "    return (1 if ok else 2) + c()\n",
        "not the whole value of its statement",
    ),
}


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_unsound_shape_stays_not_traceable_with_its_reason(name: str) -> None:
    source, expected = REFUSED[name]
    _, decisions, _ = instrument(source)
    assert decisions[0].merged_from, "the analyzer must still claim the merge"
    assert expected in reason(source)


def test_a_refused_shape_leaves_the_source_unchanged() -> None:
    source = H + BODY + "    c()\n    if ok:\n        return 1\n    return 2\n"
    _, _, result = instrument(source)
    assert result.source == source and result.plans == []


# --------------------------------------------------------------------------------------------
# Forged decisions: the analyzer's merge claim is wrong; the rewriter's own proof refuses
# --------------------------------------------------------------------------------------------


def name_span(source: str, name: str, *, nth: int = 0, ctx: type = ast.Load) -> Span:
    names = [
        n
        for n in ast.walk(ast.parse(source))
        if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ctx)
    ]
    n = names[nth]
    return Span(n.lineno, n.col_offset, n.end_lineno or 0, n.end_col_offset or 0)


def claim(decision: Decision, *spans: Span) -> list[Decision]:
    """`decision` as an analyzer that wrongly claims the merge would have produced it."""
    return [
        dataclasses.replace(
            decision, analyzable=True, unanalyzable_reason=None, merged_from=tuple(spans)
        )
    ]


def forge(source: str, var: str = "ok", *, nth: int = 0) -> list[Decision]:
    """The analyzer's first decision, claimed to be merged with the `nth` read of `var`."""
    return claim(extract(source, "m.py")[0], name_span(source, var, nth=nth))


FORGED = {
    "rebound-between": (
        H + BODY + "    ok = c\n    if ok:\n        return 1\n    return 2\n",
        "appears again",
    ),
    "augmented": (
        H + BODY + "    ok |= c\n    if ok:\n        return 1\n    return 2\n",
        "appears again",
    ),
    "walrus": (
        H + BODY + "    y = (ok := c)\n    if ok:\n        return y\n    return 2\n",
        "appears again",
    ),
    "global": (
        H + "    global ok\n" + BODY + "    if ok:\n        return 1\n    return 2\n",
        "appears again",
    ),
    "nonlocal": (
        "def g():\n    ok = 0\n    def f(a, b):\n        nonlocal ok\n        ok = a and b\n"
        "        if ok:\n            return 1\n        return 2\n    return f\n",
        "appears again",
    ),
    "parameter": (
        "def f(ok, a, b):\n    ok = a and b\n    if ok:\n        return 1\n    return 2\n",
        "appears again",
    ),
    "loop-variable": (
        H
        + "    for ok in xs:\n        pass\n"
        + BODY
        + "    if ok:\n        return 1\n    return 2\n",
        "appears again",
    ),
    "read-twice": (
        H + BODY + "    if ok:\n        return ok\n    return 2\n",
        "appears again",
    ),
    "closure-capture": (
        H + BODY + "    g = lambda: ok\n    if ok:\n        return g\n    return 2\n",
        "appears again",
    ),
    "nested-def-capture": (
        H + BODY + "    def g():\n        return ok\n    if ok:\n        return g\n    return 2\n",
        "appears again",
    ),
    "except-as": (
        H
        + BODY
        + "    try:\n        pass\n    except Exception as ok:\n        pass\n    if ok:\n"
        + "        return 1\n    return 2\n",
        "appears again",
    ),
    "import-as": (
        H + BODY + "    import os as ok\n    if ok:\n        return 1\n    return 2\n",
        "appears again",
    ),
    "module-level": (
        "ok = 1 and 2\nif ok:\n    pass\n",
        "module or class level",
    ),
    "class-level": (
        "class C:\n    ok = 1 and 2\n    if ok:\n        pass\n",
        "module or class level",
    ),
    "read-before-assignment": (
        H + "    for x in xs:\n        if ok:\n            return 1\n        ok = a and b\n"
        "    return 2\n",
        "does not follow its assignment",
    ),
}


@pytest.mark.parametrize("name", sorted(FORGED))
def test_forged_merge_claim_is_refused_by_the_rewriters_own_proof(name: str) -> None:
    source, expected = FORGED[name]
    forged = forge(source)
    assert forged[0].merged_from
    assert expected in reason(source, forged)


def test_claim_whose_read_is_not_a_name_is_refused() -> None:
    source = H + BODY + "    if ok:\n        return 1\n    return 2\n"
    (real,) = extract(source, "m.py")
    for spans in ((real.span,), (real.span, real.span)):
        assert "merged from two statements" in reason(source, claim(real, *spans))


def test_claim_that_is_not_the_value_of_an_assignment_is_refused() -> None:
    source = H + "    if a and b:\n        return ok\n    return 2\n"
    claimed = forge(source)
    assert "not the whole value of a plain" in reason(source, claimed)


def test_claim_for_another_variable_is_refused() -> None:
    source = H + BODY + "    if c:\n        return 1\n    return 2\n"
    claimed = forge(source, "c")
    assert "not the whole value of a plain `c = ...`" in reason(source, claimed)


def test_claim_for_a_tuple_or_chained_assignment_is_refused() -> None:
    for line in ("    ok = z = a and b\n", "    ok, z = a and b, 1\n"):
        source = H + line + "    if ok:\n        return 1\n    return 2\n"
        real = extract(source, "m.py")
        compound = next(d for d in real if d.form in ("assign", "other"))
        claimed = claim(compound, name_span(source, "ok"))
        assert "not the whole value of a plain" in reason(source, claimed)


def test_wrong_parity_claim_is_refused_by_the_hash_check() -> None:
    """The analyzer's hash is of `a and b`; the read is `not ok`, so the lock would hold its
    negation. A tracer that ignored the parity would accept this and record the wrong outcome."""
    plain = H + BODY + "    if ok:\n        return 1\n    return 2\n"
    negated = H + BODY + "    if not ok:\n        return 1\n    return 2\n"
    (real,) = extract(plain, "m.py")
    claimed = claim(real, name_span(negated, "ok"))
    assert "source_hash" in reason(negated, claimed)
    # and the other way round
    (real_negated,) = extract(negated, "m.py")
    claimed = claim(real_negated, name_span(plain, "ok"))
    assert "source_hash" in reason(plain, claimed)


def test_the_claimed_read_must_be_the_read_the_tracer_finds() -> None:
    """Two reads: the claim names the second; the count of occurrences refuses it either way."""
    source = H + BODY + "    if ok:\n        return ok\n    return 2\n"
    assert "appears again" in reason(source, forge(source, nth=1))
