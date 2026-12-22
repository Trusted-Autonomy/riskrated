"""Behavior preservation and correctness of the instrumentation (plan risks LIB-30, LIB-31)."""

from __future__ import annotations

import ast
import builtins
import itertools
import os
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from riskrated.decisions.analyzer_python import extract
from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.ir import Decision
from riskrated.tracing.gap import event_to_vector, parse_event
from riskrated.tracing.hook import riskrated_trace_runtime as rt
from riskrated.tracing.rewriter import (
    Mutation,
    Untraceable,
    rewrite_source,
    strip_probes,
)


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


def instrument(source: str) -> tuple[str, list[Decision], Any]:
    decisions = extract(source, "m.py")
    k_of = {d.id: i for i, d in enumerate(sorted(decisions, key=lambda d: d.id))}
    result = rewrite_source(source, decisions, k_of)
    rt.configure({p.k: (os.path.realpath("m.py"), p.line_start, p.line_end) for p in result.plans})
    return result.source, decisions, result


def load(source: str) -> dict[str, Any]:
    ns: dict[str, Any] = {"__name__": "m"}
    exec(compile(source, "m.py", "exec"), ns)  # noqa: S102
    return ns


class Spy:
    """Operand whose truthiness is observable: logs every __bool__ call."""

    def __init__(self, name: str, value: bool, log: list[str]) -> None:
        self.name, self.value, self.log = name, value, log

    def __bool__(self) -> bool:
        self.log.append(self.name)
        return self.value


def run(fn: Callable[..., Any], *args: Any) -> tuple[str, Any]:
    try:
        return "ok", fn(*args)
    except Exception as exc:  # noqa: BLE001 - comparing exceptions is the point
        return "raised", (type(exc).__name__, str(exc))


# --------------------------------------------------------------------------------------------
# Corpus: instrumented == original for results, exceptions and side-effect order
# --------------------------------------------------------------------------------------------

CORPUS = {
    "if": (
        "def f(a, b):\n    if a and b:\n        return 1\n    return 0\n",
        [(0, 0), (1, 0), (1, 1), (0, 1), (None, 1), ("", "x")],
    ),
    "or-three": (
        "def f(a, b, c):\n    if a or b or c:\n        return 'y'\n    return 'n'\n",
        list(itertools.product([0, 1], repeat=3)),
    ),
    "not": (
        "def f(a, b):\n    if not (a and not b):\n        return 1\n    return 0\n",
        list(itertools.product([0, 1], repeat=2)),
    ),
    "while": (
        "def f(n, m):\n    i = 0\n    while i < n and i < m:\n        i += 1\n    return i\n",
        [(3, 5), (5, 3), (0, 9), (4, 4)],
    ),
    "ternary": (
        "def f(a, b):\n    return 'x' if a and b else 'y'\n",
        list(itertools.product([0, 1], repeat=2)),
    ),
    "assert": (
        "def f(a, b):\n    assert a or b, 'neither'\n    return 1\n",
        [(1, 0), (0, 0), (0, 1)],
    ),
    "value-return": (
        "def f(a, b):\n    return a or b\n",
        [(0, 0), (0, 5), (3, 5), ([], [1]), ("", None), (None, "z")],
    ),
    "value-argument": (
        "def f(a, b):\n    y = [a or b]\n    return str(a and b), y\n",
        [(0, 0), (1, 0), (1, 7), ("s", "t")],
    ),
    "comprehension": (
        "def f(xs, lo):\n    return [x for x in xs if x > lo and x < 10]\n",
        [([1, 5, 12, 9, 3], 2), ([], 0)],
    ),
    "nested": (
        "def f(a, b, c, d):\n    if (a and b) or (c and not d):\n        return 1\n    return 0\n",
        list(itertools.product([0, 1], repeat=4)),
    ),
    "multi-line": (
        "def f(a, b, c):\n    if (a\n            and b  # comment survives\n"
        "            or c):\n        return 1\n    return 0\n",
        list(itertools.product([0, 1], repeat=3)),
    ),
    "unicode": (
        "def f(größe, naïve):\n    if größe == 'é' and naïve != '日本':\n        return 'ü'\n"
        "    return 'ß'\n",
        [("é", "x"), ("é", "日本"), ("a", "b")],
    ),
    "raises-midway": (
        "def f(a, b):\n    if a and 1 / b:\n        return 1\n    return 0\n",
        [(1, 0), (0, 0), (1, 2)],
    ),
    "chain-two-links": (
        "def f(x):\n    if 0 <= x <= 100:\n        return 1\n    return 0\n",
        [(-1,), (0,), (50,), (100,), (101,), ("s",)],
    ),
    "chain-three-links-mixed-ops": (
        "def f(a, b, c, d):\n    if a < b is not c in d:\n        return 1\n    return 0\n",
        [
            (1, 2, None, [None]),
            (1, 2, 3, [3]),
            (3, 2, None, [None]),
            (1, 2, None, []),
            (1, 2, 3, 4),
        ],
    ),
    "chain-not-in": (
        "def f(a, b, c):\n    return a not in b not in c\n",
        [(1, [2], [[3]]), (1, [1], [[3]]), (1, [2], [[2], [3]]), (1, [2], [[2], [1]])],
    ),
    "chain-and-or-not": (
        "def f(x, y, z):\n    if not (0 < x < 9) or (y and 1 <= z <= 2 < 3):\n"
        "        return 1\n    return 0\n",
        list(itertools.product([0, 5, 10], [0, 1], [0, 1, 2, 3])),
    ),
    "chain-value-context": (
        "def f(a, b, c):\n    return a < b < c\n",
        [(1, 2, 3), (3, 2, 1), (1, 3, 2), ("a", "b", "c")],
    ),
    "chain-parenthesised-operands": (
        "def f(a, b, c):\n    if (a) < (b\n            ) < (c  # note\n            ):\n"
        "        return 1\n    return 0\n",
        [(1, 2, 3), (3, 2, 1), (1, 3, 2)],
    ),
    "chain-walrus-operand": (
        "def f(a, b):\n    if a < (n := b) < n + 1:\n        return n\n    return 0\n",
        [(1, 2), (3, 2), (1, 1)],
    ),
    "chain-in-comprehension-filter": (
        "def f(xs):\n    return [x for x in xs if 0 < x < 9]\n",
        [([-1, 0, 1, 8, 9, 10],), ([],)],
    ),
    "chain-operand-contains-decision": (
        "def f(a, b, c):\n    if a < (b and c) < 5:\n        return 1\n    return 0\n",
        list(itertools.product([0, 1], [0, 3, 9], [0, 2, 9])),
    ),
    "match-guard": (
        "def f(v, a, b):\n    match v:\n        case int() if a and b:\n            return 'g'\n"
        "        case _:\n            return 'o'\n",
        [(1, 1, 1), (1, 1, 0), ("s", 1, 1)],
    ),
}


@pytest.mark.parametrize("name", sorted(CORPUS))
def test_instrumented_behaves_exactly_like_original(name: str) -> None:
    source, args_list = CORPUS[name]
    new_source, decisions, _ = instrument(source)
    assert decisions, "corpus entry must contain a decision"
    assert new_source != source
    original = load(source)["f"]
    instrumented = load(new_source)["f"]
    for args in args_list:
        assert run(instrumented, *args) == run(original, *args)
    assert rt._anomalies == {} or set(rt._anomalies) <= {"interrupted-evaluation"}


@pytest.mark.parametrize("name", sorted(CORPUS))
def test_probes_strip_back_to_the_original_tree(name: str) -> None:
    source, _ = CORPUS[name]
    new_source, _, _ = instrument(source)
    assert ast.dump(strip_probes(ast.parse(new_source))) == ast.dump(ast.parse(source))


@pytest.mark.parametrize("name", sorted(CORPUS))
def test_line_numbers_and_non_decision_text_unchanged(name: str) -> None:
    source, _ = CORPUS[name]
    new_source, _, _ = instrument(source)
    assert new_source.count("\n") == source.count("\n")
    # comments survive byte for byte
    if "comment survives" in source:
        assert "# comment survives" in new_source


def test_side_effect_order_with_calls() -> None:
    source = (
        "def f(log, a, b, c):\n"
        "    def t(name, v):\n"
        "        log.append(name)\n"
        "        return v\n"
        "    if t('a', a) and (t('b', b) or t('c', c)):\n"
        "        return 1\n"
        "    return 0\n"
    )
    new_source, _, _ = instrument(source)
    for a, b, c in itertools.product([0, 1], repeat=3):
        l1: list[str] = []
        l2: list[str] = []
        assert load(source)["f"](l1, a, b, c) == load(new_source)["f"](l2, a, b, c)
        assert l1 == l2


def test_bool_called_exactly_as_often_as_in_the_original_branch_context() -> None:
    source = "def f(a, b):\n    if a and b:\n        return 1\n    return 0\n"
    new_source, _, _ = instrument(source)
    for av, bv in itertools.product([False, True], repeat=2):
        l1: list[str] = []
        l2: list[str] = []
        r1 = load(source)["f"](Spy("a", av, l1), Spy("b", bv, l1))
        r2 = load(new_source)["f"](Spy("a", av, l2), Spy("b", bv, l2))
        assert r1 == r2 and l1 == l2  # one __bool__ per evaluated operand, same order


def test_value_context_returns_identical_object_and_taints_custom_objects() -> None:
    source = "def f(a, b):\n    return a or b\n"
    new_source, _, _ = instrument(source)
    log: list[str] = []
    a, b = Spy("a", False, log), Spy("b", True, log)
    out = load(new_source)["f"](a, b)
    assert out is b  # the original object, not a bool
    assert log == ["a"]  # the probe did not call __bool__ (the original `or` did, once)
    events = [e for per_k in rt.snapshot().values() for evs in per_k.values() for e in evs]
    assert len(events) == 1 and "!" in events[0]  # tainted, never evidence


def test_value_context_with_builtin_types_is_recorded() -> None:
    source = "def f(a, b):\n    return a or b\n"
    new_source, decisions, _ = instrument(source)
    load(new_source)["f"]("", [1])
    events = {e for per_k in rt.snapshot().values() for evs in per_k.values() for e in evs}
    assert events == {"0F,1T>T"}
    assert len(decisions) == 1


def test_recursion_and_nested_decisions_get_separate_records() -> None:
    source = (
        "def f(n, flag):\n"
        "    if n > 0 and flag:\n"
        "        return f(n - 1, flag and n % 2 == 0) + 1\n"
        "    return 0\n"
    )
    new_source, _, _ = instrument(source)
    assert load(new_source)["f"](4, True) == load(source)["f"](4, True)
    snap = rt.snapshot()["T"]
    assert rt._anomalies == {}
    assert sum(sum(evs.values()) for evs in snap.values()) >= 4


# --------------------------------------------------------------------------------------------
# Untraceable decisions fail closed with a reason
# --------------------------------------------------------------------------------------------


def untraceable_reason(source: str) -> str:
    _, decisions, result = instrument(source)
    assert decisions
    assert result.plans == [] or len(result.plans) < len(decisions)
    return next(iter(result.untraceable.values()))


def test_chained_comparison_is_traced_with_one_condition_per_link() -> None:
    new_source, decisions, result = instrument(
        "def f(x, y):\n    if 0 <= x <= 100 and y:\n        return 1\n    return 0\n"
    )
    assert result.untraceable == {}
    (plan,) = result.plans
    assert [leaf.text for leaf in plan.leaves] == ["0 <= x", "x <= 100", "y"]
    assert [d.source_hash for d in decisions] == [plan.source_hash]
    assert new_source.count("\n") == 4


@pytest.mark.parametrize(
    ("source", "args", "events"),
    [
        # all links evaluated; first link false stops before the last operand
        ("def f(x):\n    if 0 <= x <= 100:\n        return 1\n", (50,), "0T,1T>T"),
        ("def f(x):\n    if 0 <= x <= 100:\n        return 1\n", (-5,), "0F>F"),
        ("def f(x):\n    if 0 <= x <= 100:\n        return 1\n", (500,), "0T,1F>F"),
    ],
)
def test_chain_records_each_link_with_short_circuit(
    source: str, args: tuple[Any, ...], events: str
) -> None:
    new_source, _, _ = instrument(source)
    load(new_source)["f"](*args)
    recorded = {e for per_k in rt.snapshot().values() for evs in per_k.values() for e in evs}
    assert recorded == {events}


def test_chain_operands_evaluated_once_in_original_order() -> None:
    source = (
        "def f(log, a, b, c, d):\n"
        "    def t(name, v):\n"
        "        log.append(name)\n"
        "        return v\n"
        "    if t('a', a) < t('b', b) <= t('c', c) < t('d', d):\n"
        "        return 1\n"
        "    return 0\n"
    )
    new_source, _, _ = instrument(source)
    for vals in itertools.product([1, 2], repeat=4):
        l1: list[str] = []
        l2: list[str] = []
        assert load(source)["f"](l1, *vals) == load(new_source)["f"](l2, *vals)
        assert l1 == l2
    # first link false: the last operands are never evaluated
    log: list[str] = []
    assert load(new_source)["f"](log, 5, 1, 9, 9) == 0
    assert log == ["a", "b"]


def test_chain_comparison_results_keep_their_objects_in_value_context() -> None:
    class Cmp:
        def __init__(self, tag: str, result: Any) -> None:
            self.tag, self.result = tag, result

        def __lt__(self, other: Any) -> Any:
            return self.result

    source = "def f(a, b, c):\n    return a < b < c\n"
    new_source, _, _ = instrument(source)
    marker = object()
    for r1, r2 in itertools.product([0, [], marker, [1]], repeat=2):
        a, b = Cmp("a", r1), Cmp("b", r2)
        assert load(new_source)["f"](a, b, 0) is load(source)["f"](a, b, 0)


def test_chain_mutation_negates_one_link_and_keeps_semantics_otherwise() -> None:
    source = "def f(x):\n    return 0 <= x <= 100\n"
    decisions = extract(source, "m.py")
    (d,) = decisions
    cond = next(c for c in d.conditions if c.normalized == "x <= 100")
    mutant = rewrite_source(source, decisions, {d.id: 0}, mutation=Mutation(d.id, cond.id)).source
    assert "__rr_rt__.c" not in mutant
    f = load(mutant)["f"]
    assert [f(x) for x in (-1, 50, 101)] == [False, False, True]


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        (
            "def f(xs, y):\n    return [x for x in (1 < y < 3, 4)]\n",
            "iterable expression",
        ),
        (
            "def f(xs, y):\n    return [x for x in xs for z in (y if 1 < y < 3 else xs)]\n",
            "iterable expression",
        ),
        (
            "class C:\n    def m(self, y, d=(2 if 1 < y < 3 else 0)):\n        return d\n",
            "class body",
        ),
        (
            "class C:\n    if 1 < Y < 3:\n        Z = 1\n",
            "class body",
        ),
        (
            "class C:\n    Z = [x for x in range(3) if 1 < x < 3]\n",
            "class body",
        ),
        (
            "def f(y):\n    g = lambda a=(1 if 1 < y < 3 else 0): a\n    return g()\n",
            "lambda's default",
        ),
        (
            "def f(y) -> (1 if 1 < y < 3 else 0):\n    return y\n",
            "annotation",
        ),
        (
            "def f(y: (1 if 1 < y < 3 else 0)):\n    return y\n",
            "annotation",
        ),
        (
            "def f(y):\n    return f'{y if 1 < y < 3 else 0}'\n",
            "f-string",
        ),
    ],
)
def test_chain_where_a_temporary_is_illegal_stays_untraceable(source: str, reason: str) -> None:
    decisions = extract(source, "m.py")
    k_of = {d.id: i for i, d in enumerate(sorted(decisions, key=lambda d: d.id))}
    result = rewrite_source(source, decisions, k_of)
    chains = [r for r in result.untraceable.values() if "chained comparison" in r]
    assert chains, (result.untraceable, [d.analyzable for d in decisions])
    assert all(reason in r for r in chains)


def test_chain_in_function_nested_in_class_is_traced() -> None:
    source = (
        "class C:\n    def m(self, y):\n        if 1 < y < 3:\n            return 1\n"
        "        return 0\n"
    )
    new_source, _, result = instrument(source)
    assert result.untraceable == {} and len(result.plans) == 1
    ns = load(new_source)
    assert ns["C"]().m(2) == 1
    assert not [n for n in vars(ns["C"]) if n.startswith("__rr_rt__")]


def test_strip_probes_does_not_fold_a_plain_conjunction() -> None:
    source = "def f(a, b, c):\n    return a < b and b < c\n"
    tree = ast.parse(source)
    assert ast.dump(strip_probes(ast.parse(source))) == ast.dump(tree)


def test_merged_assigned_boolean_untraceable_when_the_read_is_not_the_next_use() -> None:
    reason = untraceable_reason(
        "def f(a, b):\n    ok = a and b\n    g()\n    if ok:\n        return 1\n    return 0\n"
    )
    assert "can raise or leave" in reason


def test_multi_if_comprehension_untraceable() -> None:
    reason = untraceable_reason("def f(xs):\n    return [x for x in xs if x > 1 if x and x < 9]\n")
    assert "comprehension" in reason


def test_sql_predicate_untraceable_says_the_database_evaluates_it() -> None:
    reason = untraceable_reason(
        "from sqlalchemy import select, or_\n"
        "def f(T, now):\n"
        "    return select(T).where(T.a == 1, or_(T.b.is_(None), T.b > now))\n"
    )
    assert "database evaluates it" in reason
    assert "no compound expression" not in reason


def test_reserved_name_in_source_refuses_the_file() -> None:
    source = "def f(a, b):\n    __rr_rt__ = 1\n    if a and b:\n        return 1\n"
    decisions = extract(source, "m.py")
    with pytest.raises(Untraceable, match="reserved"):
        rewrite_source(source, decisions, {d.id: 0 for d in decisions})


def test_unanalyzable_decision_untraceable() -> None:
    cond = " and ".join(f"a{i}" for i in range(20))
    source = f"def f({', '.join(f'a{i}' for i in range(20))}):\n    if {cond}:\n        return 1\n"
    decisions = extract(source, "m.py")
    assert decisions and not decisions[0].analyzable
    result = rewrite_source(source, decisions, {decisions[0].id: 0})
    assert "unanalyzable" in next(iter(result.untraceable.values()))
    assert result.source == source


# --------------------------------------------------------------------------------------------
# Mutation mode
# --------------------------------------------------------------------------------------------


def test_mutant_negates_exactly_one_condition_and_carries_no_probes() -> None:
    source = "def f(a, b):\n    if a and b:\n        return 1\n    return 0\n"
    decisions = extract(source, "m.py")
    d = decisions[0]
    cond = d.conditions[1].id
    mutant = rewrite_source(source, decisions, {}, mutation=Mutation(d.id, cond)).source
    assert "__rr_rt__" not in mutant
    f = load(mutant)["f"]
    assert [f(a, b) for a, b in itertools.product([0, 1], repeat=2)] == [0, 0, 1, 0]


# --------------------------------------------------------------------------------------------
# Property: random boolean structures, instrumented == original, events replay to the same vector
# --------------------------------------------------------------------------------------------


@st.composite
def exprs(draw: st.DrawFn, n: int) -> str:
    names = [f"p{i}" for i in range(n)]
    draw(st.randoms()).shuffle(names)

    def build(items: list[str]) -> str:
        if len(items) == 1:
            return items[0] if not draw(st.booleans()) else f"not {items[0]}"
        cut = draw(st.integers(1, len(items) - 1))
        op = draw(st.sampled_from(["and", "or"]))
        text = f"({build(items[:cut])} {op} {build(items[cut:])})"
        return f"not {text}" if draw(st.booleans()) and len(items) > 2 else text

    return build(names)


@settings(max_examples=60, deadline=None)
@given(st.integers(2, 4).flatmap(lambda n: st.tuples(st.just(n), exprs(n))))
def test_random_structure_preserved_and_replays(case: tuple[int, str]) -> None:
    n, expr = case
    params = ", ".join(f"p{i}" for i in range(n))
    source = f"def f({params}):\n    if {expr}:\n        return 1\n    return 0\n"
    decisions = extract(source, "m.py")
    compound = [d for d in decisions if d.analyzable and len(d.conditions) >= 2]
    if not compound:
        return
    new_source, _, result = instrument(source)
    assert result.plans, result.untraceable
    plan = result.plans[0]
    ids = [c.id for c in compound[0].conditions]
    for values in itertools.product([False, True], repeat=n):
        rt._counts.clear()
        rt._open.clear()
        l1: list[str] = []
        l2: list[str] = []
        r1 = load(source)["f"](*[Spy(f"p{i}", v, l1) for i, v in enumerate(values)])
        r2 = load(new_source)["f"](*[Spy(f"p{i}", v, l2) for i, v in enumerate(values)])
        assert (r1, l1) == (r2, l2)
        events = [e for per_k in rt.snapshot()["T"].values() for e in per_k]
        assert len(events) == 1
        vector = event_to_vector(plan, ids, parse_event(events[0]))
        assert vector.outcome == bool(r1)
        # the leaves the probes saw are exactly the operands the original evaluated, in order
        seen = [leaf_name(plan, pos) for pos, _ in parse_event(events[0]).sequence]
        assert seen == l1
        analysis = analyze_decision(compound[0], Config())
        assert analysis.result is not None


def leaf_name(plan: Any, pos: int) -> str:
    text: str = plan.leaves[pos].text
    return text.removeprefix("not ")
