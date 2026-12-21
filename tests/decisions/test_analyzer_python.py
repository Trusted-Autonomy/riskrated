"""T3 + T1: Python analyzer fixtures, id/hash stability, and hash sensitivity."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from riskrated.decisions import analyzer_python as ap
from riskrated.decisions.ir import (
    And,
    Cond,
    Expr,
    Not,
    Or,
    canonical,
    expr_from_json,
    expr_to_json,
    expression_hash,
    normalize,
    render,
)


def extract(source: str, **kw: int) -> list:  # type: ignore[type-arg]
    return ap.extract(source, "t.py", **kw)


def shape(d) -> str:  # type: ignore[no-untyped-def]
    return render(d.expression, d.texts)


def one(source: str):  # type: ignore[no-untyped-def]
    found = extract(source)
    assert len(found) == 1, [d.id for d in found]
    return found[0]


@pytest.mark.parametrize(
    ("source", "form", "expected"),
    [
        ("def f(a, b):\n    if a and b:\n        pass\n", "if", "a and b"),
        ("def f(a, b):\n    while a or b:\n        pass\n", "while", "a or b"),
        ("def f(a, b):\n    x = 1 if a and b else 2\n    return x\n", "ternary", "a and b"),
        ("def f(a, b):\n    assert a and b, 'm'\n", "assert", "a and b"),
        (
            "def f(xs):\n    return [x for x in xs if p(x) and q(x)]\n",
            "comprehension-filter",
            "p(x) and q(x)",
        ),
        (
            "def f(xs):\n    return [x for x in xs if p(x) if q(x)]\n",
            "comprehension-filter",
            "p(x) and q(x)",
        ),
        (
            "def f(t):\n    return [str(f) for f in t.get('features') or []]\n",
            "other",
            "t.get('features')",
        ),
        (
            "def f(x, a, b):\n    match x:\n        case 1 if a and b:\n            pass\n",
            "match-guard",
            "a and b",
        ),
        ("def f(a, b):\n    return a and b\n", "return", "a and b"),
        ("def f(a, b, c):\n    if a and (b or c):\n        pass\n", "if", "a and (b or c)"),
        ("def f(a, b, c):\n    if (a and b) and c:\n        pass\n", "if", "a and b and c"),
        ("def f(a, b):\n    if not (a and b):\n        pass\n", "if", "not (a and b)"),
        ("if X and Y:\n    pass\n", "if", "X and Y"),
    ],
)
def test_decision_forms(source: str, form: str, expected: str) -> None:
    d = one(source)
    assert d.form == form
    assert shape(d) == expected
    assert d.analyzable and d.unanalyzable_reason is None


def test_negation_of_a_single_condition_is_a_not_node_around_the_bare_condition() -> None:
    d = one("def f(a, b):\n    if not a and b:\n        pass\n")
    assert [c.normalized for c in d.conditions] == ["a", "b"]
    assert shape(d) == "not a and b"


def test_chained_comparison_expands_to_and_of_adjacent_comparisons() -> None:
    d = one("def f(x, y):\n    if 0 < x < 10 and y:\n        pass\n")
    assert [c.normalized for c in d.conditions] == ["0 < x", "x < 10", "y"]
    assert shape(d) == "0 < x and x < 10 and y"


def test_single_conditions_are_not_compound_decisions() -> None:
    assert extract("def f(a, b):\n    if a == b:\n        pass\n    if a:\n        pass\n") == []


def test_lambda_method_and_module_scope_names() -> None:
    assert one("g = lambda a, b: a and b\n").function == "<lambda>"
    assert (
        one("class C:\n    def m(self, a, b):\n        if a and b:\n            pass\n").function
        == "C.m"
    )
    assert one("if X and Y:\n    pass\n").function == "<module>"


def test_ordinals_are_per_function_in_source_order() -> None:
    found = extract(
        "def f(a, b, c):\n    if a and b:\n        pass\n    if c or a:\n        pass\n"
        "def g(a, b):\n    return a or b\n"
    )
    assert [d.id for d in found] == ["t.py::f::1", "t.py::f::2", "t.py::g::1"]


def test_identical_repeat_is_one_condition_and_classified() -> None:
    d = one("def f(a):\n    if a and a:\n        pass\n")
    assert [c.id for c in d.conditions] == ["A"]
    assert d.coupling_class == "identical-condition-repeat"


# ---- assigned booleans: conservative data-flow merge -----------------------------------------


def test_assigned_boolean_consumed_directly_is_merged() -> None:
    d = one("def f(a, b):\n    ok = a and b\n    if ok:\n        pass\n")
    assert d.form == "if"
    assert shape(d) == "a and b"
    assert d.merged_from, "the assignment span is recorded"


def test_assigned_boolean_inside_a_larger_condition_is_substituted() -> None:
    d = one("def f(a, b, c):\n    ok = a and b\n    if ok and c:\n        pass\n")
    assert shape(d) == "a and b and c"


@pytest.mark.parametrize(
    ("source", "reason_part"),
    [
        (
            "def f(a, b):\n    ok = a and b\n    ok = not ok\n    if ok:\n        pass\n",
            "bound 2 times",
        ),
        (
            "def f(a, b):\n    ok = a and b\n    if ok:\n        pass\n    return ok\n",
            "read 2 times",
        ),
        ("def f(a, b):\n    ok = a and b\n", "never read"),
        ("def f(o, a, b):\n    o.ok = a and b\n", "non-simple target"),
    ],
)
def test_unanalyzable_data_flow_is_reported_with_a_reason_not_dropped(
    source: str, reason_part: str
) -> None:
    d = one(source)
    assert not d.analyzable
    assert d.unanalyzable_reason is not None and reason_part in d.unanalyzable_reason


def test_value_select_default_idiom_is_flagged_and_analyzable() -> None:
    d = one("def f(a, g):\n    x = a or []\n    g(x)\n    g(x)\n")
    assert d.value_select
    assert d.analyzable
    assert not one("def f(a, b, g):\n    x = a or b\n    g(x)\n    g(x)\n").analyzable


def test_cap_overflow_is_unanalyzable_not_truncated() -> None:
    (d,) = extract("def f(a, b, c):\n    if a and b and c:\n        pass\n", condition_cap=2)
    assert not d.analyzable
    assert d.unanalyzable_reason is not None and "cap of 2" in d.unanalyzable_reason


def test_parse_failure_is_raised_not_swallowed() -> None:
    with pytest.raises(ap.ParseFailure):
        extract("def f(:\n")


# ---- stability: ids and hashes ----------------------------------------------------------------

BASE = "def f(account, tok):\n    if account is None or account.status != 'active':\n        pass\n"
REFORMATTED = (
    "# a comment\n\n\ndef f(account,\n      tok):\n    if (account is None\n            or"
    ' account.status != "active"):\n        pass\n'
)


def test_reformatting_does_not_change_id_or_hash() -> None:
    a, b = one(BASE), one(REFORMATTED)
    assert (a.id, a.source_hash) == (b.id, b.source_hash)
    assert a.span != b.span


def test_changing_the_expression_changes_the_hash() -> None:
    changed = BASE.replace("is None or", "is not None or")
    assert one(BASE).source_hash != one(changed).source_hash
    swapped = BASE.replace("'active'", "'trial'")
    assert one(BASE).source_hash != one(swapped).source_hash


def test_operand_order_is_significant_for_the_hash() -> None:
    a = one("def f(a, b):\n    if a and b:\n        pass\n")
    b = one("def f(a, b):\n    if b and a:\n        pass\n")
    assert a.source_hash != b.source_hash


def test_inserting_a_decision_earlier_shifts_later_ordinals() -> None:
    """Documented limitation: ids are ordinals within the function."""
    before = one("def f(a, b):\n    if a and b:\n        pass\n")
    after = extract("def f(a, b):\n    if b or a:\n        pass\n    if a and b:\n        pass\n")
    moved = [d for d in after if d.source_hash == before.source_hash]
    assert len(moved) == 1 and moved[0].id != before.id


# ---- IR properties ----------------------------------------------------------------------------


def _exprs() -> st.SearchStrategy[Expr]:
    leaf = st.sampled_from(["A", "B", "C", "D"]).map(Cond)
    return st.recursive(
        leaf,
        lambda inner: st.one_of(
            inner.map(Not),
            st.lists(inner, min_size=2, max_size=3).map(lambda xs: And(tuple(xs))),
            st.lists(inner, min_size=2, max_size=3).map(lambda xs: Or(tuple(xs))),
        ),
        max_leaves=8,
    )


TEXTS = {"A": "a", "B": "b", "C": "c", "D": "d"}


@given(_exprs())
@settings(max_examples=200, deadline=None)
def test_normalize_is_idempotent_and_json_roundtrips(expr: Expr) -> None:
    n = normalize(expr)
    assert normalize(n) == n
    assert expr_from_json(expr_to_json(n)) == n
    assert expression_hash(n, TEXTS) == expression_hash(normalize(n), TEXTS)


@given(_exprs(), _exprs())
@settings(max_examples=200, deadline=None)
def test_hash_distinguishes_structurally_different_normal_forms(a: Expr, b: Expr) -> None:
    na, nb = normalize(a), normalize(b)
    same_hash = expression_hash(na, TEXTS) == expression_hash(nb, TEXTS)
    assert same_hash == (canonical(na, TEXTS) == canonical(nb, TEXTS))
    if na != nb:
        assert not same_hash


def test_same_operator_nesting_flattens_but_order_is_kept() -> None:
    nested = And((Cond("A"), And((Cond("B"), Cond("C")))))
    assert normalize(nested) == And((Cond("A"), Cond("B"), Cond("C")))
    assert normalize(Not(Not(Cond("A")))) == Cond("A")
    assert normalize(And((Cond("B"), Cond("A")))) != normalize(And((Cond("A"), Cond("B"))))
