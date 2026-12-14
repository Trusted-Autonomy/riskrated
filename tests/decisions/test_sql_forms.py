"""T3b: SQL predicates (or_/and_/not_, multi-argument where/filter, bitwise, any/all) as decisions.

Golden: a hand table for an expiry gate on a license query (invented, in the style of an
internal V&V table):

    usable = (status == "active") AND (expires_at IS NULL OR expires_at > now)

with rows (A, E) -> usable: (T,T)->Yes, (F,T)->No, (T,F)->No. The hand table treats the whole
`or_(...)` as ONE condition E. riskrated reads it as two (D: IS NULL, E: > now), so its vector
set is finer (4 vectors, not 3); the projection onto (A, E') must equal the hand table.
"""

from __future__ import annotations

import pytest

from riskrated.decisions import analyzer_python as ap
from riskrated.decisions.engine import DecisionAnalysis, analyze_decision
from riskrated.decisions.ir import render

HEADER = "from sqlalchemy import or_, and_, not_, select\n"


def extract(body: str, header: str = HEADER) -> list:  # type: ignore[type-arg]
    return ap.extract(header + body, "q.py")


def shape(d) -> str:  # type: ignore[no-untyped-def]
    return render(d.expression, {c.id: c.id for c in d.conditions})


def only(body: str, header: str = HEADER):  # type: ignore[no-untyped-def]
    found = extract(body, header)
    assert len(found) == 1, [(d.id, shape(d)) for d in found]
    return found[0]


# --------------------------------------------------------------------------------- golden

OLD_SHAPE = (
    "def q(now):\n"
    "    return select(License).where(\n"
    "        License.status == 'active',\n"
    "        or_(License.expires_at.is_(None), License.expires_at > now),\n"
    "    )\n"
)
# A longer predicate of the same shape (it grew account_id and refunded_at after the hand table
# was written).
CURRENT_SHAPE = (
    "async def q(session, account_id, now):\n"
    "    result = await session.execute(\n"
    "        select(License).where(\n"
    "            License.account_id == account_id,\n"
    "            License.status == 'active',\n"
    "            License.refunded_at.is_(None),\n"
    "            or_(License.expires_at.is_(None), License.expires_at > now),\n"
    "        )\n"
    "    )\n"
    "    return result\n"
)

OLD_TABLE = {("T", "T", True), ("F", "T", False), ("T", "F", False)}  # (A, E, usable)


def _analyze(d) -> DecisionAnalysis:  # type: ignore[no-untyped-def]
    a = analyze_decision(d)
    assert a.result is not None and a.result.minimality == "minimum"
    assert a.result.uncovered == ()
    return a


def _vectors(a: DecisionAnalysis) -> dict[str, tuple[dict[str, str], bool]]:
    assert a.result is not None
    ids = a.result.condition_ids
    return {
        f"v{rank}": (
            dict(zip(ids, a.result.universe[idx].vector.values, strict=True)),
            a.result.universe[idx].vector.outcome,
        )
        for rank, idx in enumerate(a.result.selected, start=1)
    }


def _cond_id(d, text: str) -> str:  # type: ignore[no-untyped-def]
    (cid,) = [c.id for c in d.conditions if c.normalized == text]
    return cid


def _project(vec: dict[str, str], status: str, d_id: str, e_id: str) -> tuple[str, str]:
    """Project a vector onto (A=status, E'=or_ clause); `*` = masked (any value)."""
    a = vec[status]
    if vec[d_id] == "T":
        e = "T"
    elif vec[d_id] == "F" and vec[e_id] == "T":
        e = "T"
    elif vec[d_id] == "F" and vec[e_id] == "F":
        e = "F"
    else:
        e = "*"
    return ("*" if a == "U" else a, e)


def test_old_shape_vectors_are_the_finer_form_of_the_old_three_row_table() -> None:
    d = only(OLD_SHAPE)
    assert shape(d) == "A and (B or C)" and d.form == "sql-where"
    assert d.id == "q.py::q::sql1"
    a = _analyze(d)
    # A=status B=expires_at IS NULL C=expires_at > now
    assert {"".join(v.values()) + str(o) for v, o in _vectors(a).values()} == {
        "TTUTrue",
        "TFTTrue",
        "TFFFalse",
        "FUUFalse",
    }
    assert len(a.result.selected) == len(d.conditions) + 1  # type: ignore[union-attr]


def test_projection_onto_the_old_conditions_reproduces_the_old_table() -> None:
    d = only(OLD_SHAPE)
    a = _analyze(d)
    a_id = _cond_id(d, "License.status == 'active'")
    d_id = _cond_id(d, "License.expires_at.is_(None)")
    e_id = _cond_id(d, "License.expires_at > now")
    projected = {(*_project(v, a_id, d_id, e_id), o) for v, o in _vectors(a).values()}

    def covers(row: tuple[str, str], rep: tuple[str, str]) -> bool:
        return all(r == p or p == "*" for r, p in zip(row, rep, strict=True))

    for a_val, e_val, usable in OLD_TABLE:  # every old row is realised by one of our vectors
        assert any(covers((a_val, e_val), (pa, pe)) and o is usable for pa, pe, o in projected)
    for pa, pe, o in projected:  # no vector contradicts the old table's outcome rule
        assert o is (pa != "F" and pe != "F")
    # the pair the old table names for A (rows 1 vs 2) and for E (rows 1 vs 3) both exist
    assert a.result is not None
    pair = {p.condition: p for p in a.result.pairs}
    labels = {
        k: (a.result.vector_label(p.true_vector), a.result.vector_label(p.false_vector))
        for k, p in pair.items()
    }
    assert set(labels) == {a_id, d_id, e_id}


def test_old_table_gap_is_stated_not_hidden() -> None:
    """The old table has 3 vectors; ours has 4 because `or_` is two conditions. The extra vector
    is the NULL-expiry shape of E-true, which the old table's own comment notes separately."""
    d = only(OLD_SHAPE)
    assert len(_vectors(_analyze(d))) == 4
    assert any("NULL" in n for n in d.semantic_notes)


def test_current_source_predicate_is_one_five_condition_decision() -> None:
    d = only(CURRENT_SHAPE)
    assert shape(d) == "A and B and C and (D or E)"
    assert d.consequence.startswith("rows kept when true")
    a = _analyze(d)
    assert len(a.result.selected) == 6  # type: ignore[union-attr]
    ids = {
        t: _cond_id(d, t)
        for t in (
            "License.status == 'active'",
            "License.expires_at.is_(None)",
            "License.expires_at > now",
        )
    }
    rows = {
        _project(
            v,
            ids["License.status == 'active'"],
            ids["License.expires_at.is_(None)"],
            ids["License.expires_at > now"],
        )
        for v, _o in _vectors(a).values()
    }
    for need in (("T", "T"), ("T", "F"), ("F", "*")):  # (F,T) of the old table, masked E'
        assert any(all(n == r or r == "*" for n, r in zip(need, row, strict=True)) for row in rows)


# --------------------------------------------------------------------------------- forms


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("def f(a, b):\n    return or_(a.x == 1, b.y == 2)\n", "A or B"),
        ("def f(a, b):\n    return and_(a.x == 1, b.y == 2)\n", "A and B"),
        ("def f(a, b, c):\n    return and_(a.x == 1, or_(b.y == 2, c.z == 3))\n", "A and (B or C)"),
        ("def f(a, b):\n    return not_(and_(a.x == 1, b.y == 2))\n", "not (A and B)"),
        ("def f(a, b):\n    return select(T).where(a.x == 1, b.y == 2)\n", "A and B"),
        ("def f(a, b):\n    return select(T).filter(a.x == 1, b.y == 2)\n", "A and B"),
        ("def f(a, b):\n    return select(T).having(a.x == 1, b.y == 2)\n", "A and B"),
        ("def f(a, b):\n    return select(T).where(or_(a.x == 1, b.y == 2))\n", "A or B"),
        (
            "def f(a, b, c):\n    return select(T).where(a.x == 1, or_(b.y == 2, c.z == 3))\n",
            "A and (B or C)",
        ),
        (
            "def f(a, b):\n    return select(T).where(a.x == 1).where(b.y == 2)\n",
            "A and B",
        ),
        (
            "def f(a, b):\n    return select(T).where(a.x == 1).order_by(T.id).where(b.y == 2)\n",
            "A and B",
        ),
        ("def f(a, b):\n    return (a.x == 1) & (b.y == 2)\n", "A and B"),
        ("def f(a, b):\n    return (a.x == 1) | (b.y == 2)\n", "A or B"),
        ("def f(a, b):\n    return (a.x == 1) | ~(b.y == 2) | a.z.is_(None)\n", "A or not B or C"),
        ("def f(a, b):\n    return ~((a.x == 1) & (b.y == 2))\n", "not (A and B)"),
        ("def f(a, b):\n    return a.x.is_(None) | (b.y > 2)\n", "A or B"),
        ("def f(a, b):\n    return any([a.x, b.y])\n", "A or B"),
        ("def f(a, b):\n    return all((a.x, b.y, a.z))\n", "A and B and C"),
    ],
)
def test_each_new_decision_form_is_found(body: str, expected: str) -> None:
    d = only(body)
    assert shape(d) == expected


def test_forms_and_ids() -> None:
    assert only("def f(a, b):\n    return or_(a.x == 1, b.y == 2)\n").form == "return"
    d = only("def f(a, b):\n    return select(T).where(a.x == 1, b.y == 2)\n")
    assert d.form == "sql-where" and d.id == "q.py::f::sql1"
    assert only("def f(a, b):\n    return any([a.x, b.y])\n").id == "q.py::f::seq1"


def test_sql_ids_use_their_own_counter_so_python_ordinals_do_not_move() -> None:
    body = (
        "def f(a, b, c):\n"
        "    r = select(T).where(a.x == 1, b.y == 2)\n"
        "    if a and b:\n"
        "        pass\n"
        "    if b or c:\n"
        "        pass\n"
        "    return r\n"
    )
    ids = [d.id for d in extract(body)]
    assert ids == ["q.py::f::sql1", "q.py::f::1", "q.py::f::2"]


def test_aliases_are_resolved() -> None:
    d = only(
        "def f(a, b):\n    return sa.or_(a.x == 1, b.y == 2)\n",
        header="import sqlalchemy as sa\n",
    )
    assert shape(d) == "A or B"
    d = only(
        "def f(a, b):\n    return x_or(a.x == 1, b.y == 2)\n",
        header="from sqlalchemy import or_ as x_or\n",
    )
    assert shape(d) == "A or B"
    d = only(
        "def f(a, b):\n    return expression.and_(a.x == 1, b.y == 2)\n",
        header="from sqlalchemy.sql import expression\n",
    )
    assert shape(d) == "A and B"


def test_without_a_sqlalchemy_import_nothing_sql_is_read() -> None:
    body = (
        "def or_(*a):\n    return a\n"
        "def f(a, b):\n    r = or_(a.x == 1, b.y == 2)\n    return q.where(a.x == 1, b.y == 2) \n"
    )
    assert extract(body, header="") == []


def test_unimported_or_helper_is_not_sqlalchemy() -> None:
    """`or_` defined locally while sqlalchemy is imported for something else stays a plain call."""
    body = "def or_(*a):\n    return a\ndef f(a, b):\n    return or_(a.x == 1, b.y == 2)\n"
    assert extract(body, header="from sqlalchemy import select\n") == []


def test_type_unions_and_integer_bit_maths_are_not_decisions() -> None:
    body = "def f(a: str | None, b: int | None):\n    return (a, b, a & 3, a | b, 1 << a | 4)\n"
    assert extract(body) == []


def test_generator_any_all_are_not_decisions() -> None:
    body = "def f(xs):\n    return any(x > 1 for x in xs) and all(y for y in xs)\n"
    (d,) = extract(body, header="")
    assert shape(d) == "A and B"
    assert [c.normalized for c in d.conditions] == [
        "any((x > 1 for x in xs))",
        "all((y for y in xs))",
    ]


def test_shadowed_any_is_not_the_builtin() -> None:
    assert extract("def any(x):\n    return x\ndef f(a, b):\n    return any([a, b])\n", "") == []


def test_single_argument_where_without_a_compound_is_not_a_decision() -> None:
    assert extract("def f(a):\n    return select(T).where(a.x == 1)\n") == []


def test_starred_predicates_are_unanalyzable_with_a_reason() -> None:
    d = only("def f(a, conds):\n    return select(T).where(*conds, a.x == 1)\n")
    assert not d.analyzable and "starred" in str(d.unanalyzable_reason)
    d = only("def f(conds):\n    return or_(*conds)\n")
    assert not d.analyzable and "starred" in str(d.unanalyzable_reason)


def test_assigned_predicate_is_followed_into_where() -> None:
    body = "def f(a, b):\n    cond = or_(a.x == 1, b.y == 2)\n    return select(T).where(cond)\n"
    d = only(body)
    assert d.analyzable and shape(d) == "A or B" and d.form == "sql-where"
    body = (
        "def f(a, b, c):\n"
        "    cond = or_(a.x == 1, b.y == 2)\n"
        "    return select(T).where(c.z == 3, cond)\n"
    )
    d = only(body)
    assert d.analyzable and shape(d) == "A and (B or C)"


def test_nested_python_decision_inside_a_sql_argument_is_still_found() -> None:
    body = "def f(a, b, c):\n    return select(T).where(T.x == (a and b), c.y == 1)\n"
    found = extract(body)
    assert sorted(shape(d) for d in found) == ["A and B", "A and B"]
    assert {d.id for d in found} == {"q.py::f::sql1", "q.py::f::1"}


# --------------------------------------------------------------------------------- NULL notes


def test_every_sql_decision_carries_the_null_note_and_python_ones_do_not() -> None:
    d = only("def f(a, b):\n    return or_(a.x == 1, b.y == 2)\n")
    assert len(d.semantic_notes) == 1 and "NULL" in d.semantic_notes[0]
    (p,) = ap.extract("def f(a, b):\n    return a or b\n", "p.py")
    assert p.semantic_notes == ()


def test_negation_adds_the_stronger_null_note() -> None:
    d = only("def f(a, b):\n    return not_(and_(a.x == 1, b.y == 2))\n")
    assert len(d.semantic_notes) == 2 and "NULL under negation" in d.semantic_notes[1]
    d = only("def f(a, b):\n    return ~((a.x == 1) | (b.y == 2))\n")
    assert len(d.semantic_notes) == 2


def test_notes_reach_the_analysis() -> None:
    d = only("def f(a, b):\n    return not_(and_(a.x == 1, b.y == 2))\n")
    a = analyze_decision(d)
    assert a.result is not None and any("NULL under negation" in n for n in a.result.notes)


def test_hash_and_conditions_are_formatting_independent() -> None:
    one = only("def f(a, b):\n    return select(T).where(a.x == 1, b.y == 2)\n")
    two = only(
        "def f(a, b):\n    return select(T).where(\n"
        "        a.x == 1,   # c\n        b.y   ==  2,\n    )\n"
    )
    assert one.source_hash == two.source_hash and one.id == two.id
    three = only("def f(a, b):\n    return select(T).where(a.x == 1, b.y == 3)\n")
    assert three.source_hash != one.source_hash
    four = only("def f(a, b):\n    return select(T).where(or_(a.x == 1, b.y == 2))\n")
    assert four.source_hash != one.source_hash


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("q = select(T).where(or_(T.a == 1, T.b == 2))", "sql-boolean-function"),
        ("q = select(T).where(T.a == 1, T.b == 2)", "multi-argument-where"),
        ("q = select(T).where(T.a == 1).where(T.b == 2)", "chained-where"),
        ("q = select(T).where(T.a == 1)", ""),
        ("ok = any([a, b])", "any-all-over-literal"),
        ("ok = any(x for x in xs)", ""),
        ("m = (a == 1) & (b == 2)", "bitwise-boolean-operator"),
        ("m = ~flag", "bitwise-not"),
        ("m = a & MASK", ""),
        ("m = a and b", "boolean-operator-keyword"),
        ("m = 1 < x < 3", "possible-chained-comparison"),
    ],
)
def test_lexical_sampler_pool_includes_the_new_forms(line: str, reason: str) -> None:
    from riskrated.decisions.scan import lexical_candidates

    found = [c.reason for c in lexical_candidates(line + "\n", "m.py")]
    assert found == ([reason] if reason else [])
