"""Kotlin analyzer behaviour that is not a corpus table: failures, guards, scope and limits."""

from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_kotlin", reason="install the kotlin extra: uv sync --extra kotlin")

from riskrated.decisions import analyzer_kotlin as ak  # noqa: E402


def ids(src: str, path: str = "x.kt") -> list[str]:
    return [d.id.split("::", 1)[1] for d in ak.extract(src, path)]


def test_syntax_error_is_a_parse_failure_naming_the_line() -> None:
    with pytest.raises(ak.ParseFailure, match=r"x\.kt: syntax error near line 2"):
        ak.extract("fun f(a: Boolean) {\n    val x = a &&\n}\n", "x.kt")


def test_missing_token_is_a_parse_failure() -> None:
    with pytest.raises(ak.ParseFailure):
        ak.extract("fun f(a: Boolean {\n    return a\n}\n", "x.kt")


def test_one_line_class_body_with_an_expression_member_is_a_known_grammar_gap() -> None:
    """tree-sitter-kotlin 1.1.0 cannot read this valid Kotlin; the file fails closed rather than
    being read wrongly. The multi-line form is fine."""
    with pytest.raises(ak.ParseFailure):
        ak.extract("object O { fun f(a: Boolean, b: Boolean) = a && b }\n", "x.kt")
    one = "object O {\n    fun f(a: Boolean, b: Boolean) = a && b\n}\n"
    assert ids(one) == ["O.f::1"]


def test_when_guard_is_a_known_grammar_gap() -> None:
    src = "fun f(x: Any, b: Boolean) = when (x) {\n    is Int if b -> 1\n    else -> 0\n}\n"
    with pytest.raises(ak.ParseFailure):
        ak.extract(src, "x.kt")


def test_line_leading_plus_fails_closed_instead_of_joining_two_statements() -> None:
    src = "fun f(a: Int, b: Boolean, c: Boolean) {\n    foo()\n    -a\n    println(b && c)\n}\n"
    with pytest.raises(ak.ParseFailure, match="starts with `-`"):
        ak.extract(src, "x.kt")
    ok = "fun f(a: Int, b: Boolean, c: Boolean) {\n    foo() -\n        a\n    println(b && c)\n}\n"
    assert ids(ok) == ["f::1"]


def test_deep_nesting_is_a_parse_failure_not_a_traceback() -> None:
    n = 400
    expr = "a && (" * n + "a" + ")" * n
    with pytest.raises(ak.ParseFailure):
        ak.extract(f"fun f(a: Boolean) = {expr}\n", "x.kt")


def test_bom_is_ignored() -> None:
    src = "\ufefffun f(a: Boolean, b: Boolean) = a && b\n"
    (d,) = ak.extract(src, "x.kt")
    assert d.span.start_line == 1 and d.span.start_col == 32


def test_condition_cap_makes_the_decision_unanalyzable() -> None:
    src = "fun f(a: Boolean, b: Boolean, c: Boolean) = a && b && c\n"
    (d,) = ak.extract(src, "x.kt", condition_cap=2)
    assert not d.analyzable and "cap of 2" in (d.unanalyzable_reason or "")


def test_empty_source_has_no_decisions() -> None:
    assert ak.extract("", "x.kt") == []


def test_non_boolean_infix_and_is_not_a_decision_and_xor_alone_is_unanalyzable() -> None:
    assert ids("fun f(a: Int, b: Int) = a and b\n") == []
    (d,) = ak.extract("fun f(a: Boolean, b: Boolean) {\n    if (a xor b) println()\n}\n", "x.kt")
    assert not d.analyzable


def test_infix_decisions_use_their_own_counter_so_short_circuit_ids_do_not_move() -> None:
    src = (
        "fun f(a: Boolean, b: Boolean, n: Int) {\n"
        "    if ((n > 1) and b) println()\n"
        "    if (a && b) println()\n"
        "}\n"
    )
    assert ids(src) == ["f::bit1", "f::1"]


def test_skip_note_covers_build_and_generated_only() -> None:
    assert ak.skip_note("app/build/gen/A.kt") is not None
    assert ak.skip_note("app/src/main/generated/A.kt") is not None
    assert ak.skip_note("app/src/main/A.kt") is None
    assert ak.skip_note("rebuild/A.kt") is None


def test_test_source_notes_do_not_remove_decisions() -> None:
    src = "fun f(a: Boolean, b: Boolean) = a && b\n"
    for path in ("app/src/test/A.kt", "app/src/jvmTest/A.kt", "ATest.kt", "ATests.kt"):
        (d,) = ak.extract(src, path)
        assert any("test source" in n for n in d.semantic_notes), path
    (d,) = ak.extract(src, "app/src/main/A.kt")
    assert d.semantic_notes == ()


def test_require_assert_form_needs_the_unqualified_first_argument() -> None:
    src = (
        "fun f(a: Boolean, b: Boolean) {\n"
        "    require(true, a && b)\n"
        "    foo.require(a && b)\n"
        "}\n"
    )
    assert [d.form for d in ak.extract(src, "x.kt")] == ["argument", "argument"]
