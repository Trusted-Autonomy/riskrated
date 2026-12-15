"""Java analyzer behavior beyond the corpus tables: failures, limits, scope and stability."""

from __future__ import annotations

import builtins
from typing import Any

import pytest

pytest.importorskip("tree_sitter_java", reason="install the java extra: uv sync --extra java")

from riskrated.decisions import analyzer_java as aj  # noqa: E402
from riskrated.decisions.ir import render  # noqa: E402
from riskrated.errors import GrammarMissingError  # noqa: E402


def ex(body: str, params: str = "boolean a, boolean b, boolean c") -> list[Any]:
    return aj.extract(f"class T {{ boolean f({params}) {{ {body} }} }}", "T.java", condition_cap=12)


def test_syntax_error_is_a_parse_failure_naming_the_position() -> None:
    with pytest.raises(aj.ParseFailure) as err:
        aj.extract("class T {\n  boolean f(boolean a) { return a && ; }\n}\n", "T.java")
    assert "T.java" in str(err.value) and "line 2" in str(err.value)


def test_missing_node_is_a_parse_failure() -> None:
    # tree-sitter can repair a truncated file with MISSING tokens; that must not become decisions
    with pytest.raises(aj.ParseFailure):
        aj.extract("class T { boolean f(boolean a, boolean b) { return a && b }", "T.java")


def test_pathological_nesting_is_a_per_file_failure_not_a_traceback() -> None:
    deep = "return " + "!(a || " * 400 + "a" + ")" * 400 + ";"
    with pytest.raises(aj.ParseFailure) as err:
        ex(deep)
    assert "nesting" in str(err.value) or "deeper" in str(err.value)


def test_bom_is_ignored() -> None:
    (d,) = aj.extract("﻿class T { boolean f(boolean a, boolean b) { return a && b; } }", "T.java")
    assert render(d.expression) == "A and B"


def test_condition_cap_marks_decision_unanalyzable() -> None:
    names = [f"c{i}" for i in range(14)]
    params = ", ".join(f"boolean {n}" for n in names)
    (d,) = aj.extract(
        f"class T {{ boolean f({params}) {{ return {' && '.join(names)}; }} }}",
        "T.java",
        condition_cap=12,
    )
    assert not d.analyzable and "cap" in (d.unanalyzable_reason or "")


def test_missing_extra_fails_closed_naming_the_install_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_import = builtins.__import__

    def blocked(name: str, *a: Any, **k: Any) -> Any:
        if name.startswith("tree_sitter"):
            raise ImportError(name)
        return real_import(name, *a, **k)

    monkeypatch.setattr(aj, "_PARSER", None)
    monkeypatch.setattr(aj.importlib, "import_module", lambda n: blocked(n))
    with pytest.raises(GrammarMissingError) as err:
        ex("return a && b;")
    msg = str(err.value)
    assert "riskrated[java]" in msg and "skipped silently" in msg


def test_grammar_version_is_reported() -> None:
    v = aj.grammar_version()
    assert v is not None and v[0].isdigit()


def test_editing_a_condition_changes_the_hash_but_not_the_id() -> None:
    one = ex("return a && b;")[0]
    two = ex("return a || b;")[0]
    assert one.id == two.id and one.source_hash != two.source_hash


def test_reformatting_does_not_change_the_hash() -> None:
    one = ex("return a && b;")[0]
    two = ex("return a   /* c */ &&\n  b;")[0]
    assert one.source_hash == two.source_hash


def test_overloads_number_their_decisions_in_source_order() -> None:
    src = (
        "class T {\n"
        "  boolean m(boolean a, boolean b) { return a && b; }\n"
        "  boolean m(int a, int b) { return a > 0 || b > 0; }\n"
        "}\n"
    )
    ids = [d.id for d in aj.extract(src, "T.java")]
    assert ids == ["T.java::T.m::1", "T.java::T.m::2"]


def test_a_nested_class_method_does_not_share_an_id_with_the_outer_method() -> None:
    src = (
        "class O {\n"
        "  boolean m(boolean a, boolean b) { return a && b; }\n"
        "  class I { boolean m(boolean a, boolean b) { return a && b; } }\n"
        "}\n"
    )
    ids = [d.id for d in aj.extract(src, "O.java")]
    assert ids == ["O.java::O.m::1", "O.java::O.I.m::1"]


def test_two_anonymous_classes_in_one_method_are_numbered() -> None:
    src = (
        "class T {\n"
        "  void f(boolean a, boolean b) {\n"
        "    Runnable x = new Runnable() { public void run() { if (a && b) {} } };\n"
        "    Runnable y = new Runnable() { public void run() { if (a || b) {} } };\n"
        "  }\n"
        "}\n"
    )
    ids = [d.id for d in aj.extract(src, "T.java")]
    assert ids == ["T.java::T.f.<anon1>.run::1", "T.java::T.f.<anon2>.run::1"]


def test_non_short_circuit_and_between_booleans_is_a_decision_with_the_bit_kind() -> None:
    (d,) = ex("return a > 0 & b > 0;", "int a, int b")
    assert d.id == "T.java::T.f::bit1" and render(d.expression) == "A and B"
    assert any("always evaluated" in n for n in d.semantic_notes)


def test_untyped_ampersand_is_not_a_decision() -> None:
    assert ex("return a & b;") == []


def test_xor_is_kept_but_unanalyzable() -> None:
    (d,) = ex("return a > 0 ^ b > 0;", "int a, int b")
    assert not d.analyzable and "xor" in (d.unanalyzable_reason or "")


def test_assert_is_analyzable_and_says_it_needs_dash_ea() -> None:
    (d,) = ex("assert a && b; return a;")
    assert d.form == "assert" and d.analyzable
    assert any("-ea" in n for n in d.semantic_notes)


def test_lambda_decision_belongs_to_the_enclosing_function_and_is_closure_kind() -> None:
    src = (
        "class T {\n"
        "  java.util.function.Predicate<String> f(boolean a) {\n"
        "    return s -> s.isEmpty() || a;\n"
        "  }\n"
        "}\n"
    )
    (d,) = aj.extract(src, "T.java")
    assert d.id == "T.java::T.f::closure1" and d.function == "T.f"


def test_boolean_assigned_in_a_lambda_is_not_followed() -> None:
    src = (
        "class T {\n"
        "  Runnable f(boolean a, boolean b) {\n"
        "    return () -> { boolean ok = a && b; if (ok) { } };\n"
        "  }\n"
        "}\n"
    )
    (d,) = aj.extract(src, "T.java")
    assert not d.analyzable and "lambda" in (d.unanalyzable_reason or "")


@pytest.mark.parametrize(
    "path",
    [
        "src/test/java/app/FooTest.java",
        "app/src/test/java/Foo.java",
        "app/FooTest.java",
        "app/FooTests.java",
        "app/FooTestCase.java",
        "app/FooIT.java",
        "app/IT.java",
        "app/ITFoo.java",
        "target/classes/Foo.java",
        "build/generated/Foo.java",
        "src/main/generated/Foo.java",
        "app\\src\\test\\Foo.java",
    ],
)
def test_test_and_generated_sources_get_a_scope_note(path: str) -> None:
    note = aj.skip_note(path)
    assert note is not None and path in note


@pytest.mark.parametrize(
    "path",
    [
        "src/main/java/app/Foo.java",
        "app/Limit.java",
        "app/Unit.java",
        "app/Testing.java",
        "app/Contest.java",
        "app/Latest.java",
        "app/Builder.java",
        "src/tests/Foo.java",
    ],
)
def test_ordinary_production_sources_are_in_scope(path: str) -> None:
    assert aj.skip_note(path) is None
