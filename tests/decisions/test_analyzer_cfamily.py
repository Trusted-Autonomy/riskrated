"""C and C++ analyzers: failure policy, grammar-missing path, stability, preprocessor and macro
handling. The per-construct tables live in `c_corpus/` and `cpp_corpus/`."""

from __future__ import annotations

import builtins
from collections.abc import Callable
from types import ModuleType
from typing import Any

import pytest

pytest.importorskip("tree_sitter_c", reason="install the c extra: uv sync --extra c")
pytest.importorskip("tree_sitter_cpp", reason="install the cpp extra: uv sync --extra cpp")

from riskrated.decisions import analyzer_c as ac  # noqa: E402
from riskrated.decisions import analyzer_cpp as acpp  # noqa: E402
from riskrated.decisions.ir import render  # noqa: E402
from riskrated.errors import GrammarMissingError  # noqa: E402

BOTH = pytest.mark.parametrize(
    ("mod", "name"), [(ac, "t.c"), (acpp, "t.cpp")], ids=["c", "cpp"]
)


def ex_c(src: str, name: str = "t.c") -> list[Any]:
    return ac.extract(src, name, condition_cap=12)


def ex_cpp(src: str, name: str = "t.cpp") -> list[Any]:
    return acpp.extract(src, name, condition_cap=12)


def run(mod: ModuleType, name: str, src: str) -> list[Any]:
    extract: Callable[..., list[Any]] = mod.extract
    return extract(src, name, condition_cap=12)


@BOTH
def test_syntax_error_is_a_parse_failure_naming_the_position(mod: ModuleType, name: str) -> None:
    with pytest.raises(mod.ParseFailure) as err:  # type: ignore[attr-defined]
        run(mod, name, "int f(int a, int b) {\n    if (a && {\n}\n")
    assert name in str(err.value) and "line" in str(err.value)


@BOTH
def test_missing_node_is_a_parse_failure(mod: ModuleType, name: str) -> None:
    # tree-sitter repairs `a &&` with a MISSING operand; that must not become a decision
    with pytest.raises(mod.ParseFailure):  # type: ignore[attr-defined]
        run(mod, name, "int f(int a) { return a && ; }")


@BOTH
def test_pathological_nesting_is_a_per_file_failure_not_a_traceback(
    mod: ModuleType, name: str
) -> None:
    deep = "int f(int a) { return " + "!(a || " * 400 + "a" + ")" * 400 + "; }"
    with pytest.raises(mod.ParseFailure) as err:  # type: ignore[attr-defined]
        run(mod, name, deep)
    assert "nesting" in str(err.value) or "deeper" in str(err.value)


@BOTH
def test_bom_is_ignored(mod: ModuleType, name: str) -> None:
    (d,) = run(mod, name, "﻿int f(int a, int b) { return a && b; }")
    assert render(d.expression) == "A and B"


@BOTH
def test_condition_cap_marks_decision_unanalyzable(mod: ModuleType, name: str) -> None:
    names = [f"c{i}" for i in range(14)]
    src = f"int f({', '.join('int ' + n for n in names)}) {{ return {' && '.join(names)}; }}"
    (d,) = mod.extract(src, name, condition_cap=12)  # type: ignore[attr-defined]
    assert not d.analyzable
    assert "cap" in (d.unanalyzable_reason or "")


@pytest.mark.parametrize(
    ("mod", "name", "extra"), [(ac, "t.c", "c"), (acpp, "t.cpp", "cpp")], ids=["c", "cpp"]
)
def test_missing_extra_fails_closed_naming_the_install_command(
    monkeypatch: pytest.MonkeyPatch, mod: ModuleType, name: str, extra: str
) -> None:
    real_import = builtins.__import__

    def blocked(n: str, *a: Any, **k: Any) -> Any:
        if n.startswith("tree_sitter"):
            raise ImportError(n)
        return real_import(n, *a, **k)

    monkeypatch.setattr(mod, "_PARSER", None)
    monkeypatch.setattr(mod.importlib, "import_module", lambda n: blocked(n))  # type: ignore[attr-defined]
    with pytest.raises(GrammarMissingError) as err:
        run(mod, name, "int f(int a, int b) { return a && b; }")
    msg = str(err.value)
    assert f"riskrated[{extra}]" in msg
    assert "never skipped" in msg or "skipped silently" in msg


@BOTH
def test_grammar_version_is_reported(mod: ModuleType, name: str) -> None:
    v = mod.grammar_version()  # type: ignore[attr-defined]
    assert v is not None and v[0].isdigit()


def test_analyzer_ids_and_extensions_are_disjoint() -> None:
    assert ac.ANALYZER_ID == "c-ts-v1" and acpp.ANALYZER_ID == "cpp-ts-v1"
    assert not set(ac.EXTENSIONS) & set(acpp.EXTENSIONS)


@BOTH
def test_decisions_are_deterministic_across_runs(mod: ModuleType, name: str) -> None:
    src = "int f(int a, int b, int c) { if (a && b) return 1; return b || c; }"
    a = [(d.id, d.source_hash) for d in run(mod, name, src)]
    b = [(d.id, d.source_hash) for d in run(mod, name, src)]
    assert a == b and len(a) == 2


@BOTH
def test_editing_a_condition_changes_the_hash_but_not_the_id(mod: ModuleType, name: str) -> None:
    one = run(mod, name, "int f(int a, int b) { return a && b; }")[0]
    two = run(mod, name, "int f(int a, int b) { return a || b; }")[0]
    assert one.id == two.id
    assert one.source_hash != two.source_hash


@BOTH
def test_reformatting_does_not_change_the_hash(mod: ModuleType, name: str) -> None:
    one = run(mod, name, "int f(int a, int b) { return a && b; }")[0]
    two = run(mod, name, "int f(int a, int b) {\n  return a   /* c */ &&\n  b;\n}")[0]
    assert one.source_hash == two.source_hash


# --------------------------------------------------------------------------- C specifics


def test_statement_macro_with_a_block_fails_the_file_closed() -> None:
    src = (
        "struct item { struct item *next; };\n"
        "int walk(struct item *head, int a) {\n"
        "    struct item *it;\n"
        "    FOR_EACH(it, head) {\n"
        "        if (a && a) { return 1; }\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
    )
    with pytest.raises(ac.ParseFailure):
        ex_c(src)


def test_cpp_header_named_dot_h_fails_with_a_rename_hint() -> None:
    with pytest.raises(ac.ParseFailure) as err:
        ex_c("class A { public: bool f(bool a, bool b) { return a && b; } };", "a.h")
    assert ".hpp" in str(err.value)


def test_cpp_header_hint_is_only_for_dot_h() -> None:
    with pytest.raises(ac.ParseFailure) as err:
        ex_c("template <typename T> int f();", "a.c")
    assert ".hpp" not in str(err.value)


def test_extern_c_guard_does_not_stop_a_header() -> None:
    src = (
        "#ifndef H\n#define H\n#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
        "int f(int a, int b) { return a && b; }\n"
        "#ifdef __cplusplus\n}\n#endif\n#endif\n"
    )
    (d,) = ex_c(src, "h.h")
    assert d.span.start_line == 6
    assert d.semantic_notes == ()


def test_include_guard_is_not_a_conditional_note_but_other_regions_are() -> None:
    src = (
        "#ifndef H\n#define H\n"
        "int f(int a, int b) { return a && b; }\n"
        "#ifdef DEBUG\nint g(int a, int b) { return a || b; }\n#endif\n#endif\n"
    )
    plain, debug = ex_c(src, "h.h")
    assert plain.semantic_notes == ()
    assert any("#ifdef DEBUG" in n for n in debug.semantic_notes)


def test_else_branch_note_names_the_opening_directive() -> None:
    src = (
        "#if A\nint f(int a, int b) { return a && b; }\n"
        "#else\nint f(int a, int b) { return a || b; }\n#endif\n"
    )
    first, second = ex_c(src)
    assert any("`#if A`" in n for n in first.semantic_notes)
    assert any("#else" in n and "the alternative of #if A" in n for n in second.semantic_notes)


def test_directive_through_an_expression_fails_the_file() -> None:
    src = "int f(int a, int b) {\n    return a\n#ifdef X\n    && b\n#endif\n    ;\n}\n"
    with pytest.raises(ac.ParseFailure):
        ex_c(src)


def test_define_with_logic_is_one_unanalyzable_decision_and_without_is_none() -> None:
    (d,) = ex_c("#define BOTH(a, b) ((a) && (b))\n#define PLAIN(a) ((a) + 1)\n")
    assert not d.analyzable and "#define BOTH" in (d.unanalyzable_reason or "")
    assert d.span.start_line == d.span.end_line == 1
    assert ex_c('#define MSG "a && b" /* x || y */\n') == []


def test_macro_call_with_logic_is_one_opaque_decision_not_two() -> None:
    src = "int f(int a, int b) { if (UNLIKELY(a && b || a)) { return 1; } return 0; }"
    (d,) = ex_c(src)
    assert not d.analyzable and d.form == "if"
    assert render(d.expression) == "A"
    assert "UNLIKELY" in (d.unanalyzable_reason or "")


def test_lowercase_function_with_logic_arguments_is_read_normally() -> None:
    (d,) = ex_c("int g(int);\nint f(int a, int b) { return g(a && b); }")
    assert d.analyzable and d.form == "argument"


def test_assert_names_ndebug() -> None:
    (d,) = ex_c("#include <assert.h>\nvoid f(int a, int b) { assert(a && b); }")
    assert "NDEBUG" in (d.unanalyzable_reason or "")


def test_compile_time_contexts_report_nothing_but_runtime_code_beside_them_does() -> None:
    src = (
        "enum { K = 1 && 2 };\n_Static_assert(K || 0, \"x\");\n"
        "int f(int a, int b) { int n = (int)sizeof(a && b); return n + (a && b); }\n"
    )
    (d,) = ex_c(src)
    assert d.form == "other" and d.span.start_line == 3


def test_bitwise_with_a_plain_integer_operand_is_not_a_decision() -> None:
    assert ex_c("int f(int a, int m) { return (a & m) | 1; }") == []
    assert ex_c("int f(int a) { return a & 1; }") == []


def test_c_ids_are_plain_function_names() -> None:
    (d,) = ex_c("static int f(int a, int b) { return a && b; }")
    assert d.function == "f" and d.id == "t.c::f::1" and d.language == "c"


# --------------------------------------------------------------------------- C++ specifics


def test_cpp_qualified_ids_and_languages() -> None:
    src = (
        "namespace n { class K { public: int m(bool a, bool b) { return a && b; } }; }\n"
        "struct S { int g(bool a, bool b); };\n"
        "int S::g(bool a, bool b) { return a || b; }\n"
    )
    first, second = ex_cpp(src)
    assert first.id == "t.cpp::n::K::m::1" and first.language == "cpp"
    assert second.function == "S::g"


def test_cpp_lambda_decisions_belong_to_the_enclosing_function() -> None:
    src = "int f(int n) { auto g = [](int x) { return x > 0 && x < 9; }; return n || 1; }"
    inner, outer = ex_cpp(src)
    assert inner.id == "t.cpp::f::closure1" and outer.id == "t.cpp::f::1"


def test_cpp_lambda_in_a_constexpr_if_condition_is_still_analyzed() -> None:
    src = (
        "template <typename T> int f(T v) {\n"
        "    if constexpr (sizeof(T) > 1 && true) { auto g = [](int x) { return x && 1; }; }\n"
        "    return 0;\n}\n"
    )
    (d,) = ex_cpp(src)
    assert d.id.endswith("::f::closure1")


def test_cpp_operator_overload_in_the_file_adds_a_note_to_every_decision() -> None:
    src = (
        "struct F { bool operator&&(const F &) const; };\n"
        "int f(bool a, bool b) { return a && b; }\n"
    )
    (d,) = ex_cpp(src)
    assert any("operator&&" in n for n in d.semantic_notes)
    (clean,) = ex_cpp("int f(bool a, bool b) { return a && b; }")
    assert clean.semantic_notes == ()


def test_cpp_alternative_tokens_equal_the_symbols() -> None:
    sym = ex_cpp("bool f(bool a, bool b) { return !a && b; }")[0]
    alt = ex_cpp("bool f(bool a, bool b) { return not a and b; }")[0]
    assert render(sym.expression) == render(alt.expression)


def test_cpp_if_constexpr_condition_is_not_a_decision_but_the_body_is_read() -> None:
    src = "int f(bool a, bool b) { if constexpr (true && false) { return a && b; } return 0; }"
    (d,) = ex_cpp(src)
    assert d.form == "return"


def test_cpp_fold_expression_is_reported_unanalyzable() -> None:
    (d,) = ex_cpp("template <class... T> bool f(T... x) { return (x && ...); }")
    assert not d.analyzable and "parameter pack" in (d.unanalyzable_reason or "")


def test_cpp_conversion_operator_name() -> None:
    (d,) = ex_cpp("struct W { bool a; explicit operator bool() const { return a && a; } };")
    assert d.function == "W::operator bool"
