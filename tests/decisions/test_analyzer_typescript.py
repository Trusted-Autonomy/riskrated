"""TypeScript analyzer behavior beyond the corpus tables: failures, limits, hashes, ids, scope
and the vvtags check."""

from __future__ import annotations

import builtins
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip(
    "tree_sitter_typescript", reason="install the typescript extra: uv sync --extra typescript"
)

from riskrated.decisions import analyzer_typescript as at  # noqa: E402
from riskrated.decisions import languages as langs  # noqa: E402
from riskrated.decisions.ir import render  # noqa: E402
from riskrated.errors import GrammarMissingError  # noqa: E402
from riskrated.vvtags.grammar import scan_text  # noqa: E402

CORPUS = Path(__file__).parent / "typescript_corpus"


def ex(src: str, path: str = "t.ts") -> list[Any]:
    return at.extract(src, path, condition_cap=12)


def test_syntax_error_is_a_parse_failure_naming_the_position() -> None:
    with pytest.raises(at.ParseFailure) as err:
        ex("export function f(a: boolean, b: boolean) {\n  if (a && {\n}\n")
    assert "t.ts" in str(err.value) and "line" in str(err.value)


def test_missing_node_is_a_parse_failure() -> None:
    # tree-sitter repairs `a &&` with a MISSING operand; that must not become a decision
    with pytest.raises(at.ParseFailure):
        ex("export const f = (a: boolean) => a && ;")


def test_pathological_nesting_is_a_per_file_failure_not_a_traceback() -> None:
    deep = "export const f = (a: boolean) => " + "!(a || " * 400 + "a" + ")" * 400 + ";"
    with pytest.raises(at.ParseFailure) as err:
        ex(deep)
    assert "nesting" in str(err.value) or "deeper" in str(err.value)


def test_bom_is_ignored() -> None:
    (d,) = ex("﻿export const f = (a: boolean, b: boolean) => a && b;")
    assert render(d.expression) == "A and B"


def test_condition_cap_marks_decision_unanalyzable() -> None:
    names = [f"c{i}" for i in range(14)]
    src = (
        f"export const f = ({', '.join(n + ': boolean' for n in names)}) => "
        f"{' && '.join(names)};"
    )
    (d,) = at.extract(src, "t.ts", condition_cap=12)
    assert not d.analyzable and "cap" in (d.unanalyzable_reason or "")


def test_missing_extra_fails_closed_naming_the_install_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_import = builtins.__import__

    def blocked(name: str, *a: Any, **k: Any) -> Any:
        if name.startswith("tree_sitter"):
            raise ImportError(name)
        return real_import(name, *a, **k)

    monkeypatch.setattr(at, "_PARSERS", {})
    monkeypatch.setattr(
        at.importlib,
        "import_module",
        lambda n: blocked(n),  # type: ignore[attr-defined]
    )
    with pytest.raises(GrammarMissingError) as err:
        ex("export const f = (a: boolean, b: boolean) => a && b;")
    msg = str(err.value)
    assert "riskrated[typescript]" in msg
    assert "never skipped" in msg or "skipped silently" in msg


def test_grammar_version_is_reported() -> None:
    v = at.grammar_version()
    assert v is not None and v[0].isdigit()


def test_decisions_are_deterministic_across_runs() -> None:
    src = (CORPUS / "22_class_methods.ts").read_text()
    a = [(d.id, d.source_hash) for d in ex(src)]
    b = [(d.id, d.source_hash) for d in ex(src)]
    assert a == b and len(a) == 4


# --- hash identity ---------------------------------------------------------------------------


def test_editing_a_condition_changes_the_hash_but_not_the_id() -> None:
    one = ex("export const f = (a: boolean, b: boolean) => a && b;")[0]
    two = ex("export const f = (a: boolean, b: boolean) => a || b;")[0]
    assert one.id == two.id
    assert one.source_hash != two.source_hash


def test_reformatting_and_comments_do_not_change_the_hash() -> None:
    one = ex("export const f = (a: boolean, b: boolean) => a && b;")[0]
    two = ex("export const f = (a: boolean, b: boolean) =>\n  a   /* c */ &&\n  b;")[0]
    assert one.source_hash == two.source_hash


def test_nullish_and_or_over_the_same_operands_hash_differently() -> None:
    nullish = ex("export const f = (a?: number, b = 1) => a ?? b;")[0]
    either = ex("export const f = (a?: number, b = 1) => a || b;")[0]
    assert render(nullish.expression) == render(either.expression) == "A or B"
    assert nullish.source_hash != either.source_hash


def test_a_type_only_non_null_assertion_does_not_change_the_hash() -> None:
    plain = ex("export const f = (a?: boolean, b?: boolean) => a && b;")[0]
    asserted = ex("export const f = (a?: boolean, b?: boolean) => a! && b!;")[0]
    assert plain.source_hash == asserted.source_hash


def test_swapping_operand_order_changes_the_hash() -> None:
    one = ex("export const f = (a: boolean, b: boolean) => a && b;")[0]
    two = ex("export const f = (a: boolean, b: boolean) => b && a;")[0]
    assert one.source_hash != two.source_hash


# --- scope: declaration files, JavaScript, grammar choice ------------------------------------


def test_declaration_files_are_skipped_with_a_scope_note() -> None:
    assert ex("export declare function f(a: boolean, b: boolean): boolean;", "x.d.ts") == []
    note = at.skip_note("lib/x.d.ts")
    assert note is not None and "declaration" in note and "lib/x.d.ts" in note
    assert at.skip_note("lib/x.ts") is None


def test_javascript_is_not_a_typescript_extension() -> None:
    for name in ("a.js", "a.jsx", "a.mjs", "a.cjs"):
        assert langs.get_by_path(name) is None
    assert langs.get_by_path("a.TS").language == "typescript"  # type: ignore[union-attr]


def test_tsx_uses_the_tsx_grammar_and_ts_uses_the_typescript_grammar() -> None:
    angle = "export const f = (a: unknown, b: boolean) => (<boolean>a) && b;"
    (d,) = ex(angle, "t.ts")  # a type assertion in .ts
    assert render(d.expression) == "A and B"
    with pytest.raises(at.ParseFailure):
        ex(angle, "t.tsx")  # in .tsx the same text is a JSX element and does not parse
    (j,) = ex("export const g = (a: boolean) => a && <b>x</b>;", "t.tsx")
    assert j.value_select


def test_postfix_non_null_after_an_unparenthesized_logical_fails_closed() -> None:
    """tree-sitter-typescript 0.23.2 reads `a && b!.length > 0` as `(a && b)!.length > 0`; a
    silently wrong decision structure is worse than a refused file."""
    with pytest.raises(at.ParseFailure) as err:
        ex("export const f = (a: boolean, b?: string) => a && b!.length > 0;")
    assert "Parenthesize" in str(err.value)
    (d,) = ex("export const f = (a: boolean, b?: string) => a && (b!.length > 0);")
    assert [c.text for c in d.conditions] == ["a", "b!.length > 0"]


# --- value semantics, nullish and logical assignment -----------------------------------------


def test_branch_tests_with_a_literal_are_not_value_selects() -> None:
    (d,) = ex("export function f(a: boolean) { if (a || []) { return 1; } return 0; }")
    assert not d.value_select


def test_value_select_is_not_subject_to_the_assigned_boolean_rule() -> None:
    (d,) = ex("export function f(a?: string) { const s = a || 'd'; return s.length; }")
    assert d.value_select and d.analyzable and d.form == "assign"


def test_nullish_is_never_merged_into_logic_operands() -> None:
    ds = ex("export const f = (a?: number, b?: number, c = 0) => (a ?? b) || c;")
    assert [render(d.expression) for d in ds] == ["A or B", "A or B"]
    assert [c.text for c in ds[0].conditions] == ["a ?? b", "c"]
    assert [c.normalized for c in ds[1].conditions] == ["a != null", "b != null"]


def test_nullish_assignment_condition_text_has_no_operator() -> None:
    (d,) = ex("export function f(x?: string) { x ??= 'unused'; return x; }")
    assert [c.normalized for c in d.conditions] == ["x"]


def test_other_logical_assignments_keep_the_operator_in_their_condition_text() -> None:
    (d,) = ex("export function f(x?: string) { x ||= 'unused'; return x; }")
    assert [c.normalized for c in d.conditions] == ["x ||="]


# --- ids -------------------------------------------------------------------------------------


def test_anonymous_callbacks_count_on_their_own_closure_series() -> None:
    src = (
        "export function f(xs: number[], a: boolean, b: boolean) {\n"
        "  const k = xs.filter((x) => x > 0 && a);\n"
        "  return k.length > 0 || b;\n"
        "}\n"
    )
    assert [d.id for d in ex(src)] == ["t.ts::f::closure1", "t.ts::f::1"]


def test_names_with_dec_tag_delimiters_are_made_safe() -> None:
    src = "export const o = { 'a b,c@d#e': (x: boolean, y: boolean) => x && y };"
    (d,) = ex(src)
    assert not any(ch in d.function for ch in " ,@#")


def test_test_blocks_are_noted_but_not_special_cased() -> None:
    src = (
        "declare function it(n: string, f: () => void): void;\n"
        "it('t', () => { const a = true; console.log(a && false); });\n"
    )
    (d,) = ex(src)
    assert d.id == "t.ts::<module>::closure1"
    assert any("inside test code" in n and 'it("t")' in n for n in d.semantic_notes)


# --- differential check against the vvtags scanner -------------------------------------------


def _tagged_files() -> list[Path]:
    return [p for p in sorted(CORPUS.glob("*.ts")) if "// vv:" in p.read_text()]


def test_corpus_has_tagged_files() -> None:
    assert len(_tagged_files()) >= 2


@pytest.mark.parametrize("file", _tagged_files(), ids=lambda p: p.name)
def test_every_vv_tag_attaches_to_a_block_the_analyzer_also_names(file: Path) -> None:
    """vvtags attaches a tag only to an `it(` / `test(` / `it.each` call and names it by the
    callee. The analyzer reports the same call as a `test` item named by the same callee (and
    qualified by its title, `it(opens)`). The nearest named item after the tag must be that call,
    with no other function or test in between. Anonymous callbacks that start on the same line
    are bookkeeping, not named items."""
    text = file.read_text(encoding="utf-8")
    scanned = scan_text(text, file.name, "typescript")
    assert scanned.problems == []
    assert scanned.tags
    items = [f for f in at.functions(text, file.name) if f.kind in ("test", "function")]
    for tag in scanned.tags:
        following = [f for f in items if f.start_line >= tag.line]
        assert following, f"{file.name}:{tag.line}: no test or function after the tag"
        nearest = min(following, key=lambda f: f.start_line)
        assert nearest.kind == "test", (tag.line, nearest.qualified)
        assert nearest.name == tag.attached.name, (tag.line, nearest.qualified)
        between = [f for f in items if tag.line < f.start_line < nearest.start_line]
        assert between == []


@pytest.mark.parametrize(
    "jsx",
    [
        "<h1>Terms & Conditions</h1>",
        '<U keepQuery="&install=i1">x</U>',
        '<U title="a&b">R&D &nbsp; &#38;</U>',
    ],
)
def test_a_bare_ampersand_in_jsx_text_or_attribute_does_not_fail_the_file(jsx: str) -> None:
    src = (
        "export function F(a: boolean, b: boolean) {\n  return (\n    <div>\n"
        f"      {jsx}\n      {{a && b}}\n    </div>\n  );\n}}\n"
    )
    (d,) = ex(src, "t.tsx")
    assert d.function == "F" and [c.normalized for c in d.conditions] == ["a", "b"]
    # the condition text and spans come from the original source, not the repaired copy
    assert d.span.start_line == 5


def test_the_jsx_ampersand_repair_never_hides_a_real_syntax_error() -> None:
    with pytest.raises(at.ParseFailure):
        ex("export function F(a: number) {\n  const x = a & ;\n  return <p>R&D</p>;\n}\n", "t.tsx")
