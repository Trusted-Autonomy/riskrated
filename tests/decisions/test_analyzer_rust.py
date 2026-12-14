"""Rust analyzer behavior beyond the corpus tables: failures, limits, ids and the vvtags check."""

from __future__ import annotations

import builtins
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("tree_sitter_rust", reason="install the rust extra: uv sync --extra rust")

from riskrated.decisions import analyzer_rust as ar  # noqa: E402
from riskrated.decisions.ir import render  # noqa: E402
from riskrated.errors import GrammarMissingError  # noqa: E402
from riskrated.vvtags.grammar import scan_text  # noqa: E402

CORPUS = Path(__file__).parent / "rust_corpus"


def ex(src: str) -> list[Any]:
    return ar.extract(src, "t.rs", condition_cap=12)


def test_syntax_error_is_a_parse_failure_naming_the_position() -> None:
    with pytest.raises(ar.ParseFailure) as err:
        ex("fn f(a: bool, b: bool) -> bool {\n    if a && {\n}\n")
    assert "t.rs" in str(err.value)


def test_missing_node_is_a_parse_failure() -> None:
    # tree-sitter repairs `a &&` with a MISSING operand; that must not become a decision
    with pytest.raises(ar.ParseFailure):
        ex("fn f(a: bool) -> bool { a && }")


def test_pathological_nesting_is_a_per_file_failure_not_a_traceback() -> None:
    deep = "fn f(a: bool) -> bool { " + "!(a || " * 400 + "a" + ")" * 400 + " }"
    with pytest.raises(ar.ParseFailure) as err:
        ex(deep)
    assert "nesting" in str(err.value) or "deeper" in str(err.value)


def test_bom_is_ignored() -> None:
    (d,) = ex("﻿fn f(a: bool, b: bool) -> bool { a && b }")
    assert render(d.expression) == "A and B"


def test_condition_cap_marks_decision_unanalyzable() -> None:
    names = [f"c{i}" for i in range(14)]
    src = f"fn f({', '.join(n + ': bool' for n in names)}) -> bool {{ {' && '.join(names)} }}"
    (d,) = ar.extract(src, "t.rs", condition_cap=12)
    assert not d.analyzable


def test_missing_extra_fails_closed_naming_the_install_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_import = builtins.__import__

    def blocked(name: str, *a: Any, **k: Any) -> Any:
        if name.startswith("tree_sitter"):
            raise ImportError(name)
        return real_import(name, *a, **k)

    monkeypatch.setattr(ar, "_PARSER", None)
    monkeypatch.setattr(
        ar.importlib,
        "import_module",
        lambda n: blocked(n),  # type: ignore[attr-defined]
    )
    with pytest.raises(GrammarMissingError) as err:
        ex("fn f(a: bool, b: bool) -> bool { a && b }")
    msg = str(err.value)
    assert "riskrated[rust]" in msg
    assert "never skipped" in msg or "not skipped" in msg or "skipped silently" in msg


def test_grammar_version_is_reported() -> None:
    v = ar.grammar_version()
    assert v is not None and v[0].isdigit()


def test_decisions_are_deterministic_across_runs() -> None:
    src = (CORPUS / "30_closure_mixed.rs").read_text()
    a = [(d.id, d.source_hash) for d in ex(src)]
    b = [(d.id, d.source_hash) for d in ex(src)]
    assert a == b and len(a) == 3


def test_editing_a_condition_changes_the_hash_but_not_the_id() -> None:
    one = ex("fn f(a: bool, b: bool) -> bool { a && b }")[0]
    two = ex("fn f(a: bool, b: bool) -> bool { a || b }")[0]
    assert one.id == two.id
    assert one.source_hash != two.source_hash


def test_reformatting_does_not_change_the_hash() -> None:
    one = ex("fn f(a: bool, b: bool) -> bool { a && b }")[0]
    two = ex("fn f(a: bool, b: bool) -> bool {\n    a   /* c */ &&\n  b\n}")[0]
    assert one.source_hash == two.source_hash


def test_test_functions_are_not_special_cased_but_are_noted() -> None:
    src = "#[test]\nfn t() { assert!(true && false); }\n"
    (d,) = ex(src)
    assert d.id == "t.rs::t::1"
    assert any("#[test]" in n for n in d.semantic_notes)


# --- differential check against the vvtags scanner -------------------------------------------


def _tagged_files() -> list[Path]:
    return [p for p in sorted(CORPUS.glob("*.rs")) if "// vv:" in p.read_text()]


def test_corpus_has_tagged_files() -> None:
    assert len(_tagged_files()) >= 2


@pytest.mark.parametrize("file", _tagged_files(), ids=lambda p: p.name)
def test_every_vv_tag_attaches_to_a_function_the_analyzer_also_names(file: Path) -> None:
    """vvtags names only the bare function a tag is attached to (`gate_true`); the decision
    analyzer qualifies it (`tests::gate_true`, `Fixture::test_default`) so ids stay unique across
    impls and modules. That difference is intentional: the last `::` segment must agree, and the
    function must start on or after the tag line, with no other function in between."""
    text = file.read_text(encoding="utf-8")
    scanned = scan_text(text, file.name, "rust")
    assert scanned.problems == []
    assert scanned.tags
    funcs = ar.functions(text, file.name)
    for tag in scanned.tags:
        following = [f for f in funcs if f.start_line >= tag.line]
        assert following, f"{file.name}:{tag.line}: no function after the tag"
        nearest = min(following, key=lambda f: f.start_line)
        assert nearest.name == tag.attached.name, (tag.line, nearest.qualified)
        assert nearest.qualified.rsplit("::", 1)[-1] == tag.attached.name
        between = [f for f in funcs if tag.line < f.start_line < nearest.start_line]
        assert between == []
