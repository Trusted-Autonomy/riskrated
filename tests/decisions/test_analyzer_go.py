"""Go analyzer behavior beyond the corpus tables: failures, limits, hashes, ids, file notes and
the solver model."""

from __future__ import annotations

from typing import Any

import pytest

pytest.importorskip("tree_sitter_go", reason="install the go extra: uv sync --extra go")

from riskrated.decisions import analyzer_go as ag  # noqa: E402
from riskrated.decisions.engine import Config, analyze_decision  # noqa: E402
from riskrated.decisions.ir import render  # noqa: E402
from riskrated.decisions.solver import EvalModel  # noqa: E402
from riskrated.errors import GrammarMissingError  # noqa: E402

HEAD = "package p\n\n"


def ex(body: str, path: str = "t.go") -> list[Any]:
    return ag.extract(HEAD + body, path, condition_cap=12)


GATE = "func f(a, b bool) bool {\n\treturn a && b\n}\n"


def test_syntax_error_is_a_parse_failure_naming_the_position() -> None:
    with pytest.raises(ag.ParseFailure) as err:
        ex("func f(a bool) bool {\n\tif a && {\n}\n")
    assert "t.go" in str(err.value) and "line" in str(err.value)


def test_missing_node_is_a_parse_failure() -> None:
    with pytest.raises(ag.ParseFailure):
        ex("func f(a bool) bool { return a && }\n")


def test_pathological_nesting_is_a_per_file_failure_not_a_traceback() -> None:
    deep = "func f(a bool) bool { return " + "!(a || " * 400 + "a" + ")" * 400 + " }\n"
    with pytest.raises(ag.ParseFailure) as err:
        ex(deep)
    assert "nesting" in str(err.value) or "deeper" in str(err.value)


def test_bom_is_ignored() -> None:
    (d,) = ag.extract("﻿" + HEAD + GATE, "t.go")
    assert render(d.expression) == "A and B"


def test_condition_cap_marks_decision_unanalyzable() -> None:
    names = [f"c{i}" for i in range(14)]
    src = f"func f({', '.join(names)} bool) bool {{ return {' && '.join(names)} }}\n"
    (d,) = ag.extract(HEAD + src, "t.go", condition_cap=12)
    assert not d.analyzable and "cap" in (d.unanalyzable_reason or "")


def test_missing_extra_fails_closed_naming_the_install_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def blocked(name: str) -> Any:
        raise ImportError(name)

    monkeypatch.setattr(ag, "_PARSER", None)
    monkeypatch.setattr(ag.importlib, "import_module", blocked)
    with pytest.raises(GrammarMissingError) as err:
        ex(GATE)
    assert "riskrated[go]" in str(err.value) and "skipped silently" in str(err.value)


def test_grammar_version_is_reported() -> None:
    v = ag.grammar_version()
    assert v is not None and v[0].isdigit()


def test_decisions_are_deterministic_across_runs() -> None:
    a = [(d.id, d.source_hash) for d in ex(GATE)]
    b = [(d.id, d.source_hash) for d in ex(GATE)]
    assert a == b and len(a) == 1


def test_editing_a_condition_changes_the_hash_but_not_the_id() -> None:
    one = ex(GATE)[0]
    two = ex(GATE.replace("&&", "||"))[0]
    assert one.id == two.id and one.source_hash != two.source_hash


def test_reformatting_and_comments_do_not_change_the_hash() -> None:
    spaced = "func f(a, b bool) bool {\n\treturn a /* c */ &&\n\t\tb // t\n}\n"
    assert ex(GATE)[0].source_hash == ex(spaced)[0].source_hash


def test_swapping_operand_order_changes_the_hash() -> None:
    assert ex(GATE)[0].source_hash != ex(GATE.replace("a && b", "b && a"))[0].source_hash


def test_integer_and_or_are_not_logic() -> None:
    assert ex("func f(a, b uint8) uint8 { return a & b | a }\n") == []


def test_a_lone_negation_and_a_plain_condition_are_not_decisions() -> None:
    src = (
        "func f(a bool) int {\n\tif !a {\n\t\treturn 1\n\t}\n"
        "\tif a {\n\t\treturn 2\n\t}\n\treturn 0\n}\n"
    )
    assert ex(src) == []


def test_ids_use_dot_for_methods_and_drop_pointer_and_type_arguments() -> None:
    src = (
        "type Box[T any] struct{ ok bool }\n"
        "func (b *Box[T]) Get(x bool) bool { return b.ok && x }\n"
        "func (b Box[T]) Put(x bool) bool { return b.ok || x }\n"
    )
    assert [d.id for d in ex(src)] == ["t.go::Box.Get::1", "t.go::Box.Put::1"]


def test_a_decision_outside_any_function_is_in_the_module_scope() -> None:
    (d,) = ex("var a, b = true, false\n\nvar c = a && b\n")
    assert d.id == "t.go::<module>::1" and not d.analyzable


def test_solver_model_is_short_circuit_and_marks_the_skipped_operand() -> None:
    assert ag.SEMANTICS is EvalModel.SHORT_CIRCUIT
    analysis = analyze_decision(ex(GATE)[0], Config())
    assert analysis.result is not None
    values = {v.vector.values for v in analysis.result.universe}
    assert ("F", "U") in values  # `a` false: `b` is never evaluated


# --- file notes: nothing is skipped by path, everything is said ---------------------------------


def test_test_file_vendor_path_and_build_constraints_are_noted_not_skipped() -> None:
    plain = ag.file_notes("pkg/x.go", [])
    assert plain == ()
    assert any("_test.go" in n for n in ag.file_notes("pkg/x_test.go", []))
    assert any("vendor/" in n for n in ag.file_notes("svc/vendor/lib/x.go", []))
    assert not any("vendor/" in n for n in ag.file_notes("svc/vendorx/x.go", []))
    assert any("linux" in n for n in ag.file_notes("pkg/x_linux.go", []))
    assert any("amd64" in n for n in ag.file_notes("pkg/x_linux_amd64.go", []))
    assert any("windows" in n for n in ag.file_notes("pkg/x_windows_test.go", []))
    assert ag.file_notes("pkg/linux.go", []) == ()
    assert any("linux && !race" in n for n in ag.file_notes("a.go", ["//go:build linux && !race"]))
    assert any("ignore" in n for n in ag.file_notes("a.go", ["// +build ignore"]))


def test_extract_attaches_the_file_notes_to_every_decision() -> None:
    got = ex(GATE, "svc/vendor/x_linux_test.go")
    assert len(got) == 1
    notes = " ".join(got[0].semantic_notes)
    assert "_test.go" in notes and "vendor/" in notes and "GOOS" in notes
