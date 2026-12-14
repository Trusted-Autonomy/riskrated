"""The docstring vector table: how a test file declares the vectors it realises."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.cli import main

from .fixture import write_project

DEC = "authz.py::can_access::1"
FUNCS = """

def test_owner():
    assert True


def test_admin():
    assert True


def test_neither():
    assert True


def test_anon():
    assert True
"""


def module(doc_body: str) -> str:
    return f'"""Module docs.\n\n{doc_body}\n"""\n' + FUNCS


def names(who: object) -> list[str]:
    """`declared_by` entries read `test (source file:line)`; keep the test name."""
    assert isinstance(who, list)
    return [str(w).split(" (")[0] for w in who]


def decision_json(root: Path, capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, object]]:
    code = main(["check", "authz", "--project", str(root), "--json"])
    data = json.loads(capsys.readouterr().out)
    [dec] = [d for d in data["decisions"] if d["id"] == DEC]
    return code, dec


def setup(tmp_path: Path, doc: str) -> Path:
    write_project(tmp_path, tests=module(doc))
    return tmp_path


def test_positional_vectors_with_outcome_and_test_names(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    doc = """rr authz: authz.py::can_access
    T,T,U -> T   owner of the object          test_owner
    T,F,T -> T   admin                        test_admin
    T,F,F -> F   neither                      test_neither
    F,U,U -> F   not logged in                test_anon
    """
    code, dec = decision_json(setup(tmp_path, doc), capsys)
    assert dec["status"] == "PASS", code
    assert [names(r["declared_by"]) for r in dec["required"]] == [
        ["test_owner"],
        ["test_admin"],
        ["test_neither"],
        ["test_anon"],
    ]
    assert {c["source"] for c in dec["claims"]} == {"docstring"}


def test_named_compact_and_slash_forms_and_continuation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    doc = """rr authz: authz.py::can_access
    A=T B=T C=U -> T (test_owner) / A=F B=U C=U -> F (test_anon)    owner and anon
    TFT -> T   admin; a full T/F assignment is the same vector as T,F,T    test_admin
    T,F,F -> F    neither    ...[neither]
    """
    code, dec = decision_json(setup(tmp_path, doc), capsys)
    by_label = {r["label"]: names(r["declared_by"]) for r in dec["required"]}
    assert by_label["v1"] == ["test_owner"]
    assert by_label["v4"] == ["test_anon"]
    assert by_label["v2"] == ["test_admin"]
    # `...[id]` continues the previous test name with a parametrization id
    assert by_label["v3"] == ["test_admin[neither]"]
    assert dec["status"] == "PASS", code


def test_outcome_only_line_is_unvalued_when_several_vectors_share_the_outcome(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    doc = """rr authz: authz.py::can_access
    T   some allowed case    test_owner
    """
    code, dec = decision_json(setup(tmp_path, doc), capsys)
    assert code == 1
    assert [f["code"] for f in dec["findings"] if f["code"] != "uncovered-condition"] == [
        "declared-vector-unvalued"
    ]
    assert all(r["missing"] for r in dec["required"])  # an unvalued claim covers nothing


def test_contradicting_outcome_is_infeasible(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    doc = """rr authz: authz.py::can_access
    T,T,U -> F   claims the owner is refused    test_owner
    """
    code, dec = decision_json(setup(tmp_path, doc), capsys)
    assert code == 1
    assert any(f["code"] == "declared-vector-not-feasible" for f in dec["findings"])
    assert all(r["missing"] for r in dec["required"])


def test_vector_without_a_test_name_is_declared_test_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    doc = """rr authz: authz.py::can_access
    T,T,U -> T   owner of the object
    """
    code, dec = decision_json(setup(tmp_path, doc), capsys)
    assert code == 1
    assert any(f["code"] == "declared-test-missing" for f in dec["findings"])


def test_table_naming_no_decision_is_reported(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    doc = """rr authz: authz.py::renamed_function
    T,T -> T   x    test_owner
    """
    setup(tmp_path, doc)
    code = main(["check", "authz", "--project", str(tmp_path)])
    out = capsys.readouterr().out
    assert code == 1
    assert "declared-table-orphaned" in out and "renamed_function" in out


def test_lines_after_a_blank_line_are_prose_not_vectors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    doc = """rr authz: authz.py::can_access
    T,T,U -> T   owner    test_owner

    T,F,T -> T   this line follows a blank line, so it is prose    test_admin
    """
    _, dec = decision_json(setup(tmp_path, doc), capsys)
    declared = [r["label"] for r in dec["required"] if not r["missing"]]
    assert declared == ["v1"]
