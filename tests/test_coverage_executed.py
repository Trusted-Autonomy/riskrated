"""The coverage PASS line says which cited layers were listed but not executed.

The default project has a pytest layer (run by `rr run`) and a manifest layer (`functional:`,
whose scenarios are listed and never run: its run status is `not-run`).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from riskrated.cli import EXIT_GATE_FAILURE, EXIT_OK, main
from riskrated.reports import COVERED_NOT_EXECUTED

from .conftest import MakeProject, good_row


def run(config: Path, *argv: str) -> int:
    return main([*argv, "--config", str(config)])


def test_pass_line_names_the_layer_that_was_listed_not_executed(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project()
    assert run(cfg, "run") == EXIT_OK
    capsys.readouterr()
    assert run(cfg, "check", "coverage") == EXIT_OK
    out = capsys.readouterr().out
    assert "PASS (listed, not executed: validation)" in out
    assert "has verification and validation coverage" not in out


def test_pass_line_without_a_run_record_says_nothing_ran(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project()
    assert run(cfg, "check", "coverage", "--allow-missing-run") == EXIT_OK
    assert "listed, not executed: verification, validation" in capsys.readouterr().out


def test_a_layer_no_gated_row_cites_is_not_reported(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project([good_row(score=2, covering_tests=[])])  # nothing gated, nothing cited
    assert run(cfg, "run") == EXIT_OK
    capsys.readouterr()
    assert run(cfg, "check", "coverage") == EXIT_OK
    assert "listed, not executed" not in capsys.readouterr().out


def test_require_executed_flag_fails_the_gate(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project()
    assert run(cfg, "run") == EXIT_OK
    capsys.readouterr()
    assert run(cfg, "check", "coverage", "--require-executed") == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert "coverage gate: FAIL" in out
    assert "validation: cited by gated rows but not executed" in out


def test_require_executed_config_key_fails_the_gate_and_check_all(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project()
    text = cfg.read_text(encoding="utf-8")
    assert "[gate]" in text
    cfg.write_text(text.replace("[gate]", "[gate]\nrequire_executed = true", 1), encoding="utf-8")
    assert run(cfg, "run") == EXIT_OK
    capsys.readouterr()
    assert run(cfg, "check", "coverage") == EXIT_GATE_FAILURE
    assert run(cfg, "check", "all") == EXIT_GATE_FAILURE
    assert "rr check coverage: FAIL" in capsys.readouterr().out


def test_check_all_header_carries_the_qualifier(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project()
    assert run(cfg, "run") == EXIT_OK
    capsys.readouterr()
    run(cfg, "check", "all")
    assert "rr check coverage: PASS (listed, not executed: validation)" in capsys.readouterr().out


def test_matrix_and_report_label_rows_that_cite_a_not_executed_layer(
    make_project: MakeProject, tmp_path: Path
) -> None:
    cfg = make_project()
    assert run(cfg, "run") == EXIT_OK
    matrix, report = tmp_path / "m.md", tmp_path / "r.md"
    assert run(cfg, "matrix", "--report-version", "1", "--out", str(matrix)) == EXIT_OK
    assert run(cfg, "report", "--report-version", "1", "--out", str(report)) == EXIT_OK
    for path in (matrix, report):
        text = path.read_text(encoding="utf-8")
        assert COVERED_NOT_EXECUTED in text
        assert "CLOSED" not in text
    assert "PASS (listed, not executed: validation)" in report.read_text(encoding="utf-8")


def test_row_citing_only_an_executed_layer_keeps_the_closed_label(
    make_project: MakeProject, tmp_path: Path
) -> None:
    cfg = make_project([good_row(
        score=25, covering_tests=["pytest:app/tests/test_x.py::test_alpha"],
    )])
    assert run(cfg, "run") == EXIT_OK
    matrix = tmp_path / "m.md"
    assert run(cfg, "matrix", "--report-version", "1", "--out", str(matrix)) == EXIT_OK
    text = matrix.read_text(encoding="utf-8")
    assert "CLOSED" in text and COVERED_NOT_EXECUTED not in text


def test_report_title_is_neutral_unless_legacy_title_is_asked_for(
    make_project: MakeProject, tmp_path: Path
) -> None:
    cfg = make_project()
    assert run(cfg, "run") == EXIT_OK
    new, old = tmp_path / "new.md", tmp_path / "old.md"
    assert run(cfg, "report", "--report-version", "1", "--out", str(new)) == EXIT_OK
    legacy = ("report", "--report-version", "1", "--legacy-title", "--out", str(old))
    assert run(cfg, *legacy) == EXIT_OK
    first = new.read_text(encoding="utf-8").splitlines()[0]
    assert first.endswith("-- Risk-register coverage report")
    assert "Compliance Audit" not in new.read_text(encoding="utf-8")
    assert "V&V Compliance Audit Report" in old.read_text(encoding="utf-8").splitlines()[0]
