"""docs/examples/quickstart stays runnable: the commands in docs/usage-guide.md work on it.

The example is copied to a temp dir and driven through `main()`, as a reader would drive `rr`.
`rr run` shells out to pytest, so each test that runs it costs a fraction of a second.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

from riskrated.cli import EXIT_GATE_FAILURE, EXIT_OK, main

EXAMPLE = Path(__file__).resolve().parent.parent / "docs" / "examples" / "quickstart"
DROP_FUNCTIONAL = '    - "functional:checkout_with_discount_code"\n'
RENAMED = "test_full_discount_gives_zero_not_negative"


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A fresh copy of the example. The example's config says `python`; make that this one."""
    dest = tmp_path / "quickstart"
    shutil.copytree(
        EXAMPLE, dest, ignore=shutil.ignore_patterns("__pycache__", ".pytest_cache", ".riskrated")
    )
    monkeypatch.setenv("PATH", str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"])
    return dest


def rr(project: Path, *argv: str) -> int:
    return main([*argv, "--config", str(project / "riskrated.toml")])


def edit(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text, f"{old!r} is not in {path.name}; the example changed under this test"
    path.write_text(text.replace(old, new), encoding="utf-8")


def test_example_passes_both_gates(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert rr(project, "run") == EXIT_OK
    assert "verification: passed" in capsys.readouterr().out
    assert (project / ".riskrated" / "run-record.json").is_file()

    assert rr(project, "check", "coverage") == EXIT_OK
    assert "coverage gate: PASS" in capsys.readouterr().out
    assert rr(project, "check", "trace") == EXIT_OK
    assert "No dead references" in capsys.readouterr().out


def test_gates_are_red_until_the_suite_has_been_run(project: Path) -> None:
    assert rr(project, "check", "coverage") == EXIT_GATE_FAILURE
    assert rr(project, "check", "trace") == EXIT_GATE_FAILURE


def test_removed_citation_fails_coverage_and_restoring_it_passes(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    register = project / "risk_register.yaml"
    original = register.read_text(encoding="utf-8")
    edit(register, DROP_FUNCTIONAL, "")
    assert rr(project, "run") == EXIT_OK
    capsys.readouterr()

    assert rr(project, "check", "coverage") == EXIT_GATE_FAILURE
    assert "PRC-02 (score 15): missing validation (functional:) coverage" in (
        capsys.readouterr().out
    )

    register.write_text(original, encoding="utf-8")
    assert rr(project, "run") == EXIT_OK
    assert rr(project, "check", "coverage") == EXIT_OK


def test_renamed_test_is_a_dead_citation_and_coverage_does_not_notice(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    edit(project / "tests" / "test_pricing.py", f"def {RENAMED}", "def test_full_discount_is_zero")
    assert rr(project, "run") == EXIT_OK
    capsys.readouterr()

    assert rr(project, "check", "trace") == EXIT_GATE_FAILURE
    assert f"PRC-02: dead pytest reference 'pytest:tests/test_pricing.py::{RENAMED}'" in (
        capsys.readouterr().out
    )
    assert rr(project, "check", "coverage") == EXIT_OK  # it only counts citations


def test_editing_the_register_after_the_run_invalidates_the_record(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert rr(project, "run") == EXIT_OK
    edit(project / "risk_register.yaml", "score: 4\n", "score: 5\n")
    capsys.readouterr()

    assert rr(project, "check", "coverage") == EXIT_GATE_FAILURE
    err = capsys.readouterr().err
    assert "run record is stale: register hash differs" in err


def test_render_matrix_and_report_write_their_outputs(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert rr(project, "register", "render") == EXIT_OK
    out = capsys.readouterr().out
    assert "### CRITICAL" in out and "PRC-01" in out and "PRC-04" in out

    assert rr(project, "matrix", "--report-version", "0.1.0") == EXIT_OK
    assert rr(project, "report", "--report-version", "0.1.0") == EXIT_OK
    audits = project / "docs" / "audits"
    matrix = next(audits.glob("traceability-matrix-*.md")).read_text(encoding="utf-8")
    report = next(audits.glob("vv-compliance-audit-report-*.md")).read_text(encoding="utf-8")
    assert "PRC-02" in matrix
    assert "2 of 2 gated risks" in report
    assert rr(project, "check", "coverage") == EXIT_OK  # outputs under docs/audits do not stale it
