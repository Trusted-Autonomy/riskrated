"""The shipped example (`examples/seatwise`) stays green, and its gates can still go red.

The example is copied to a temporary directory and driven through `riskrated.cli.main`, the way a
reader would drive it, so a change to the tool that breaks the example (or a change to the example
that breaks its own register) fails here. The example's layers run `python`, so the interpreter
running this test is put first on PATH. Nothing here touches the network or a model.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

from riskrated.cli import EXIT_GATE_FAILURE, EXIT_OK, main

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "seatwise"

# The only validation (functional:) citation of SEC-04, a gated row (score 12).
ONLY_SCENARIO = "    - functional:forged_webhook_does_not_grant_seats\n"


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    dest = tmp_path / "seatwise"
    shutil.copytree(
        EXAMPLE, dest,
        ignore=shutil.ignore_patterns(".riskrated", "reports", "__pycache__", ".pytest_cache"),
    )
    monkeypatch.setenv("PATH", f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}")
    return dest


def rr(project: Path, *argv: str) -> int:
    return main([*argv, "--config", str(project / "riskrated.toml")])


def test_example_runs_and_both_gates_pass(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert rr(project, "run") == EXIT_OK
    assert "verification: passed" in capsys.readouterr().out
    assert rr(project, "check", "coverage") == EXIT_OK
    assert "V&V coverage gate: PASS" in capsys.readouterr().out
    assert rr(project, "check", "trace") == EXIT_OK
    assert "No dead references" in capsys.readouterr().out


def test_removing_the_only_covering_scenario_fails_coverage(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    register = project / "register.yaml"
    text = register.read_text(encoding="utf-8")
    assert text.count(ONLY_SCENARIO) == 1
    register.write_text(text.replace(ONLY_SCENARIO, ""), encoding="utf-8")
    assert rr(project, "run") == EXIT_OK
    capsys.readouterr()
    assert rr(project, "check", "coverage") == EXIT_GATE_FAILURE
    assert "SEC-04 (score 12): missing validation (functional:) coverage" in (
        capsys.readouterr().out
    )


def test_a_dead_citation_fails_trace(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    register = project / "register.yaml"
    text = register.read_text(encoding="utf-8")
    register.write_text(
        text.replace("test_closed_account_is_blocked", "test_closed_account_is_denied"),
        encoding="utf-8",
    )
    assert rr(project, "run") == EXIT_OK
    capsys.readouterr()
    assert rr(project, "check", "trace") == EXIT_GATE_FAILURE
    assert "dead pytest reference" in capsys.readouterr().out
