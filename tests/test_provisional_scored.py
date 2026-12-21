"""`rr --provisional` keeps a score a person wrote on a provisional row.

The trial score is one flat number for rows that have no score; it never replaces a score a
person set, unless `--provisional-override-scored` (a what-if) says so. `rr register
provisional-report` lists every provisional row with both scores and where they disagree with
the gate."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.cli import EXIT_CONFIG_ERROR, EXIT_GATE_FAILURE, EXIT_OK, main
from riskrated.register import load_register, trial_register

from .conftest import MakeProject

COVERED = (
    "- id: FIN-01\n  domain: FIN\n  score: 25\n"
    "  covering_tests:\n    - pytest:app/tests/test_x.py::test_alpha\n    - functional:scenario_a\n"
)
OVERRIDE_NOTE = "--provisional-override-scored"
# gate threshold is 12 (tests/conftest.py)
PROVISIONAL = (
    "- id: SEC-90\n  status: provisional\n  description: no score\n"
    "- id: SEC-91\n  status: provisional\n  score: 2\n  description: a person said low\n"
    "- id: SEC-92\n  status: provisional\n  score: 20\n  description: a person said high\n"
    "- id: SEC-93\n  status: provisional\n  score: 20\n  description: scored and covered\n"
    "  covering_tests:\n    - pytest:app/tests/test_x.py::test_alpha\n    - functional:scenario_a\n"
    "- id: SEC-94\n  status: provisional\n  score: 15\n  description: half covered\n"
    "  covering_tests:\n    - pytest:app/tests/test_x.py::test_alpha\n"
)


def _project(make_project: MakeProject) -> Path:
    return make_project(COVERED + PROVISIONAL)


def _trial_rows(cfg: Path, score: int = 12, *, override: bool = False) -> dict[str, int]:
    register = load_register(cfg.parent / "register.yaml", "legacy-v0")
    trial = trial_register(register, score, "test", override_scored=override)
    return {r.id: r.score for r in trial.rows}


def test_a_scored_row_keeps_its_score_and_an_unscored_row_gets_the_trial_score(
    make_project: MakeProject,
) -> None:
    cfg = _project(make_project)
    assert _trial_rows(cfg) == {
        "FIN-01": 25, "SEC-90": 12, "SEC-91": 2, "SEC-92": 20, "SEC-93": 20, "SEC-94": 15,
    }
    assert _trial_rows(cfg, 7)["SEC-90"] == 7 and _trial_rows(cfg, 7)["SEC-92"] == 20
    register = trial_register(
        load_register(cfg.parent / "register.yaml", "legacy-v0"), 12, "test"
    )
    assert register.trial is not None
    assert register.trial.own_score_ids == ("SEC-91", "SEC-92", "SEC-93", "SEC-94")
    assert register.trial.overridden_ids == ()


def test_the_override_flag_restores_the_old_behaviour_for_every_provisional_row(
    make_project: MakeProject,
) -> None:
    cfg = _project(make_project)
    rows = _trial_rows(cfg, 9, override=True)
    assert rows == {
        "FIN-01": 25, "SEC-90": 9, "SEC-91": 9, "SEC-92": 9, "SEC-93": 9, "SEC-94": 9,
    }
    register = trial_register(
        load_register(cfg.parent / "register.yaml", "legacy-v0"), 9, "test", override_scored=True
    )
    assert register.trial is not None
    assert register.trial.overridden_ids == ("SEC-91", "SEC-92", "SEC-93", "SEC-94")
    assert register.trial.own_score_ids == ()


def test_the_gate_uses_own_scores_and_the_banner_says_how_many_kept_theirs(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _project(make_project)
    assert main(["run", "--config", str(cfg)]) == EXIT_OK
    capsys.readouterr()
    code = main(["--provisional", "check", "coverage", "--config", str(cfg)])
    out = capsys.readouterr()
    assert code == EXIT_GATE_FAILURE
    assert "SEC-90 (score 12): missing" in out.out  # no score: the flat trial score
    assert "SEC-92 (score 20): missing" in out.out  # the person's 20, not 12
    assert "SEC-94 (score 15): missing validation (functional:)" in out.out
    assert "SEC-91" not in out.out  # the person's 2 is below the gate: not gated
    assert "SEC-93" not in out.out  # covered
    banner = "PROVISIONAL RUN: 5 model-drafted rows counted as rows: 1 with score 12"
    assert banner in out.err and "4 at their own scores" in out.err
    assert "one flat number" in out.err and "not a rating" in out.err
    assert OVERRIDE_NOTE not in out.err



def test_override_gates_a_low_own_score_and_says_so_once_on_stderr(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _project(make_project)
    assert main(["run", "--config", str(cfg)]) == EXIT_OK
    capsys.readouterr()
    code = main(["--provisional", "--provisional-override-scored", "--provisional-score", "12",
                 "check", "coverage", "--config", str(cfg)])
    out = capsys.readouterr()
    assert code == EXIT_GATE_FAILURE
    assert "SEC-91 (score 12): missing" in out.out  # the old behaviour: the person's 2 is replaced
    assert "SEC-92 (score 12): missing" in out.out
    assert out.err.count(OVERRIDE_NOTE) == 1 and "what-if" in out.err
    assert "own scores of 4 rows overridden (what-if)" in out.out
    # a trial run record names the rows whose score was replaced; a run without the flag refuses it
    assert main(["--provisional", "--provisional-override-scored", "run",
                 "--config", str(cfg)]) == EXIT_OK
    record = json.loads((cfg.parent / ".riskrated" / "run-record.json").read_text())
    assert record["provisional_override_scored"] is True
    capsys.readouterr()
    assert main(["check", "coverage", "--config", str(cfg)]) == EXIT_GATE_FAILURE


def test_a_trial_run_record_lists_the_rows_that_kept_their_score(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _project(make_project)
    assert main(["--provisional", "run", "--config", str(cfg)]) == EXIT_OK
    capsys.readouterr()
    record = json.loads((cfg.parent / ".riskrated" / "run-record.json").read_text())
    assert record["provisional_ids"] == ["SEC-90", "SEC-91", "SEC-92", "SEC-93", "SEC-94"]
    assert record["provisional_own_score_ids"] == ["SEC-91", "SEC-92", "SEC-93", "SEC-94"]
    assert "provisional_override_scored" not in record
    assert main(["--provisional", "check", "coverage", "--config", str(cfg)]) == EXIT_GATE_FAILURE
    assert "written under --provisional" not in capsys.readouterr().err


def test_the_override_flag_needs_the_trial_flag_and_goes_before_the_command(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _project(make_project)
    assert main([OVERRIDE_NOTE, "check", "coverage", "--config", str(cfg)]) == EXIT_CONFIG_ERROR
    assert "only works together with --provisional" in capsys.readouterr().err
    assert main(["--provisional", "check", "coverage", OVERRIDE_NOTE,
                 "--config", str(cfg)]) == EXIT_CONFIG_ERROR
    assert "goes before the command" in capsys.readouterr().err


def test_the_report_lists_every_provisional_row_worst_first(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _project(make_project)
    assert main(["register", "provisional-report", "--config", str(cfg)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "Gate threshold: 12" in out and "Trial score: 12" in out and "not a rating" in out
    ids = [line.split()[0] for line in out.splitlines() if line.startswith("SEC-")]
    # own score >= gate and uncovered first (higher score first), then the unscored row the trial
    # gate would fail, then the row a person scored below the gate, then the covered rest
    assert ids == ["SEC-92", "SEC-94", "SEC-90", "SEC-91", "SEC-93"]
    by_id = {line.split()[0]: line for line in out.splitlines() if line.startswith("SEC-")}
    assert "no covering test" in by_id["SEC-92"]
    assert "missing validation coverage" in by_id["SEC-94"]
    assert "own score 2 is below the gate 12" in by_id["SEC-91"]
    assert by_id["SEC-90"].split()[1:4] == ["none", "12", "12"]
    assert by_id["SEC-92"].split()[1:4] == ["20", "-", "20"]
    assert "3 of 5 row(s) flagged." in out


def test_the_report_json_shape_and_the_trial_flags_it_reads(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _project(make_project)
    assert main(["--provisional", "--provisional-override-scored", "--provisional-score", "9",
                 "register", "provisional-report", "--format", "json",
                 "--config", str(cfg)]) == EXIT_OK
    doc = json.loads(capsys.readouterr().out)
    assert doc["schema"] == "riskrated-provisional-report/1"
    assert (doc["gate_threshold"], doc["trial_score"], doc["override_scored"]) == (12, 9, True)
    assert doc["trial_score_source"] == "--provisional-score"
    first = doc["rows"][0]
    assert first == {
        "id": "SEC-92", "own_score": 20, "trial_score_applied": 9, "score_used": 9,
        "covering_tests": 0, "missing_layers": ["verification", "validation"],
        "discrepancy": "own_score_uncovered",
    }
    rows = {r["id"]: r for r in doc["rows"]}
    assert rows["SEC-90"]["own_score"] is None and rows["SEC-90"]["discrepancy"] is None
    assert rows["SEC-91"]["discrepancy"] == "own_score_below_gate"
    assert rows["SEC-93"]["missing_layers"] == [] and rows["SEC-93"]["discrepancy"] is None
    # without the flags: the gate threshold is the trial score and a scored row keeps its score
    assert main(["register", "provisional-report", "--format", "json",
                 "--config", str(cfg)]) == EXIT_OK
    plain = {r["id"]: r for r in json.loads(capsys.readouterr().out)["rows"]}
    assert plain["SEC-92"]["trial_score_applied"] is None and plain["SEC-92"]["score_used"] == 20
    assert plain["SEC-90"]["trial_score_applied"] == 12


def test_the_report_is_read_only_and_works_with_no_provisional_rows(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project(COVERED)
    assert main(["register", "provisional-report", "--config", str(cfg)]) == EXIT_OK
    assert "Provisional rows in" in capsys.readouterr().out
    assert not (cfg.parent / ".riskrated").exists()
