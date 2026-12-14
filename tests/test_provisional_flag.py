"""`rr --provisional`: try the gates on a register that still has model-drafted rows.

The register is never edited. The drafted rows count as rows with a trial score, and everything
produced is marked as not a verdict, including the run record, which a run without the flag must
refuse even though the register file (and so its hash) is the same."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from riskrated.cli import EXIT_CONFIG_ERROR, EXIT_GATE_FAILURE, EXIT_OK, main
from riskrated.register import Register, load_register, trial_register

from .conftest import MakeProject

COVERED = (
    "- id: FIN-01\n  domain: FIN\n  score: 25\n"
    "  covering_tests:\n    - pytest:app/tests/test_x.py::test_alpha\n    - functional:scenario_a\n"
)
DRAFTED = (
    "- id: SEC-90\n  status: provisional\n  domain: SEC\n  description: drafted\n"
    "- id: SEC-91\n  status: provisional\n  domain: SEC\n  description: drafted too\n"
    "  covering_tests: [pytest:app/tests/test_x.py::test_alpha]\n"
)


def _project(make_project: MakeProject, text: str = COVERED + DRAFTED) -> Path:
    return make_project(text)


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _record(cfg: Path) -> dict[str, object]:
    found = json.loads((cfg.parent / ".riskrated" / "run-record.json").read_text())
    assert isinstance(found, dict)
    return found


def test_the_loader_split_is_reused_the_helper_only_moves_rows_and_keeps_file_order(
    make_project: MakeProject,
) -> None:
    cfg = _project(make_project, DRAFTED + COVERED)
    plain = load_register(cfg.parent / "register.yaml", "legacy-v0")
    assert [r.id for r in plain.rows] == ["FIN-01"] and len(plain.provisional) == 2
    trial = trial_register(plain, 12, "--provisional-score")
    assert [r.id for r in trial.rows] == ["SEC-90", "SEC-91", "FIN-01"]
    assert [r.score for r in trial.rows] == [12, 12, 25]
    assert trial.provisional == () and trial.sha256 == plain.sha256
    assert trial.trial is not None and trial.trial.ids == ("SEC-90", "SEC-91")
    only_rows = load_register(cfg.parent / "register.yaml", "legacy-v0")
    only_rows = Register(only_rows.path, only_rows.format, only_rows.rows, only_rows.sha256)
    assert trial_register(only_rows, 12, "x") is only_rows  # nothing to convert, nothing marked


def test_a_missing_test_on_a_drafted_row_fails_the_gate_and_the_banner_names_the_score(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _project(make_project)
    register = cfg.parent / "register.yaml"
    before = _digest(register)
    assert main(["run", "--config", str(cfg)]) == EXIT_OK  # a real record, no flag
    capsys.readouterr()

    assert main(["--provisional", "check", "coverage", "--config", str(cfg)]) == EXIT_GATE_FAILURE
    out = capsys.readouterr()
    banner = "PROVISIONAL RUN: 2 model-drafted rows counted as rows with score 12"
    assert banner in out.err and "[gate].min_score" in out.err and "SEC-90, SEC-91" in out.err
    assert banner in out.out and out.out.rstrip().endswith("Not a verdict.")
    assert "SEC-90 (score 12): missing" in out.out  # shows exactly which tests are missing
    assert _digest(register) == before  # the register is never modified


def test_provisional_score_is_used_and_named_and_a_pass_still_prints_the_banner(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _project(make_project)
    assert main(["run", "--config", str(cfg)]) == EXIT_OK
    capsys.readouterr()
    code = main(["--provisional", "--provisional-score", "20", "check", "coverage",
                 "--config", str(cfg)])
    out = capsys.readouterr()
    assert code == EXIT_GATE_FAILURE
    assert "SEC-90 (score 20): missing" in out.out
    assert "with score 20 (from --provisional-score)" in out.out
    # below the gate, no drafted row is gated: the result passes, and still cannot look final
    code = main(["--provisional", "--provisional-score=5", "check", "coverage",
                 "--config", str(cfg)])
    out = capsys.readouterr()
    assert code == EXIT_OK and "PASS" in out.out
    assert "PROVISIONAL RUN" in out.out and "PROVISIONAL RUN" in out.err
    assert "Not a verdict." in out.out


def test_a_trial_run_record_is_marked_and_is_refused_by_a_run_without_the_flag(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    # nothing is missing for the drafted rows once the trial score is below the gate, so the only
    # thing that can make the unflagged check fail is the record's marker
    cfg = _project(make_project, COVERED + DRAFTED)
    trial_run = ["--provisional", "--provisional-score", "3", "run", "--config", str(cfg)]
    assert main(trial_run) == EXIT_OK
    out = capsys.readouterr()
    assert "PROVISIONAL RUN" in out.out and "PROVISIONAL RUN" in out.err
    record = _record(cfg)
    assert record["provisional"] is True and record["provisional_score"] == 3
    assert record["provisional_ids"] == ["SEC-90", "SEC-91"]

    # the same record, same register bytes, hash and checkout: accepted under the flag ...
    assert main(["--provisional", "--provisional-score", "3", "check", "coverage",
                 "--config", str(cfg)]) == EXIT_OK
    assert "written under --provisional" not in capsys.readouterr().err
    # ... and refused without it
    assert main(["check", "coverage", "--config", str(cfg)]) == EXIT_GATE_FAILURE
    out = capsys.readouterr()
    assert "written under --provisional" in out.err and "SEC-90, SEC-91" in out.err
    assert "run record check FAILED" in out.out
    assert main(["check", "trace", "--config", str(cfg)]) == EXIT_GATE_FAILURE
    assert "written under --provisional" in capsys.readouterr().err

    # a real run writes a record without the marker, and the gate then accepts it
    assert main(["run", "--config", str(cfg)]) == EXIT_OK
    assert "provisional" not in _record(cfg)
    assert main(["check", "coverage", "--config", str(cfg)]) == EXIT_OK


def test_rr_check_all_without_the_flag_also_refuses_a_trial_record(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _project(make_project)
    assert main(["--provisional", "--provisional-score", "3", "run", "--config", str(cfg)]) \
        == EXIT_OK
    capsys.readouterr()
    code = main(["check", "all", "--config", str(cfg)])
    out = capsys.readouterr()
    assert code == EXIT_GATE_FAILURE
    assert "written under --provisional" in out.out + out.err


def test_report_matrix_and_render_carry_a_header_and_never_reuse_a_real_file_name(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    cfg = _project(make_project)
    capsys.readouterr()
    assert main(["--provisional", "register", "render", "--config", str(cfg)]) == EXIT_OK
    out = capsys.readouterr()
    assert out.out.startswith(
        "> PROVISIONAL RUN: 2 model-drafted rows counted as rows with score 12"
    )
    assert "SEC-90" in out.out and "Provisional rows (model drafted" not in out.out
    assert "PROVISIONAL RUN" in out.err

    assert main(["--provisional", "report", "--report-version", "1", "--skip-tests",
                 "--out", "-", "--config", str(cfg)]) == EXIT_OK
    out = capsys.readouterr()
    assert out.out.startswith("> **PROVISIONAL RUN: 2 model-drafted rows")
    assert "SEC-90" in out.out and out.out.count("PROVISIONAL RUN") == 1

    assert main(["--provisional", "matrix", "--report-version", "1", "--skip-tests",
                 "--config", str(cfg)]) == EXIT_OK
    out = capsys.readouterr()
    assert "PROVISIONAL RUN" in out.out  # the Wrote line is followed by the banner
    matrix = next(cfg.parent.rglob("traceability-matrix-provisional-*.md"))
    assert matrix.read_text().startswith("> **PROVISIONAL RUN")

    assert main(["--provisional", "report", "--report-version", "1", "--config", str(cfg)]) \
        == EXIT_OK
    capsys.readouterr()
    assert _record(cfg)["provisional"] is True  # a report that re-ran the suites: trial record
    names = [p.name for p in cfg.parent.rglob("*.md")]
    assert any("vv-compliance-audit-report-provisional-" in n for n in names)
    # without the flag the report and the register render are the ordinary ones
    assert main(["register", "render", "--config", str(cfg)]) == EXIT_OK
    out = capsys.readouterr()
    assert "PROVISIONAL RUN" not in out.out + out.err
    assert "Provisional rows (model drafted" in out.out


def test_a_register_with_no_provisional_rows_is_an_ordinary_run_and_says_so(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _project(make_project, COVERED)
    assert main(["--provisional", "run", "--config", str(cfg)]) == EXIT_OK
    out = capsys.readouterr()
    assert "has no provisional rows" in out.err and "PROVISIONAL RUN" not in out.out + out.err
    assert "provisional" not in _record(cfg)
    assert main(["check", "coverage", "--config", str(cfg)]) == EXIT_OK  # a real record


def test_trial_mode_ends_with_the_command(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _project(make_project)
    assert main(["--provisional", "run", "--config", str(cfg)]) == EXIT_OK
    capsys.readouterr()
    assert main(["run", "--config", str(cfg)]) == EXIT_OK
    out = capsys.readouterr()
    assert "PROVISIONAL RUN" not in out.out + out.err and "excluded from every gate" in out.err


@pytest.mark.parametrize(
    ("argv", "needle"),
    [
        (["--provisional-score", "7", "check", "coverage"], "only works together with"),
        (["--provisional", "--provisional-score", "x", "check", "coverage"], "whole number"),
        (["--provisional", "--provisional-score"], "needs a number"),
        (["--provisional", "--provisional-score", "-1", "check", "coverage"], "whole number"),
        (["check", "coverage", "--provisional"], "goes before the command"),
        (["--provisional", "baseline"], "works only with"),
        (["--provisional", "score"], "works only with"),
        (["--provisional", "assurance", "--report-version", "1"], "works only with"),
        (["--provisional", "report", "--standard", "x", "--report-version", "1"],
         "works only with"),
        (["--provisional", "draft", "apply"], "works only with"),
        (["--provisional", "--ci", "check", "coverage"], "refused when CI is detected"),
    ],
)
def test_the_flag_is_refused_where_it_could_save_a_result_built_on_unreviewed_rows(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str], argv: list[str], needle: str
) -> None:
    cfg = _project(make_project)
    capsys.readouterr()
    args = argv if argv[-1] == "--provisional-score" else [*argv, "--config", str(cfg)]
    assert main(args) == EXIT_CONFIG_ERROR
    assert needle in capsys.readouterr().err
    assert not (cfg.parent / ".riskrated").exists()  # nothing was written


def test_the_flag_is_refused_in_ci_and_there_is_no_way_to_turn_it_on_by_environment(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _project(make_project)
    monkeypatch.setenv("CI", "true")
    assert main(["--provisional", "check", "coverage", "--config", str(cfg)]) == EXIT_CONFIG_ERROR
    assert "refused when CI is detected" in capsys.readouterr().err
    monkeypatch.delenv("CI")
    for name in ("RR_PROVISIONAL", "RISKRATED_PROVISIONAL"):
        monkeypatch.setenv(name, "1")
    assert main(["run", "--config", str(cfg)]) == EXIT_OK
    assert "PROVISIONAL RUN" not in capsys.readouterr().out
    cfg.write_text(cfg.read_text() + '\n[assurance]\nprovisional = true\n')
    assert main(["run", "--config", str(cfg)]) == EXIT_CONFIG_ERROR  # no config key either


def test_the_routes_gate_sees_a_drafted_row_only_under_the_flag_and_says_so(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from .routes.test_routes import R, Repo
    from .scans.helpers import commit_all, git, init_git

    repo = Repo(tmp_path / "proj")
    init_git(repo.root)
    git(repo.root, "tag", "base")
    repo.route("payments.py")
    commit_all(repo.root, "add payments route")
    repo.register([], raw=(
        "- id: SEC-01\n  domain: SEC\n  score: 20\n  covering_tests: []\n"
        f"  implementation: [{R}reports.py::handler]\n"
        "- id: SEC-02\n  status: provisional\n  domain: SEC\n"
        f"  implementation: [{R}payments.py::handler]\n"
    ))
    assert repo.rr("check", "--base-ref", "base") == EXIT_GATE_FAILURE
    capsys.readouterr()
    code = main(["--provisional", "check", "routes", "--base-ref", "base",
                 "--config", str(repo.cfg)])
    out = capsys.readouterr()
    # the draft covers the new route, so the gate passes, and the result says it is no verdict
    assert code == EXIT_OK
    assert "PROVISIONAL RUN: 1 model-drafted row counted as a row with score" in out.err
    assert "PROVISIONAL RUN" in out.out and out.out.rstrip().endswith("Not a verdict.")
