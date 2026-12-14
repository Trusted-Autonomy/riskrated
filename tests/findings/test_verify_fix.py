"""`rr verify-fix`: reruns the covering tests, records the commit, never edits the register."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from riskrated.cli import main as rr_main
from riskrated.config import load_config
from riskrated.findings.cli import check_main
from riskrated.findings.verify_cli import main as verify_main
from riskrated.runrecord import current_tree_hash

from .conftest import MakeFindings, Project, sec_row

F01 = "pytest:app/tests/test_gaps.py::test_f01_preclaim"
F02 = "pytest:app/tests/test_gaps.py::test_f02_redirect_is_allow_listed"
F03 = "pytest:app/tests/test_gaps.py::test_f03_error_leak"
CLOCK = datetime(2025, 1, 2, 3, 4, 5, tzinfo=UTC)
RECORDS = ".riskrated/fix-verifications.json"


def _verify(project: Project, *args: str) -> int:
    return verify_main(project.argv(*args), clock=lambda: CLOCK)


def _fixed_project(make_findings: MakeFindings, state: str = "fixed-unverified") -> Project:
    rows = [
        sec_row("SEC-02", [F02], {"id": "F-02", "state": state}),
    ]
    return make_findings(
        rows=rows,
        findings_table=(
            'reports = ["vv/review.md"]\nfail_on = ["fixed-unverified", "stale-verification"]\n'
        ),
    )


def _records(project: Project) -> list[dict]:
    return json.loads((project.root / RECORDS).read_text())["records"]


def test_success_records_commit_hashes_and_clock_and_prints_the_register_edit(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _fixed_project(make_findings)
    head = project.init_git()
    assert _verify(project, "F-02") == 0
    out = capsys.readouterr().out
    assert f"PASSED {F02}" in out
    assert f"commit {head[:12]}" in out
    assert "register NOT changed" in out and "state: fixed-verified" in out
    assert "does not show the tests demonstrate the finding" in out
    (record,) = _records(project)
    assert record["outcome"] == "verified" and record["git_sha"] == head
    assert record["verified_at"] == "2025-01-02T03:04:05Z"
    assert record["finding_id"] == "F-02" and record["row_id"] == "SEC-02"
    assert record["source_report"] == "vv/review.md"
    assert list(record["test_files"]) == ["app/tests/test_gaps.py"]
    assert record["git_tree"] and record["tool_version"]
    assert record["tests"][0] == {"entry": F02, "outcome": "passed", "nodes": 1}


def test_gate_accepts_a_verified_fix_and_tells_the_human_what_to_edit(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _fixed_project(make_findings)
    project.init_git()
    assert check_main(project.argv()) == 1  # fixed-unverified: no record yet
    capsys.readouterr()
    assert _verify(project, "F-02") == 0
    capsys.readouterr()
    assert check_main(project.argv()) == 0
    out = capsys.readouterr().out
    assert "Verified, register still says fixed-unverified" in out
    assert "state: fixed-verified" in out
    # the human makes the edit; the register then agrees with the record
    (project.root / "register.yaml").write_text(
        json.dumps([sec_row("SEC-02", [F02], {"id": "F-02", "state": "fixed-verified"})])
    )
    assert check_main(project.argv()) == 0
    assert "Verified, register still says" not in capsys.readouterr().out


def test_strict_xfail_that_still_fails_means_not_fixed_and_writes_no_record(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    claim = {"id": "F-01", "state": "fixed-unverified"}
    project = make_findings(rows=[sec_row("SEC-01", [F01], claim)])
    assert _verify(project, "F-01") == 1
    out = capsys.readouterr().out
    assert "NOT FIXED" in out and "still marked strict xfail and still failing" in out
    assert "NOT VERIFIED" in out and "Re-run by hand:" in out
    assert not (project.root / RECORDS).exists()


def test_record_failure_keeps_history_but_never_verifies(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings(
        rows=[sec_row("SEC-01", [F01], {"id": "F-01", "state": "fixed-unverified"})],
        findings_table='reports = ["vv/review.md"]\nfail_on = ["fixed-unverified"]\n',
    )
    assert _verify(project, "F-01", "--record-failure") == 1
    assert [r["outcome"] for r in _records(project)] == ["failed"]
    capsys.readouterr()
    assert check_main(project.argv("--no-probe")) == 1
    assert "the last verification attempt failed" in capsys.readouterr().out


def test_xfail_now_passing_is_reported_and_blocks_verification(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    claim = {"id": "F-03", "state": "fixed-unverified"}
    project = make_findings(rows=[sec_row("SEC-03", [F03], claim)])
    assert _verify(project, "F-03") == 1
    out = capsys.readouterr().out
    assert "xfail-now-passing" in out and "remove the marker" in out


def test_dry_run_runs_nothing_and_records_nothing(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _fixed_project(make_findings)
    assert _verify(project, "F-02", "--dry-run") == 0
    out = capsys.readouterr().out
    assert "would run" in out and "tests/test_gaps.py::test_f02" in out
    assert "dry run: nothing was run" in out
    assert not (project.root / RECORDS).exists()


def test_unknown_finding_and_uncited_finding_are_exit_two(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _fixed_project(make_findings)
    assert _verify(project, "F-77") == 2
    err = capsys.readouterr().err
    assert "no register row cites finding 'F-77'" in err and "finding: {id: F-77}" in err
    assert _verify(project, "F-02", "--row", "SEC-99") == 2
    assert "rows citing it: SEC-02" in capsys.readouterr().err


def test_row_without_pytest_tests_is_not_verified(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    claim = {"id": "F-02", "state": "fixed-unverified"}
    project = make_findings(rows=[sec_row("SEC-02", ["functional:scenario_a"], claim)])
    assert _verify(project, "F-02") == 1
    out = capsys.readouterr().out
    assert "cites no pytest test" in out and "not run (not a pytest layer" in out


def test_a_cited_test_pytest_cannot_find_does_not_verify(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings(
        rows=[sec_row("SEC-02", ["pytest:app/tests/test_gaps.py::test_missing"], {"id": "F-02"})]
    )
    assert _verify(project, "F-02") == 1
    assert "no result" in capsys.readouterr().out


def test_editing_the_covering_test_file_makes_the_verification_stale(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _fixed_project(make_findings)
    project.init_git()
    assert _verify(project, "F-02") == 0
    capsys.readouterr()
    assert check_main(project.argv()) == 0
    capsys.readouterr()
    test_file = project.root / "app" / "tests" / "test_gaps.py"
    test_file.write_text(test_file.read_text() + "\n# an edit\n")
    assert check_main(project.argv()) == 1
    out = capsys.readouterr().out
    assert "stale-verification: F-02" in out and "changed since verification" in out
    assert "rerun rr verify-fix F-02" in out
    assert _verify(project, "F-02") == 0  # a fresh record un-stales it
    capsys.readouterr()
    assert check_main(project.argv()) == 0


def test_changing_the_rows_covering_tests_makes_the_verification_stale(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _fixed_project(make_findings)
    assert _verify(project, "F-02") == 0
    capsys.readouterr()
    rows = [sec_row("SEC-02", [F02, F01], {"id": "F-02", "state": "fixed-unverified"})]
    (project.root / "register.yaml").write_text(json.dumps(rows))
    assert check_main(project.argv("--no-probe")) == 1
    assert "covering pytest tests changed" in capsys.readouterr().out


def test_without_git_the_record_says_so(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(Path(make_findings().root.parent)))
    project = _fixed_project(make_findings)
    assert _verify(project, "F-02") == 0
    assert "no git commit" in capsys.readouterr().out
    (record,) = _records(project)
    assert record["git_sha"] is None and record["git_tree"] is None


def test_verification_files_do_not_make_the_run_record_look_stale(
    make_findings: MakeFindings,
) -> None:
    project = _fixed_project(make_findings)
    project.init_git()
    config = load_config(project.config)
    before = current_tree_hash(config)
    assert before
    assert _verify(project, "F-02") == 0
    assert (project.root / RECORDS).is_file()
    assert current_tree_hash(config) == before


def test_wired_into_the_main_cli(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = _fixed_project(make_findings)
    assert rr_main(["verify-fix", "F-02", "--dry-run", "--config", str(project.config)]) == 0
    assert "would run" in capsys.readouterr().out
