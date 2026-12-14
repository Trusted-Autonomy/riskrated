"""A first-adopter shaped project, driven through `rr` the way a team would."""

from __future__ import annotations

import json

import pytest

from riskrated.cli import main as rr_main

from .conftest import TEST_GAPS, MakeFindings, sec_row

# the whole layer is green: F-03's strict xfail would XPASS(strict) and fail a full pytest run
GREEN_TESTS = TEST_GAPS.split("\n\n@pytest.mark.xfail(strict=True, reason=\"F-03")[0] + "\n"

XF = "pytest:app/tests/test_gaps.py::test_f01_preclaim"
OK = "pytest:app/tests/test_gaps.py::test_f02_redirect_is_allow_listed"
SCENARIO = "functional:scenario_a"


def _rr(project, *argv: str) -> int:  # type: ignore[no-untyped-def]
    return rr_main([*argv, "--config", str(project.config)])


def test_review_to_verified_fix_workflow(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = [
        sec_row("SEC-01", [XF, SCENARIO], {"id": "F-01", "state": "open"}),
        sec_row("SEC-02", [OK, SCENARIO], {"id": "F-02", "state": "fixed-unverified"}),
    ]
    project = make_findings(
        rows=rows,
        test_gaps=GREEN_TESTS,
        findings_table=(
            'reports = ["vv/review.md"]\nfail_on = ["review-finding-without-register-row"]\n'
        ),
    )
    project.init_git()

    # 1. the unchanged gates accept a strict-xfail test as an ordinary resolvable citation
    assert _rr(project, "run") == 0
    assert _rr(project, "check", "coverage") == 0
    assert _rr(project, "check", "trace") == 0
    capsys.readouterr()

    # 2. F-03 and F-04 have no row: the findings gate fails, the gap list says what to write
    assert _rr(project, "check", "findings") == 1
    out = capsys.readouterr().out
    assert "review-finding-without-register-row: F-03" in out
    assert "review-finding-without-register-row: F-04" in out
    assert _rr(project, "gaps", "--format", "json") == 0
    doc = json.loads(capsys.readouterr().out)
    assert [t["isolates"] for t in doc["tests"]] == [["F-03"], ["F-04"]]
    assert doc["uncovered_rows"] == []  # the run record exists; every row meets the threshold

    # 3. F-02 is claimed fixed: verify it; the run record must not go stale because of it
    assert _rr(project, "verify-fix", "F-02") == 0
    assert _rr(project, "findings", "import", str(project.root / "vv" / "review.md")) == 0
    capsys.readouterr()
    assert _rr(project, "check", "coverage") == 0
    assert _rr(project, "check", "trace") == 0

    # 4. status shows the computed state next to the register's
    assert _rr(project, "findings", "status") == 0
    assert "fixed-unverified -> fixed-verified" in capsys.readouterr().out


def test_unchanged_project_without_findings_config_is_untouched(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings(
        rows=[sec_row("SEC-01", [OK, SCENARIO])], findings_table=None, test_gaps=GREEN_TESTS
    )
    assert _rr(project, "run") == 0
    assert _rr(project, "check", "coverage") == 0
    assert "V&V coverage gate: PASS" in capsys.readouterr().out
    assert _rr(project, "check", "findings") == 0
    assert "Findings gate: off" in capsys.readouterr().out
