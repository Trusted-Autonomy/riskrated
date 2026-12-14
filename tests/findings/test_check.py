"""`rr check findings`: the gap types, exit codes, report-only stage, the off switch."""

from __future__ import annotations

import json

import pytest

from riskrated.cli import main as rr_main
from riskrated.findings.cli import check_main

from .conftest import MakeFindings, sec_row

F01 = "pytest:app/tests/test_gaps.py::test_f01_preclaim"
F02 = "pytest:app/tests/test_gaps.py::test_f02_redirect_is_allow_listed"
F03 = "pytest:app/tests/test_gaps.py::test_f03_error_leak"


def _all_cited(**state: str) -> list[dict]:
    return [
        sec_row("SEC-01", [F01], {"id": "F-01"}),
        sec_row("SEC-02", [F02], {"id": "F-02", "state": "accepted-risk"}),
        sec_row("SEC-03", [F02], {"id": "F-03", "state": "false-positive"}),
        sec_row("SEC-04", [F02], {"id": "F-04", "state": "accepted-risk"}),
    ]


def test_gate_is_off_without_table_or_finding_keys(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings(rows=[sec_row("SEC-01", [F02])], findings_table=None)
    assert check_main(project.argv()) == 0
    assert "Findings gate: off" in capsys.readouterr().out


def test_missing_rows_for_findings_fail_with_the_new_gap_type(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings()
    assert check_main(project.argv()) == 1
    out = capsys.readouterr().out
    for fid in ("F-02", "F-03", "F-04"):
        assert f"review-finding-without-register-row: {fid}" in out
    assert "review-finding-without-register-row: F-01" not in out
    assert "KNOWN-OPEN evidence" in out and "NOT a fix" in out
    assert 'reason: "F-01: pre-claim takeover is open"' in out
    assert "probed: xfailed" in out
    assert "does not show that a finding is real" in out


def test_all_findings_accounted_for_passes(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings(rows=_all_cited())
    assert check_main(project.argv()) == 0
    assert "Findings gate: PASS" in capsys.readouterr().out


def test_report_only_stage_turns_a_failure_into_exit_zero(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings(extra='\n[mode]\nstage = "report-only"\n')
    assert check_main(project.argv()) == 0
    out = capsys.readouterr().out
    assert "FAIL" in out
    assert "stage report-only: findings reported, build not failed" in out


def test_open_finding_with_a_passing_test_is_not_known_open_evidence(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = _all_cited()
    rows[0] = sec_row("SEC-01", [F02], {"id": "F-01"})
    assert check_main(make_findings(rows=rows).argv()) == 1
    out = capsys.readouterr().out
    assert "open-finding-without-known-open-evidence: F-01" in out
    assert "no covering test is a strict xfail" in out
    assert "xfail(strict=True" in out  # the next step teaches the convention


def test_non_strict_xfail_is_named_as_the_reason(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    source = (
        "import pytest\n\n@pytest.mark.xfail(reason='F-01')\n"
        "def test_f01_preclaim():\n    assert False\n"
    )
    project = make_findings(rows=_all_cited(), test_gaps=source)
    assert check_main(project.argv("--no-probe")) == 1
    assert "strict=True" in capsys.readouterr().out


def test_open_finding_with_no_pytest_test_at_all(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = _all_cited()
    rows[0] = sec_row("SEC-01", ["functional:scenario_a"], {"id": "F-01"})
    assert check_main(make_findings(rows=rows).argv()) == 1
    assert "cites no pytest test" in capsys.readouterr().out


def test_any_test_mode_accepts_a_plain_cited_test(make_findings: MakeFindings) -> None:
    rows = _all_cited()
    rows[0] = sec_row("SEC-01", [F02], {"id": "F-01"})
    project = make_findings(
        rows=rows, findings_table='reports = ["vv/review.md"]\nknown_open = "any-test"\n'
    )
    assert check_main(project.argv()) == 0


def test_xfail_now_passing_is_found_by_the_probe_only(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = _all_cited()
    rows[2] = sec_row("SEC-03", [F03], {"id": "F-03"})
    project = make_findings(rows=rows)
    assert check_main(project.argv()) == 1
    out = capsys.readouterr().out
    assert "xfail-now-passing: F-03" in out
    assert "remove the marker and run rr verify-fix F-03" in out
    assert check_main(project.argv("--no-probe")) == 0
    assert "xfail-now-passing" not in capsys.readouterr().out


def test_fixed_unverified_state_is_a_gap_until_verified(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = _all_cited()
    rows[1] = sec_row("SEC-02", [F02], {"id": "F-02", "state": "fixed-unverified"})
    assert check_main(make_findings(rows=rows).argv()) == 1
    out = capsys.readouterr().out
    assert "fixed-unverified: F-02" in out and "run rr verify-fix F-02" in out


def test_fixed_verified_in_the_register_without_a_record_is_still_a_gap(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = _all_cited()
    rows[1] = sec_row("SEC-02", [F02], {"id": "F-02", "state": "fixed-verified"})
    assert check_main(make_findings(rows=rows).argv()) == 1
    assert "fixed-unverified: F-02" in capsys.readouterr().out


def test_fixed_state_with_no_pytest_test_is_a_gap(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = _all_cited()
    claim = {"id": "F-02", "state": "fixed-unverified"}
    rows[1] = sec_row("SEC-02", ["functional:scenario_a"], claim)
    assert check_main(make_findings(rows=rows).argv()) == 1
    assert "nothing can be verified" in capsys.readouterr().out


def test_fail_on_limits_which_gaps_fail_the_build(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings(
        findings_table='reports = ["vv/review.md"]\nfail_on = ["xfail-now-passing"]\n'
    )
    assert check_main(project.argv()) == 0
    out = capsys.readouterr().out
    assert "Informational gaps (not in [findings] fail_on): 3" in out
    assert "Findings gate: PASS" in out


def test_min_severity_and_include_suspected_limit_which_findings_need_rows(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = [
        sec_row("SEC-01", [F01], {"id": "F-01"}),
        sec_row("SEC-04", [F02], {"id": "F-04", "state": "accepted-risk"}),
    ]
    project = make_findings(
        rows=rows, findings_table='reports = ["vv/review.md"]\nmin_severity = "high"\n'
    )
    assert check_main(project.argv()) == 0
    assert "below [findings] min_severity" in capsys.readouterr().out.replace(
        "Findings below [findings] min_severity/include_suspected", "below [findings] min_severity"
    )


def test_json_format_is_valid_and_deterministic(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings()
    assert check_main(project.argv("--format", "json")) == 1
    first = capsys.readouterr().out
    assert check_main(project.argv("--format", "json")) == 1
    assert capsys.readouterr().out == first
    doc = json.loads(first)
    assert doc["passed"] is False
    assert {g["finding_id"] for g in doc["gaps"]} == {"F-02", "F-03", "F-04"}
    assert doc["citations"][0]["known_open_evidence"] == [F01]


def test_row_citing_an_unknown_finding_warns_but_does_not_fail(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = [*_all_cited(), sec_row("SEC-09", [F02], {"id": "F-99", "state": "accepted-risk"})]
    assert check_main(make_findings(rows=rows).argv()) == 0
    assert "F-99" in capsys.readouterr().err


def test_ambiguous_id_across_two_reports_is_a_config_error(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings(
        rows=_all_cited(),
        findings_table='reports = ["vv/review.md", "vv/second.md"]\n',
    )
    (project.root / "vv" / "second.md").write_text(
        "| ID | Sev | What |\n|---|---|---|\n| F-01 | low | **Other.** x |\n"
    )
    assert check_main(project.argv()) == 2
    err = capsys.readouterr().err
    assert "F-01" in err and "source_report" in err
    rows = _all_cited()
    rows[0] = sec_row("SEC-01", [F01], {"id": "F-01", "source_report": "vv/review.md"})
    (project.root / "register.yaml").write_text(json.dumps(rows))
    assert check_main(project.argv()) == 1  # now unambiguous; the second report's F-01 has no row
    out = capsys.readouterr().out
    assert "no register row cites finding F-01 (report vv/second.md" in out
    assert "vv/review.md:" not in out.split("Known-open")[0]


def test_missing_report_is_exit_two_and_names_it(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings(findings_table='reports = ["vv/nope.md"]\n')
    assert check_main(project.argv()) == 2
    assert "nope.md" in capsys.readouterr().err


def test_unknown_key_in_findings_table_is_exit_two(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings(findings_table='reports = ["vv/review.md"]\nreport = 1\n')
    assert check_main(project.argv()) == 2
    assert "unknown key" in capsys.readouterr().err


def test_wired_into_the_main_cli(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings()
    assert rr_main(["check", "findings", "--config", str(project.config)]) == 1
    assert "Findings gate: FAIL" in capsys.readouterr().out
    assert rr_main(["findings", "check", "--config", str(project.config)]) == 1
