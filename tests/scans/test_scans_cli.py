"""`rr scans record|check|list|show|baseline` and `rr check scans`: exit codes and output."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.cli import EXIT_CONFIG_ERROR, EXIT_GATE_FAILURE, EXIT_OK, main

from .helpers import (
    TODAY,
    bandit_report,
    bandit_result,
    envelope,
    pip_audit_report,
    project,
    sec_row,
    write_json,
)

SCANS = '\n[scans]\nmax_age_days = 30\nfail_on_severity = "high"\n'


class Env:
    def __init__(self, tmp_path: Path, scans: str = SCANS, rows: list | None = None) -> None:  # type: ignore[type-arg]
        self.root = tmp_path / "proj"
        self.reports = tmp_path / "reports"
        self.cfg = project(self.root, scans=scans, rows=rows or [sec_row("bandit")])

    def rr(self, *argv: str, as_of: str | None = TODAY) -> int:
        tail = ["--config", str(self.cfg)]
        if as_of and argv[0] != "record" and "--as-of" not in argv:
            tail += ["--as-of", as_of]
        if argv[0] == "check":
            return main(["check", "scans", *argv[1:], *tail])
        return main(["scans", *argv, *tail])

    def bandit(self, *results: dict, **extra: object) -> Path:  # type: ignore[type-arg]
        return write_json(self.reports / "bandit.json", bandit_report(*results, **extra))

    def record_bandit(self, *results: dict, version: str | None = "1.7.9", **extra: str) -> int:  # type: ignore[type-arg]
        report = self.bandit(*results)
        argv = ["record", "--name", "bandit", "--kind", "sast", "--tool", "bandit",
                "--report", str(report)]
        if version:
            argv += ["--tool-version", version]
        for key, value in extra.items():
            argv += [f"--{key.replace('_', '-')}", value]
        return self.rr(*argv)

    def record_file(self, name: str = "bandit") -> Path:
        return self.root / ".riskrated" / "scans" / f"{name}.json"


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


def test_record_then_check_passes(env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    assert env.record_bandit() == EXIT_OK
    out = capsys.readouterr().out
    assert "Recorded scan 'bandit' (sast, bandit 1.7.9): 0 finding(s)" in out
    record = json.loads(env.record_file().read_text())
    assert record["schema"] == "rr-scan-record"
    assert record["tool"]["version"] == "1.7.9"
    assert record["database"] == {"name": "bandit built-in tests", "version": "1.7.9",
                                  "inferred": True}
    assert record["ran_at"] == "2026-11-01T10:00:00Z" and record["ran_at_source"] == "report"
    assert record["expires"] == "2026-12-01"
    assert record["subject"]["git_sha"]
    assert env.rr("check") == EXIT_OK
    assert "Scan evidence check (as of 2026-11-10): 1 expected scan(s): PASS" in \
        capsys.readouterr().out


def test_record_is_deterministic(env: Env) -> None:
    env.record_bandit()
    first = env.record_file().read_bytes()
    env.record_bandit()
    assert env.record_file().read_bytes() == first


def test_missing_record_is_a_gap_with_the_command_to_fix_it(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    assert env.rr("check") == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert "scan-missing: bandit: cited by SEC-01, but there is no scan record " \
           ".riskrated/scans/bandit.json" in out
    assert "rr scans record --name bandit" in out


def test_declared_scan_without_record_is_missing_even_if_uncited(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    scans = SCANS + '\n[[scans.scan]]\nname = "secrets"\nkind = "secret-scan"\ntool = "gitleaks"\n'
    env = Env(tmp_path, scans, rows=[sec_row()])
    assert env.rr("check") == EXIT_GATE_FAILURE
    assert "scan-missing: secrets: declared in [[scans.scan]]" in capsys.readouterr().out


def test_expired_scan_is_a_gap(env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    env.record_bandit()
    assert env.rr("check", as_of="2026-12-01") == EXIT_OK  # the expiry day itself is valid
    assert env.rr("check", as_of="2026-12-15") == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert "scan-expired: bandit: expired 14 day(s) ago" in out


def test_max_age_days_caps_a_longer_expiry(env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    assert env.record_bandit(expires="2027-06-01") == EXIT_OK
    assert "later than ran_at + max_age_days (2026-12-01)" in capsys.readouterr().err
    assert env.rr("check", as_of="2026-12-05") == EXIT_GATE_FAILURE
    assert "max_age_days 30 caps the expiry at 2026-12-01" in capsys.readouterr().out


def test_shorter_expiry_in_the_record_wins(env: Env) -> None:
    assert env.record_bandit(expires_in="1w") == EXIT_OK
    assert json.loads(env.record_file().read_text())["expires"] == "2026-11-08"
    assert env.rr("check", as_of="2026-11-10") == EXIT_GATE_FAILURE


def test_unversioned_database_is_a_gap(env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    assert env.record_bandit(version=None) == EXIT_OK  # bandit's JSON has no version
    assert env.rr("check") == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert "scan-db-unversioned: bandit: the record has no tool version and no advisory/rule " \
           "database version" in out


def test_findings_above_the_threshold_fail_until_baselined(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    high = bandit_result("B608", severity="HIGH")
    low = bandit_result("B101", severity="LOW", filename="server/src/app/x.py")
    assert env.record_bandit(high, low) == EXIT_OK
    assert env.rr("check") == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert "scan-findings-above-baseline: bandit: 1 finding(s) at or above 'high'" in out
    assert "B101" not in out  # below the threshold: not a gap
    assert env.rr("baseline", "--name", "bandit", "--reason", "triaged: parameterised upstream",
                  "--accepted-by", "A. Auditor") == EXIT_OK
    assert "Accepted 1 finding(s)" in capsys.readouterr().out
    assert env.rr("check") == EXIT_OK
    accepted = json.loads((env.root / "riskrated.scans.baseline.json").read_text())["accepted"]
    assert accepted[0]["reason"] == "triaged: parameterised upstream"
    assert accepted[0]["accepted_by"] == "A. Auditor"


def test_a_new_finding_after_the_baseline_fails_again(env: Env) -> None:
    first = bandit_result("B608", severity="HIGH")
    env.record_bandit(first)
    env.rr("baseline", "--name", "bandit", "--reason", "r", "--accepted-by", "me")
    second = bandit_result("B602", severity="HIGH", filename="server/src/app/shell.py",
                           code="3 subprocess.call(cmd, shell=True)\n")
    env.record_bandit(first, second)
    assert env.rr("check") == EXIT_GATE_FAILURE


def test_an_expired_baseline_entry_counts_again(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    env.record_bandit(bandit_result("B608", severity="HIGH"))
    assert env.rr("baseline", "--name", "bandit", "--reason", "r", "--accepted-by", "me",
                  "--expires", "2026-11-05", as_of="2026-11-01") == EXIT_OK
    assert env.rr("check", as_of="2026-11-04") == EXIT_OK
    assert env.rr("check", as_of="2026-11-10") == EXIT_GATE_FAILURE
    assert "accepted baseline entry has expired" in capsys.readouterr().out


def test_baseline_rejects_an_unknown_finding_id(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    env.record_bandit(bandit_result("B608", severity="HIGH"))
    assert env.rr("baseline", "--name", "bandit", "--id", "nope", "--reason", "r",
                  "--accepted-by", "me") == EXIT_CONFIG_ERROR
    assert "no finding with id 'nope'" in capsys.readouterr().err


def test_tool_errors_make_the_scan_incomplete(env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    report = write_json(env.reports / "bandit.json",
                        bandit_report(errors=[{"filename": "a.py", "reason": "syntax error"}]))
    assert env.rr("record", "--name", "bandit", "--kind", "sast", "--tool", "bandit",
                  "--tool-version", "1.7.9", "--report", str(report)) == EXIT_OK
    assert env.rr("check") == EXIT_GATE_FAILURE
    assert "scan-incomplete: bandit: the tool reported 1 error(s)" in capsys.readouterr().out


def test_record_kind_must_match_the_declaration(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    scans = SCANS + '\n[[scans.scan]]\nname = "bandit"\nkind = "sast"\ntool = "bandit"\n'
    env = Env(tmp_path, scans)
    assert env.rr("record", "--name", "bandit", "--kind", "dependency-audit",
                  "--report", str(env.bandit())) == EXIT_CONFIG_ERROR
    assert "contradicts [[scans.scan]]" in capsys.readouterr().err


def test_declared_scan_needs_no_flags_to_record(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    scans = SCANS + (
        '\n[[scans.scan]]\nname = "bandit"\nkind = "sast"\ntool = "bandit"\n'
        'report = "build/bandit-*.json"\n'
    )
    env = Env(tmp_path, scans)
    write_json(env.root / "build" / "bandit-latest.json", bandit_report())
    assert env.rr("record", "--name", "bandit", "--tool-version", "1.7.9") == EXIT_OK
    # the declared report file is untracked, yet it must not make the record stale
    assert env.rr("check") == EXIT_OK


def test_stage_report_only_prints_the_gaps_and_exits_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = Env(tmp_path, SCANS + '\n[mode]\nstage = "report-only"\n')
    assert env.rr("check") == EXIT_OK
    out = capsys.readouterr().out
    assert "scan-missing" in out
    assert "stage report-only: findings reported, build not failed" in out


def test_without_a_scans_table_the_commands_exit_2(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    env = Env(tmp_path, scans="")
    for argv in (["check"], ["list"], ["record", "--name", "x", "--kind", "sast", "--report", "r"]):
        assert env.rr(*argv) == EXIT_CONFIG_ERROR
        assert "no [scans] table" in capsys.readouterr().err


def test_record_input_errors_are_exit_2_and_name_the_file(
    env: Env, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert env.rr("record", "--name", "bandit", "--kind", "sast", "--tool", "bandit",
                  "--report", str(tmp_path / "missing.json")) == EXIT_CONFIG_ERROR
    assert "no scan report found at" in capsys.readouterr().err
    broken = env.reports / "broken.json"
    broken.parent.mkdir(parents=True)
    broken.write_text("{nope")
    assert env.rr("record", "--name", "bandit", "--kind", "sast", "--tool", "bandit",
                  "--report", str(broken)) == EXIT_CONFIG_ERROR
    assert "broken.json" in capsys.readouterr().err
    assert env.rr("record", "--name", "bandit", "--kind", "secret-scan", "--tool", "bandit",
                  "--report", str(env.bandit())) == EXIT_CONFIG_ERROR
    assert "bandit-json report is sast evidence" in capsys.readouterr().err
    assert not env.record_file().exists()


def test_a_corrupt_record_is_exit_2_not_a_pass(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    env.record_bandit()
    env.record_file().write_text('{"schema": "rr-scan-record"}')
    assert env.rr("check") == EXIT_CONFIG_ERROR
    assert "bandit.json" in capsys.readouterr().err


def test_pip_audit_record_has_unknown_severity_and_queried_database(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = Env(tmp_path, rows=[sec_row("deps")])
    report = write_json(env.reports / "pip.json",
                        pip_audit_report(("jinja2", "3.1.2", "GHSA-h5c8-rqwp-cp95")))
    assert env.rr("record", "--name", "deps", "--kind", "dependency-audit", "--tool", "pip-audit",
                  "--tool-version", "2.7.3", "--ran-at", "2026-11-02T08:00:00Z",
                  "--report", str(report)) == EXIT_OK
    record = json.loads((env.root / ".riskrated" / "scans" / "deps.json").read_text())
    assert record["database"]["version"] == "queried-2026-11-02"
    assert record["database"]["inferred"] is True
    assert record["ran_at_source"] == "flag"
    assert env.rr("check") == EXIT_GATE_FAILURE  # unknown severity counts at any threshold
    assert "GHSA-h5c8-rqwp-cp95:jinja2==3.1.2 [unknown]" in capsys.readouterr().out


def test_api_fuzz_record_binds_the_schema_hash(tmp_path: Path) -> None:
    env = Env(tmp_path, rows=[sec_row("fuzz")])
    schema = tmp_path / "openapi.json"
    schema.write_text('{"openapi": "3.0.0"}')
    report = write_json(env.reports / "fuzz.json", envelope("schemathesis", "3.30.0"))
    assert env.rr("record", "--name", "fuzz", "--kind", "api-fuzz", "--tool", "schemathesis",
                  "--schema", str(schema), "--report", str(report)) == EXIT_OK
    record = json.loads((env.root / ".riskrated" / "scans" / "fuzz.json").read_text())
    assert len(record["inputs"]["schema_sha256"]) == 64
    assert env.rr("check") == EXIT_OK


def test_list_and_show(env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    env.record_bandit(bandit_result("B608", severity="HIGH"))
    capsys.readouterr()
    assert env.rr("list") == EXIT_OK
    table = capsys.readouterr().out
    assert "bandit" in table and "sast" in table and "9d" in table and "2026-12-01" in table
    assert "FINDINGS" in table
    assert env.rr("show", "--name", "bandit") == EXIT_OK
    shown = capsys.readouterr().out
    assert "bandit built-in tests 1.7.9 (inferred)" in shown and "[high] B608:" in shown
    assert env.rr("show", "--name", "ghost") == EXIT_CONFIG_ERROR


def test_list_marks_uncited_and_missing_scans(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    env = Env(tmp_path, rows=[sec_row("bandit", "ghost")])
    env.record_bandit()
    capsys.readouterr()
    assert env.rr("list") == EXIT_OK
    table = capsys.readouterr().out
    assert "ghost" in table and "MISSING" in table


def test_dirty_tree_is_noted_when_recording(env: Env, capsys: pytest.CaptureFixture[str]) -> None:
    (env.root / "server" / "src" / "app" / "db.py").write_text("X = 2\n")
    env.record_bandit()
    assert "uncommitted changes" in capsys.readouterr().err


def test_a_citation_that_is_not_a_valid_name_is_a_gap(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    env = Env(tmp_path, rows=[sec_row("../etc/passwd")])
    assert env.rr("check") == EXIT_GATE_FAILURE
    assert "not a valid scan name" in capsys.readouterr().out
