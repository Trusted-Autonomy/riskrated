"""Scan evidence, second round: confidence, titles, bandit ids across formats, error hints, the
uncited-scan line, and what does not make a scan stale. Every name and path is invented."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from riskrated.cli import EXIT_GATE_FAILURE, EXIT_OK
from riskrated.scans.model import ScanError
from riskrated.scans.parsers import (
    FORMAT_BANDIT,
    FORMAT_SARIF,
    ParsedReport,
    load_json,
    parse_report,
)

from .helpers import bandit_report, bandit_result, commit_all, sec_row, write_json
from .sarif_helpers import location, sarif, semgrep_result, semgrep_run
from .test_scans_cli import SCANS, Env


def parse(tmp_path: Path, data: object, fmt: str = FORMAT_SARIF) -> ParsedReport:
    path = write_json(tmp_path / "r.json", data)
    return parse_report(path, load_json(path, fmt)[0], fmt)


# ------------------------------------------------------------------ tool confidence


def _with_rule_props(props: dict[str, Any], **result_extra: Any) -> dict[str, Any]:
    run = semgrep_run([semgrep_result(**result_extra)])
    run["tool"]["driver"]["rules"][0]["properties"] = props
    return sarif(run)


@pytest.mark.parametrize("props", [
    {"tags": ["CWE-611: XXE", "LOW CONFIDENCE"]},
    {"tags": ["low-confidence"]},
    {"tags": ["Precision: Low"]},
    {"precision": "LOW"},
    {"confidence": "low"},
])
def test_low_confidence_lowers_severity_one_step_and_keeps_what_the_tool_said(
    tmp_path: Path, props: dict[str, Any]
) -> None:
    parsed = parse(tmp_path, _with_rule_props(props))  # level error: high
    (finding,) = parsed.findings
    assert finding.severity == "medium"
    assert finding.title.endswith("[low confidence: the tool rated it high]")
    assert any("marked low confidence" in n for n in parsed.notes)


def test_low_confidence_on_the_result_and_the_steps_of_the_ladder(tmp_path: Path) -> None:
    def severity(**extra: Any) -> str:
        return parse(tmp_path, sarif(semgrep_run([semgrep_result(snippet=None, **extra)]))
                     ).findings[0].severity

    low = {"issue_confidence": "LOW"}
    assert severity(level="error", properties=low) == "medium"
    assert severity(level="warning", properties=low) == "low"
    assert severity(level="note", properties=low) == "low"  # never below low
    assert severity(level="none", properties=low) == "info"
    assert severity(properties={**low, "security-severity": 9.5}) == "high"  # critical -> high
    assert severity(level="error", properties={"issue_confidence": "HIGH"}) == "high"
    assert severity(level="error", properties={"confidence": "very-low-ish"}) == "high"


# ------------------------------------------------------------------ titles


def test_a_message_that_repeats_the_dotted_rule_id_is_shortened_once(tmp_path: Path) -> None:
    rule = "rules.python.lang.audit.dangerous-eval"
    msg = {"text": f"{rule}: Detected eval of user input."}
    run = semgrep_run([semgrep_result(rule_id=rule, message=msg)], rule_id=rule)
    (finding,) = parse(tmp_path, sarif(run)).findings
    assert finding.title == "dangerous-eval: Detected eval of user input."
    assert finding.rule == rule and finding.id.startswith(f"{rule}:")  # the id is unchanged

    msg = {"text": f"Found {rule} here"}
    run = semgrep_run([semgrep_result(rule_id=rule, message=msg)], rule_id=rule)
    (finding,) = parse(tmp_path, sarif(run)).findings
    assert finding.title == "dangerous-eval: Found dangerous-eval here"
    assert rule not in finding.title


# ------------------------------------------------------------------ bandit: json and sarif ids

CODE = "41 def f(uid):\n42     q = 'SELECT * FROM t WHERE id=' + uid\n43     return q\n"
CONTEXT = "def f(uid):\n    q = 'SELECT * FROM t WHERE id=' + uid\n    return q\n"


def bandit_sarif(uri: str = "server/src/app/db.py", confidence: str = "LOW") -> dict[str, Any]:
    """Shaped like bandit's SARIF: one flagged line in `region`, the lines around it in
    `contextRegion`, the confidence in the properties."""
    loc = location(uri, 42, "    q = 'SELECT * FROM t WHERE id=' + uid", context=CONTEXT)
    return sarif({
        "tool": {"driver": {"name": "Bandit", "version": "1.7.9", "rules": [{
            "id": "B608", "name": "hardcoded_sql_expressions",
            "properties": {"precision": confidence.lower(),
                           "tags": ["security", "external/cwe/cwe-89"]},
        }]}},
        "results": [{
            "ruleId": "B608", "ruleIndex": 0, "level": "warning",
            "message": {"text": "Possible SQL injection vector through string-based query"},
            "locations": [loc],
            "properties": {"issue_confidence": confidence, "issue_severity": "MEDIUM"},
        }],
    })


def test_a_bandit_sarif_finding_has_the_id_of_the_same_finding_in_bandit_json(
    tmp_path: Path,
) -> None:
    as_json = parse(tmp_path, bandit_report(bandit_result(code=CODE)), FORMAT_BANDIT)
    as_sarif = parse(tmp_path, bandit_sarif())
    (json_finding,) = as_json.findings
    (sarif_finding,) = as_sarif.findings
    assert sarif_finding.id == json_finding.id
    assert any("bandit SARIF: finding ids" in n for n in as_sarif.notes)
    # severity is the tool's medium; LOW confidence lowers it one step to low
    assert sarif_finding.severity == "low" and "tool rated it medium" in sarif_finding.title


def test_other_sarif_tools_keep_hashing_the_flagged_line_only(tmp_path: Path) -> None:
    run = semgrep_run([semgrep_result(snippet="    q = 1")])
    run["results"][0]["locations"] = [location("a.py", 5, "    q = 1", context="x\n    q = 1\ny")]
    a = parse(tmp_path, sarif(run)).findings[0].id
    run["results"][0]["locations"] = [location("a.py", 5, "    q = 1", context="z\n    q = 1\nw")]
    assert parse(tmp_path, sarif(run)).findings[0].id == a


# ------------------------------------------------------------------ error hints


def test_invalid_json_says_what_the_chosen_format_needs(tmp_path: Path) -> None:
    path = tmp_path / "report.txt"
    path.write_text("Run started...\nIssue: B608\n", encoding="utf-8")
    with pytest.raises(ScanError) as sarif_exc:
        load_json(path, FORMAT_SARIF)
    assert "write SARIF 2.1.0 JSON" in str(sarif_exc.value)
    assert "bandit" not in str(sarif_exc.value)
    with pytest.raises(ScanError) as bandit_exc:
        load_json(path, FORMAT_BANDIT)
    assert "bandit needs `-f json`" in str(bandit_exc.value)
    assert "SARIF" not in str(bandit_exc.value)


def test_record_with_format_sarif_on_a_text_report_names_sarif(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = Env(tmp_path)
    report = env.reports / "r.txt"
    report.parent.mkdir(parents=True)
    report.write_text("not json", encoding="utf-8")
    assert env.rr("record", "--name", "s", "--kind", "sast", "--format", "sarif",
                  "--report", str(report)) == 2
    err = capsys.readouterr().err
    assert "not valid JSON" in err and "SARIF" in err and "bandit" not in err


# ------------------------------------------------------------------ uncited recorded scans


def _uncited_env(tmp_path: Path) -> Env:
    env = Env(tmp_path, SCANS, rows=[sec_row()])  # no row cites a scan
    assert env.record_bandit(bandit_result(severity="HIGH"), bandit_result(
        test_id="B101", severity="HIGH", line=7, code="7 assert x\n")) == EXIT_OK
    return env


def test_check_says_when_a_recorded_scan_is_neither_cited_nor_declared(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = _uncited_env(tmp_path)
    capsys.readouterr()
    assert env.rr("check") == EXIT_OK  # the exit code is unchanged: not gated
    out = capsys.readouterr().out
    assert "0 expected scan(s): PASS" in out
    assert ("1 recorded scan(s) not cited or declared (not gated): bandit (2 finding(s) above "
            "threshold); cite scan:bandit in a register row or declare [[scans.scan]]") in out


def test_check_json_lists_the_uncited_scans(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = _uncited_env(tmp_path)
    capsys.readouterr()
    assert env.rr("check", "--json") == EXIT_OK
    data = json.loads(capsys.readouterr().out)
    assert data["passed"] is True and data["gaps"] == []
    assert data["recorded_not_expected"] == [{"name": "bandit", "findings_above_threshold": 2}]
    assert data["scans"][0]["expected"] is False


def test_a_cited_scan_prints_no_uncited_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = Env(tmp_path)  # the default row cites scan:bandit
    assert env.record_bandit() == EXIT_OK
    capsys.readouterr()
    assert env.rr("check") == EXIT_OK
    assert "not cited or declared" not in capsys.readouterr().out
    assert env.rr("check", "--json") == EXIT_OK
    assert json.loads(capsys.readouterr().out)["recorded_not_expected"] == []


# ------------------------------------------------------------------ staleness


STAMPED = SCANS.replace("[scans]\n", '[scans]\ndir = "evidence/scans"\n')


def test_editing_what_riskrated_reads_as_its_own_evidence_does_not_make_a_scan_stale(
    tmp_path: Path,
) -> None:
    env = Env(tmp_path, STAMPED, rows=[sec_row()])
    assert env.record_bandit() == EXIT_OK
    commit_all(env.root, "record the scan")
    # cite the scan, change the config, accept a finding: none of it is scanned code
    rows = json.loads((env.root / "register.yaml").read_text())
    rows[0]["covering_tests"].append("scan:bandit")
    (env.root / "register.yaml").write_text(json.dumps(rows, indent=2))
    with (env.root / "riskrated.toml").open("a", encoding="utf-8") as handle:
        handle.write("\n# a comment\n")
    (env.root / ".riskrated").mkdir(exist_ok=True)
    (env.root / ".riskrated" / "note.txt").write_text("x")
    (env.root / "riskrated.decisions.lock.json").write_text("{}")
    assert env.rr("check") == EXIT_OK  # uncommitted edits
    commit_all(env.root, "cite the scan")
    assert env.rr("check") == EXIT_OK  # committed edits
    (env.root / "server" / "src" / "app" / "db.py").write_text("X = 2\n")
    assert env.rr("check") == EXIT_GATE_FAILURE  # scanned code is still counted


# ------------------------------------------------------------------ [scans].exclude config


@pytest.mark.parametrize(("extra", "message"), [
    ('exclude = "tests/**"\n', "exclude"),
    ('exclude = ["/abs/**"]\n', "relative"),
    ('exclude = [""]\n', "exclude"),
    ('exclude = ["../x/**"]\n', "inside the project"),
])
def test_exclude_is_validated(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], extra: str, message: str
) -> None:
    env = Env(tmp_path, SCANS + extra)
    assert env.rr("check") == 2
    assert message in capsys.readouterr().err


def test_exclude_may_be_empty_and_unknown_keys_still_fail(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = [sec_row()]
    assert Env(tmp_path / "a", SCANS + "exclude = []\n", rows).rr("check") == EXIT_OK
    assert Env(tmp_path / "b", SCANS + "excludes = []\n", rows).rr("check") == 2
    assert "unknown key(s) in [scans]: excludes" in capsys.readouterr().err
