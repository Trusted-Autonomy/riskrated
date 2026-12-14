"""Report parsers: what real tool output becomes, and how malformed input fails."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.scans.model import ScanError
from riskrated.scans.parsers import (
    FORMAT_BANDIT,
    FORMAT_ENVELOPE,
    FORMAT_PIP_AUDIT,
    default_format,
    load_json,
    parse_report,
)

from .helpers import bandit_report, bandit_result, envelope, pip_audit_report, write_json


def parse(tmp_path: Path, data: object, fmt: str):  # type: ignore[no-untyped-def]
    path = write_json(tmp_path / "r.json", data)
    loaded, _ = load_json(path)
    return parse_report(path, loaded, fmt)


def test_default_format_follows_the_tool() -> None:
    assert default_format("bandit") == FORMAT_BANDIT
    assert default_format("pip-audit") == FORMAT_PIP_AUDIT
    assert default_format("gitleaks") == FORMAT_ENVELOPE
    assert default_format(None) == FORMAT_ENVELOPE


def test_bandit_findings_severity_ignored_and_timestamp(tmp_path: Path) -> None:
    report = bandit_report(
        bandit_result("B608", severity="HIGH"), bandit_result("B101", severity="LOW", line=7)
    )
    parsed = parse(tmp_path, report, FORMAT_BANDIT)
    assert parsed.tool_name == "bandit"
    assert parsed.tool_version is None  # bandit's JSON does not say; the record needs a flag
    assert parsed.ran_at is not None and parsed.ran_at.isoformat().startswith("2026-11-01T10:00")
    assert parsed.ignored == 1  # the `# nosec` count
    assert sorted(f.severity for f in parsed.findings) == ["high", "low"]
    assert all(f.id.startswith(("B608:", "B101:")) for f in parsed.findings)


def test_bandit_finding_id_survives_a_line_shift(tmp_path: Path) -> None:
    before = bandit_report(bandit_result(line=42, code="42 q = 'a' + uid\n"))
    after = bandit_report(bandit_result(line=57, code="57 q = 'a' + uid\n"))
    ids = [parse(tmp_path, d, FORMAT_BANDIT).findings[0].id for d in (before, after)]
    assert ids[0] == ids[1]


def test_bandit_identical_findings_get_distinct_ids(tmp_path: Path) -> None:
    same = bandit_result()
    parsed = parse(tmp_path, bandit_report(same, dict(same)), FORMAT_BANDIT)
    assert len({f.id for f in parsed.findings}) == 2


def test_bandit_tool_errors_are_counted(tmp_path: Path) -> None:
    parsed = parse(
        tmp_path, bandit_report(errors=[{"filename": "x.py", "reason": "syntax"}]), FORMAT_BANDIT
    )
    assert parsed.errors == 1


def test_bandit_rejects_a_report_without_results(tmp_path: Path) -> None:
    with pytest.raises(ScanError, match="not a bandit JSON report"):
        parse(tmp_path, {"metrics": {}}, FORMAT_BANDIT)


def test_bandit_missing_test_id_names_file_and_place(tmp_path: Path) -> None:
    bad = bandit_result()
    del bad["test_id"]
    with pytest.raises(ScanError, match=r"r\.json: results\[0\].*test_id"):
        parse(tmp_path, bandit_report(bad), FORMAT_BANDIT)


def test_pip_audit_vulnerabilities_are_unknown_severity(tmp_path: Path) -> None:
    parsed = parse(
        tmp_path, pip_audit_report(("jinja2", "3.1.2", "GHSA-h5c8-rqwp-cp95")), FORMAT_PIP_AUDIT
    )
    assert [f.id for f in parsed.findings] == ["GHSA-h5c8-rqwp-cp95:jinja2==3.1.2"]
    assert parsed.findings[0].severity == "unknown"
    assert parsed.ran_at is None and parsed.db_version is None


def test_pip_audit_accepts_the_older_bare_list_and_counts_skipped(tmp_path: Path) -> None:
    deps = [
        {"name": "a", "version": "1", "vulns": []},
        {"name": "b", "skip_reason": "not on PyPI"},
    ]
    parsed = parse(tmp_path, deps, FORMAT_PIP_AUDIT)
    assert parsed.findings == () and parsed.ignored == 1


def test_pip_audit_rejects_other_shapes(tmp_path: Path) -> None:
    with pytest.raises(ScanError, match="not a pip-audit JSON report"):
        parse(tmp_path, {"results": []}, FORMAT_PIP_AUDIT)


def test_envelope_round_trip_and_database(tmp_path: Path) -> None:
    findings = [{"id": "generic-api-key:server/.env:12", "severity": "high", "title": "key"}]
    parsed = parse(tmp_path, envelope(findings=findings), FORMAT_ENVELOPE)
    assert (parsed.tool_name, parsed.tool_version) == ("gitleaks", "8.18.4")
    assert parsed.db_version == "8.18.4"
    assert [(f.id, f.severity) for f in parsed.findings] == [
        ("generic-api-key:server/.env:12", "high")
    ]


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda d: d.update(schema="other"), "not a 'rr-scan-report' envelope"),
        (lambda d: d.update(schema_version=2), "schema_version"),
        (lambda d: d.pop("findings"), "findings"),
        (lambda d: d.update(findings=[{"id": "x", "severity": "catastrophic"}]), "severity"),
        (lambda d: d.update(tool="gitleaks"), "tool"),
    ],
)
def test_envelope_is_strict(tmp_path: Path, mutate, message: str) -> None:  # type: ignore[no-untyped-def]
    data = envelope()
    mutate(data)
    with pytest.raises(ScanError, match=message):
        parse(tmp_path, data, FORMAT_ENVELOPE)


def test_load_json_rejects_garbage_and_missing_files(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(ScanError, match="bad.json"):
        load_json(bad)
    with pytest.raises(ScanError, match="nope.json"):
        load_json(tmp_path / "nope.json")


def test_load_json_returns_the_sha256_of_the_bytes(tmp_path: Path) -> None:
    path = tmp_path / "r.json"
    path.write_text(json.dumps({"a": 1}))
    _, digest = load_json(path)
    import hashlib

    assert digest == hashlib.sha256(path.read_bytes()).hexdigest()
