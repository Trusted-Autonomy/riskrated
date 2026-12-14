"""Reading review reports: markdown tables, YAML, normalised JSON; strict, with lines."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.findings.model import ReportError
from riskrated.findings.parse import merge, parse_report, to_json

from .conftest import REPORT


def _md(tmp_path: Path, text: str, name: str = "r.md") -> Path:
    path = tmp_path / name
    path.write_text(text)
    return path


def test_markdown_findings_expand_path_prefixes_and_severity(tmp_path: Path) -> None:
    data = parse_report(_md(tmp_path, REPORT), "vv/review.md")
    assert [f.id for f in data.findings] == ["F-01", "F-02", "F-03", "F-04"]
    f01, f02 = data.findings[0], data.findings[1]
    assert (f01.severity, f01.kind, f01.source_report) == ("high", "confirmed", "vv/review.md")
    assert f01.title == "Pre-claim takeover"
    assert [(loc.path, loc.line, loc.end_line) for loc in f02.locations] == [
        ("app/src/routes/licenses.py", 30, 40)
    ]
    assert f01.source_line == 9 and f01.fix == "Bind the claim to the owner."
    assert [(t.id, t.test, t.isolates) for t in data.gap_tests] == [
        ("T-SEC-1", "test_f01_preclaim", ("F-01",)),
        ("T-SEC-2", "test_f04_admin_requires_role", ("F-04",)),
    ]


def test_suspected_heading_marks_findings_unconfirmed(tmp_path: Path) -> None:
    text = (
        "## Suspected, not confirmed\n\n| ID | Sev | What |\n|---|---|---|\n"
        "| X-01 | low | **Maybe a race.** Unproven |\n"
    )
    (finding,) = parse_report(_md(tmp_path, text), "r.md").findings
    assert (finding.id, finding.kind) == ("X-01", "suspected")


def test_pipes_in_code_spans_and_escaped_pipes_stay_inside_their_cell(tmp_path: Path) -> None:
    text = (
        "| ID | Sev | What | Fix |\n|---|---|---|---|\n"
        "| F-09 | high | **Shell pipe.** runs `a | b` and a\\|c | Quote it |\n"
    )
    (finding,) = parse_report(_md(tmp_path, text), "r.md").findings
    assert "`a | b`" in finding.summary and "a|c" in finding.summary
    assert finding.fix == "Quote it"


def test_fenced_code_is_not_a_table(tmp_path: Path) -> None:
    text = "```\n| ID | Sev |\n|---|---|\n| F-01 | high |\n```\n"
    assert parse_report(_md(tmp_path, text), "r.md").findings == ()


def test_duplicate_id_in_one_report_is_an_error_with_both_lines(tmp_path: Path) -> None:
    text = "| ID | Sev | What |\n|---|---|---|\n| F-01 | high | A |\n| F-01 | low | B |\n"
    with pytest.raises(ReportError) as exc:
        merge([parse_report(_md(tmp_path, text), "r.md")])
    assert "F-01" in str(exc.value) and ":4" in str(exc.value)


def test_same_id_in_two_reports_is_allowed_and_kept_apart(tmp_path: Path) -> None:
    text = "| ID | Sev | What |\n|---|---|---|\n| F-01 | high | A |\n"
    a = parse_report(_md(tmp_path, text, "a.md"), "a.md")
    b = parse_report(_md(tmp_path, text, "b.md"), "b.md")
    data = merge([a, b])
    assert [f.key() for f in data.findings] == [("a.md", "F-01"), ("b.md", "F-01")]
    assert len(data.by_id("F-01", None)) == 2 and len(data.by_id("F-01", "b.md")) == 1


def test_unsupported_suffix_and_non_utf8_are_errors(tmp_path: Path) -> None:
    odd = tmp_path / "r.docx"
    odd.write_bytes(b"x")
    with pytest.raises(ReportError, match="unsupported report type"):
        parse_report(odd, "r.docx")
    bad = tmp_path / "r.md"
    bad.write_bytes(b"\xff\xfe")
    with pytest.raises(ReportError, match="UTF-8"):
        parse_report(bad, "r.md")


def test_missing_report_names_the_path(tmp_path: Path) -> None:
    with pytest.raises(ReportError, match="gone.md"):
        parse_report(tmp_path / "gone.md", "gone.md")


YAML_OK = """\
findings:
  - id: F-01
    title: Open redirect
    severity: high
    location: app/src/routes/licenses.py:30-40
    summary: The next value is followed.
    fix: Allow-list hosts.
  - id: X-01
    title: Maybe a race
    kind: suspected
gap_tests:
  - test: test_f01_redirect
    isolates: F-01
    setup: GET with next=https://evil.test
    expected: "400"
"""


def test_yaml_report(tmp_path: Path) -> None:
    data = parse_report(_md(tmp_path, YAML_OK, "r.yaml"), "r.yaml")
    assert [(f.id, f.kind, f.severity) for f in data.findings] == [
        ("F-01", "confirmed", "high"), ("X-01", "suspected", None),
    ]
    assert data.findings[0].locations[0].line == 30
    assert data.gap_tests[0].isolates == ("F-01",)
    assert data.findings[1].source_line == 8


@pytest.mark.parametrize(
    ("text", "needle", "line"),
    [
        ("findings:\n  - id: F-01\n    title: T\n    colour: red\n", "unknown", 2),
        ("findings:\n  - title: T\n", "id", 2),
        ("findings:\n  - id: F-01\n    title: T\n    severity: urgent\n", "severity", 2),
        ("findings:\n  - id: F-01\n    title: T\n  - id: F-01\n    title: U\n", "twice", 4),
        ("findings:\n  - id: F-01\n    title: T\n    location: 'not a path ::'\n", "location", 2),
        ("findings: {}\n", "lists", 1),
    ],
)
def test_yaml_errors_name_the_line(tmp_path: Path, text: str, needle: str, line: int) -> None:
    with pytest.raises(ReportError) as exc:
        parse_report(_md(tmp_path, text, "r.yaml"), "r.yaml")
    assert needle in str(exc.value) and f"r.yaml:{line}" in str(exc.value)


def test_json_round_trip_is_deterministic_and_lossless(tmp_path: Path) -> None:
    data = parse_report(_md(tmp_path, REPORT), "vv/review.md")
    first = to_json(data)
    again = parse_report(_md(tmp_path, first, "imported.json"), "imported.json")
    assert to_json(again) == first
    assert [f.key() for f in again.findings] == [f.key() for f in data.findings]
    assert json.loads(first)["reports"][0]["path"] == "vv/review.md"


def test_json_with_the_wrong_schema_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ReportError, match="rr findings import"):
        parse_report(_md(tmp_path, '{"schema": "x"}', "r.json"), "r.json")
    with pytest.raises(ReportError, match="invalid JSON"):
        parse_report(_md(tmp_path, "{", "r.json"), "r.json")
