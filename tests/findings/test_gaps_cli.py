"""`rr gaps` (T-SEC gap list), `rr findings import|status`, and the import/emit round trip."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.cli import main as rr_main
from riskrated.findings.cli import main as findings_main
from riskrated.findings.gaps_cli import main as gaps_main
from riskrated.findings.parse import parse_report

from .conftest import REPORT, MakeFindings, sec_row

F01 = "pytest:app/tests/test_gaps.py::test_f01_preclaim"


def test_t_sec_output_lists_findings_without_rows_and_ready_to_write_tests(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings()
    assert gaps_main(project.argv("--format", "t-sec")) == 0
    out = capsys.readouterr().out
    assert "| ID | Sev | File:line | What | Fix | Gap | Next step |" in out
    assert "| Test | Isolates | Setup / inputs | Expected |" in out
    for fid in ("F-02", "F-03", "F-04"):
        assert f"| {fid} |" in out
    assert "| F-01 |" not in out  # F-01 has a row
    assert "`app/src/routes/licenses.py:30-40`" in out  # prefix expanded
    assert "review-finding-without-register-row" in out
    # the reviewer's own proposal for F-04 is reused; F-02 and F-03 are synthesised
    assert "T-SEC-3 `test_f04_admin_requires_role`" in out
    assert "T-SEC-1 `test_f02_open_redirect`" in out
    assert "xfail(strict=True" in out


def test_output_is_deterministic_and_has_no_absolute_paths(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    project = make_findings()
    gaps_main(project.argv())
    first = capsys.readouterr().out
    gaps_main(project.argv())
    assert capsys.readouterr().out == first
    assert str(tmp_path) not in first


def test_markdown_and_json_formats(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings()
    assert gaps_main(project.argv("--format", "markdown")) == 0
    md = capsys.readouterr().out
    assert "| Gap | Finding | Sev | Row | Detail | Next step |" in md
    assert gaps_main(project.argv("--format", "json")) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["schema"] == "riskrated.gaps/1"
    assert [g["finding_id"] for g in doc["gaps"]] == ["F-02", "F-03", "F-04"]
    assert [t["id"] for t in doc["tests"]] == ["T-SEC-1", "T-SEC-2", "T-SEC-3"]


def test_strict_makes_gaps_exit_one_and_out_writes_a_file(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    project = make_findings()
    target = tmp_path / "out" / "gaps.md"
    assert gaps_main(project.argv("--out", str(target), "--strict")) == 1
    assert target.is_file() and "3 gap(s), 3 test(s) to write" in capsys.readouterr().out
    assert "| F-02 |" in target.read_text()


def test_no_gaps_says_so_and_strict_exits_zero(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = [
        sec_row("SEC-01", [F01], {"id": "F-01"}),
        *[
            sec_row(f"SEC-0{n}", [F01], {"id": f"F-0{n}", "state": "accepted-risk"})
            for n in (2, 3, 4)
        ],
    ]
    project = make_findings(rows=rows)
    assert gaps_main(project.argv("--strict")) == 0
    assert "No gaps." in capsys.readouterr().out


def test_emitted_t_sec_file_imports_back_to_the_same_findings_and_tests(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    project = make_findings()
    gap_file = tmp_path / "gaps.md"
    assert gaps_main(project.argv("--out", str(gap_file))) == 0
    capsys.readouterr()
    again = parse_report(gap_file, "gaps.md")
    original = parse_report(project.root / "vv" / "review.md", "vv/review.md")
    assert [f.id for f in again.findings] == ["F-02", "F-03", "F-04"]
    by_id = {f.id: f for f in original.findings}
    for f in again.findings:
        assert (f.title, f.severity, f.fix) == (
            by_id[f.id].title, by_id[f.id].severity, by_id[f.id].fix,
        )
        assert f.locations == by_id[f.id].locations
    assert [(t.id, t.isolates) for t in again.gap_tests] == [
        ("T-SEC-1", ("F-02",)), ("T-SEC-2", ("F-03",)), ("T-SEC-3", ("F-04",)),
    ]


def test_suspected_findings_keep_their_kind_through_the_round_trip(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    project = make_findings()
    (project.root / "vv" / "review.md").write_text(
        REPORT + "\n## Suspected, not confirmed\n\n| ID | Sev | What |\n|---|---|---|\n"
        "| X-01 | low | **Maybe a race.** Unproven |\n"
    )
    gap_file = tmp_path / "gaps.md"
    assert gaps_main(project.argv("--out", str(gap_file))) == 0
    again = parse_report(gap_file, "gaps.md")
    assert {f.id: f.kind for f in again.findings}["X-01"] == "suspected"


def test_import_writes_normalised_json_and_prints_counts(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    project = make_findings()
    out = tmp_path / "imported.json"
    code = findings_main(
        ["import", str(project.root / "vv" / "review.md"), "--out", str(out),
         "--config", str(project.config)]
    )
    assert code == 0
    assert "Imported 4 finding(s) (4 confirmed, 0 suspected) and 2 gap-list test(s)" in (
        capsys.readouterr().out
    )
    doc = json.loads(out.read_text())
    assert doc["schema"] == "riskrated.findings/1"
    assert doc["findings"][0]["source_report"] == "vv/review.md"
    assert doc["reports"][0]["path"] == "vv/review.md" and len(doc["reports"][0]["sha256"]) == 64


def test_import_default_output_is_under_the_project_and_is_a_valid_report_input(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings(findings_table='reports = ["riskrated.findings.json"]\n')
    assert findings_main(
        ["import", str(project.root / "vv" / "review.md"), "--config", str(project.config)]
    ) == 0
    assert (project.root / "riskrated.findings.json").is_file()
    capsys.readouterr()
    assert rr_main(["check", "findings", "--config", str(project.config)]) == 1
    out = capsys.readouterr().out
    assert "no register row cites finding F-02 (report vv/review.md:10)" in out


def test_import_to_stdout_keeps_the_summary_on_stderr(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings()
    assert findings_main(
        ["import", str(project.root / "vv" / "review.md"), "--out", "-",
         "--config", str(project.config)]
    ) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["schema"] == "riskrated.findings/1"
    assert "Imported 4 finding(s)" in captured.err


def test_import_of_a_file_without_findings_is_exit_two_and_writes_nothing(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    project = make_findings()
    empty = tmp_path / "notes.md"
    empty.write_text("# Notes\n\nNothing tabular here.\n")
    out = tmp_path / "out.json"
    assert findings_main(
        ["import", str(empty), "--out", str(out), "--config", str(project.config)]
    ) == 2
    assert "nothing was written" in capsys.readouterr().err
    assert not out.exists()


def test_import_works_without_any_config_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    report = tmp_path / "r.md"
    report.write_text(REPORT)
    monkeypatch.chdir(tmp_path)
    assert findings_main(["import", "r.md"]) == 0
    assert (tmp_path / "riskrated.findings.json").is_file()


def test_status_shows_each_finding_with_its_rows_and_evidence(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings()
    assert findings_main(["status", "--config", str(project.config)]) == 0
    out = capsys.readouterr().out
    assert "Findings: 4 imported from 1 report(s)" in out
    assert "F-01" in out and "row SEC-01: open" in out and "KNOWN-OPEN" in out
    assert "F-02" in out and "no register row" in out


def test_unknown_findings_subcommand_is_exit_two(capsys: pytest.CaptureFixture[str]) -> None:
    assert findings_main(["frobnicate"]) == 2
    assert "unknown findings command" in capsys.readouterr().err
    assert findings_main([]) == 2


def test_gaps_wired_into_the_main_cli(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    project = make_findings()
    assert rr_main(["gaps", "--config", str(project.config)]) == 0
    assert "Gap list" in capsys.readouterr().out


BOTH = [F01, "functional:demo/flows.md::claim"]  # one entry in each of the two layers


def test_rows_failing_the_coverage_gate_are_pointed_to_when_there_is_no_run_record(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = [
        sec_row("SEC-01", BOTH, {"id": "F-01"}),
        *[
            sec_row(f"SEC-0{n}", BOTH, {"id": f"F-0{n}", "state": "accepted-risk"})
            for n in (2, 3, 4)
        ],
        sec_row("SEC-05", []),  # scored at the gate, cites no test in any layer
    ]
    project = make_findings(rows=rows)
    assert gaps_main(project.argv("--strict")) == 0
    seen = capsys.readouterr()
    assert "No gaps." in seen.out  # the listing is unchanged: no run record, no uncovered rows
    assert "1 register row(s) fail `rr check coverage` and are not listed here" in seen.err
    assert rr_main(["check", "coverage", *project.argv()]) == 1  # and the gate itself does fail
    gate = capsys.readouterr()
    assert "SEC-05" in gate.out + gate.err


def test_no_pointer_when_every_gated_row_has_its_tests(
    make_findings: MakeFindings, capsys: pytest.CaptureFixture[str]
) -> None:
    rows = [sec_row("SEC-01", BOTH, {"id": "F-01"})]
    assert gaps_main(make_findings(rows=rows).argv()) == 0
    assert "rr check coverage" not in capsys.readouterr().err
