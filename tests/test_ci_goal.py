"""`rr ci export-goal`: findings of a run record become a correction goal."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from riskrated.cli import main
from riskrated.pipeline.model import CiReport, Finding, StepResult

EXAMPLE = Path(__file__).resolve().parent.parent / "docs" / "examples" / "quickstart"
RECORD = Path(".riskrated") / "ci" / "ci-result.json"


@pytest.fixture
def project(tmp_path: Path) -> Path:
    dest = tmp_path / "proj"
    dest.mkdir()
    shutil.copy(EXAMPLE / "riskrated.toml", dest / "riskrated.toml")
    return dest


def _findings() -> list[Finding]:
    return [
        Finding("gates", "coverage", "PRC-09: missing", row="PRC-09", file="register.yaml",
                line=46, touched=True, blocking=True),
        Finding("gates", "trace", "PRC-02: dead ref", row="PRC-02", file="register.yaml",
                line=12, touched=False),
        Finding("gates", "baseline", "PRC-01: accepted", accepted=True),
        Finding("routes", "routes", "unplaced problem", touched=None, blocking=True),
    ]


def _write(project: Path, findings: list[Finding], mode: str = "pr",
           base: str | None = "main", exit_code: int = 1) -> Path:
    report = CiReport(mode, "p", "a" * 40, "enforce", base, 3, "touched",
                      [StepResult("gates", ["rr"], exit_code, 0.1, findings)], True,
                      version="9.9")
    path = project / RECORD
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(report.to_dict()), encoding="utf-8")
    return path


def _export(project: Path, capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    code = main(["ci", "export-goal", "--config", str(project / "riskrated.toml"), *argv])
    return code, capsys.readouterr().out


def test_pr_default_keeps_touched_and_unplaced_drops_untouched_and_accepted(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(project, _findings())
    code, out = _export(project, capsys, "--format", "json")
    goal = json.loads(out)
    assert code == 0
    assert [t["rule"] for t in goal["tasks"]] == ["coverage", "routes"]
    assert goal["selection"] == "touched"
    assert goal["skipped"] == {"accepted": 1, "not_touched": 1}


def test_all_includes_untouched_but_never_accepted(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(project, _findings())
    _, out = _export(project, capsys, "--format", "json", "--all")
    assert [t["rule"] for t in json.loads(out)["tasks"]] == ["coverage", "trace", "routes"]


def test_gate_run_defaults_to_all_and_acceptance_has_no_base(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(project, _findings(), mode="gate", base=None)
    _, out = _export(project, capsys, "--format", "json")
    goal = json.loads(out)
    assert goal["selection"] == "all" and len(goal["tasks"]) == 3
    assert goal["acceptance"].startswith("rr ci gate --config ")
    assert "--base" not in goal["acceptance"]


def test_json_task_fields_and_acceptance_command(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(project, _findings())
    _, out = _export(project, capsys, "--format", "json")
    goal = json.loads(out)
    assert goal["schema_version"] == "riskrated-ci-goal/1"
    assert set(goal["source"]) == {"run_schema", "mode", "base", "commit", "verdict",
                                   "complete", "riskrated"}
    task = goal["tasks"][0]
    assert set(task) == {"id", "step", "rule", "file", "line", "row", "touched", "blocking",
                         "evidence", "must_be_true", "acceptance"}
    assert (task["file"], task["line"], task["row"]) == ("register.yaml", 46, "PRC-09")
    assert task["evidence"] == "PRC-09: missing"
    assert task["acceptance"].startswith("rr ci pr --base main --config ")
    assert task["acceptance"] == goal["acceptance"]


def test_ids_are_stable_across_runs_and_unique(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dup = Finding("gates", "coverage", "same", blocking=True, touched=True)
    _write(project, [dup, dup, *_findings()])
    _, first = _export(project, capsys, "--format", "json")
    (project / RECORD).unlink()
    (project / RECORD).parent.rmdir()
    _write(project, [Finding("gates", "coverage", "same", blocking=True, touched=True),
                     Finding("gates", "coverage", "same", blocking=True, touched=True),
                     *_findings()])
    _, second = _export(project, capsys, "--format", "json")
    ids = [t["id"] for t in json.loads(first)["tasks"]]
    assert ids == [t["id"] for t in json.loads(second)["tasks"]]
    assert len(set(ids)) == len(ids) == 4 and ids[1] == ids[0] + "-2"


def test_zero_findings_is_a_valid_empty_goal(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(project, [], exit_code=0)
    code, out = _export(project, capsys, "--format", "json")
    assert code == 0 and json.loads(out)["tasks"] == []
    code, text = _export(project, capsys)
    assert code == 0 and "No findings to correct." in text


def test_text_names_location_evidence_and_acceptance(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(project, _findings())
    _, text = _export(project, capsys)
    assert "`register.yaml:46`" in text and "PRC-09: missing" in text
    assert "- Acceptance: `rr ci pr --base main --config " in text


def test_errored_run_is_flagged_incomplete(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(project, _findings(), exit_code=2)
    _, out = _export(project, capsys, "--format", "json")
    assert json.loads(out)["source"]["complete"] is False
    _, text = _export(project, capsys)
    assert "may be incomplete" in text


@pytest.mark.parametrize("content", [
    None, "not json", "[]", '{"schema": "other/1"}',
    '{"schema": "riskrated-ci/1", "mode": "pr", "steps": [{"findings": [{"gate": "x"}]}]}',
    '{"schema": "riskrated-ci/1", "mode": "weird", "steps": []}',
])
def test_missing_or_malformed_record_exits_2(
    project: Path, capsys: pytest.CaptureFixture[str], content: str | None
) -> None:
    if content is not None:
        (project / RECORD).parent.mkdir(parents=True)
        (project / RECORD).write_text(content, encoding="utf-8")
    code = main(["ci", "export-goal", "--config", str(project / "riskrated.toml")])
    captured = capsys.readouterr()
    assert code == 2 and captured.out == ""
    assert "rr ci: error:" in captured.err


def test_out_writes_only_that_file_and_leaves_the_record_alone(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _write(project, _findings())
    before = path.read_bytes()
    target = project / "goal.md"
    code, out = _export(project, capsys, "--out", str(target))
    assert code == 0 and out == "" and "Task 1" in target.read_text(encoding="utf-8")
    assert path.read_bytes() == before
    assert sorted(p.name for p in project.iterdir()) == [".riskrated", "goal.md", "riskrated.toml"]


def test_result_elsewhere_adds_out_to_the_acceptance_command(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _write(project, _findings())
    moved = project / "elsewhere"
    moved.mkdir()
    shutil.move(path, moved / "ci-result.json")
    _, out = _export(project, capsys, "--format", "json", "--result",
                     str(moved / "ci-result.json"))
    assert f"--out {moved}" in json.loads(out)["acceptance"]
