"""`rr ci`: configuration, output parsing, which findings block, result formats, publishing.

The end-to-end tests copy docs/examples/quickstart into a temp git repository and drive
`rr ci` as a pipeline would, through `main()`.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from riskrated.cli import main
from riskrated.errors import ConfigError
from riskrated.pipeline import cli as ci_cli
from riskrated.pipeline import formats, publish, runner
from riskrated.pipeline.model import CiReport, Finding, StepResult
from riskrated.pipeline.settings import parse_ci_settings

EXAMPLE = Path(__file__).resolve().parent.parent / "docs" / "examples" / "quickstart"
NEW_ROW = """
- id: PRC-09
  domain: PRC
  description: A refund is issued twice.
  likelihood: 4
  impact: 5
  score: 20
  status: covered
  covering_tests:
    - "pytest:tests/test_pricing.py::test_line_total_multiplies"
"""


# ----------------------------------------------------------------------------- configuration


def test_ci_table_is_optional() -> None:
    assert parse_ci_settings({}) is None


def test_ci_table_defaults_and_values() -> None:
    s = parse_ci_settings({"ci": {
        "pr": {"fail_on": "any"}, "gate": {"fail_on": "none"},
        "formats": ["json", "gitlab-codequality"], "extra_steps": ["check vv --strict"],
        "scan": {"root": "src", "tests": ["tests"]},
    }})
    assert s is not None
    assert (s.pr_fail_on, s.gate_fail_on) == ("any", "none")
    assert s.formats == ("json", "gitlab-codequality")
    assert s.extra_steps == (("check", "vv", "--strict"),)
    assert s.drift is not None and s.drift.root == "src"


@pytest.mark.parametrize("table, fragment", [
    ({"bogus": 1}, "unknown key"),
    ({"pr": {"fail_on": "sometimes"}}, "fail_on"),
    ({"formats": ["pdf"]}, "formats"),
    ({"steps": ["nope"]}, "steps"),
    ({"out_dir": "/etc"}, "relative"),
    ({"out_dir": "../x"}, "inside"),
    ({"extra_steps": ["ci gate"]}, "other than"),
    ({"extra_steps": ["run"]}, "other than"),
    ({"scan": {"tests": ["t"]}}, "root"),
    ({"base_ref": "--upload-pack=x"}, "git ref"),
])
def test_ci_table_rejects_bad_values(table: dict[str, object], fragment: str) -> None:
    with pytest.raises(ConfigError, match=fragment):
        parse_ci_settings({"ci": table})


# --------------------------------------------------------------------------------- parsing

CHECK_ALL = """\
rr check coverage: FAIL
  - PRC-09 (score 20): missing validation (functional:) coverage
rr check trace: FAIL
  - PRC-02: dead pytest reference 'pytest:tests/t.py::x' -- gone [accepted by ratchet]
rr check scoring: PASS
  note: scoring model legacy-product: 4 of 4 row(s) record no rater
  - run record: stale
ratchet: 1 accepted finding(s) still present
  - accepted finding no longer present: trace: PRC-07: old
rr check all: RED (stage enforce)
"""


def test_parse_gates_names_the_gate_and_the_accepted_tag() -> None:
    findings, notes = runner.parse_gates("gates", CHECK_ALL)
    got = [(f.gate, f.accepted, f.message[:12]) for f in findings]
    assert got == [
        ("coverage", False, "PRC-09 (scor"),
        ("trace", True, "PRC-02: dead"),
        ("run-record", False, "run record: "),
        ("ratchet", False, "accepted fin"),
    ]
    assert not findings[1].message.endswith("[accepted by ratchet]")
    assert any(n.startswith("note:") for n in notes)


# ------------------------------------------------------------------------ what blocks a build


def _register(tmp_path: Path):  # type: ignore[no-untyped-def]
    from riskrated.provisional import load_register_noticed

    if not (tmp_path / "p").exists():
        shutil.copytree(EXAMPLE, tmp_path / "p", ignore=shutil.ignore_patterns("__pycache__"))
    reg = load_register_noticed(tmp_path / "p" / "risk_register.yaml", "legacy-v0")
    return reg, tmp_path / "p"


def _classify(tmp_path: Path, messages: list[str], changed: set[str], mode: str, fail_on: str):  # type: ignore[no-untyped-def]
    reg, root = _register(tmp_path)
    findings = [Finding("gates", "coverage", m) for m in messages]
    diff = runner.Diff(frozenset(changed), {}) if mode == "pr" else None
    runner.classify(findings, reg, "risk_register.yaml", root, mode, fail_on, diff)
    return findings


def test_pr_blocks_findings_it_touches_and_reports_the_rest(tmp_path: Path) -> None:
    messages = ["PRC-01: bad", "something with no row or path"]
    touched, unknown = _classify(tmp_path, messages, {"tests/test_pricing.py"}, "pr", "touched")
    # PRC-01 cites tests/test_pricing.py, which the change edits
    assert (touched.touched, touched.blocking) == (True, True)
    # no row and no path: the tool cannot tell, so it fails closed
    assert (unknown.touched, unknown.blocking) == (None, True)
    other, _ = _classify(tmp_path, messages, {"unrelated.py"}, "pr", "touched")
    assert (other.touched, other.blocking) == (False, False)


def test_a_change_to_the_gate_files_leaves_no_finding_untouched(tmp_path: Path) -> None:
    message = "something wrong in src/other.py"
    reg, root = _register(tmp_path)
    (root / "src").mkdir(exist_ok=True)
    (root / "src" / "other.py").write_text("X = 1\n")
    plain = [Finding("gates", "coverage", message)]
    runner.classify(plain, reg, "risk_register.yaml", root, "pr", "touched",
                    runner.Diff(frozenset({"unrelated.py"}), {}))
    assert (plain[0].touched, plain[0].blocking) == (False, False)
    for finding in (
        Finding("gates", "coverage", message),                      # a gate file is in the diff
        Finding("baseline", "baseline", message),                   # from the baseline step
        Finding("drift", "drift", f"[config-changed] -: {message}"),
        Finding("drift", "drift", f"[removed-decision] src/other.py::f::1: {message}"),
    ):
        control = finding.step == "gates"
        runner.classify([finding], reg, "risk_register.yaml", root, "pr", "touched",
                        runner.Diff(frozenset({"unrelated.py"}), {}), control)
        assert (finding.touched, finding.blocking) == (True, True), finding.message


def test_gate_control_files_cover_config_baseline_lock_ratchet_dispositions_and_ci_files() -> None:
    from riskrated.config import load_config

    config = load_config(EXAMPLE / "riskrated.toml")
    settings = parse_ci_settings({"ci": {"scan": {"root": "src", "dispositions": "d.json"}}})
    assert settings is not None
    control = runner.gate_control_files(config, settings)
    assert "risk_register.yaml" not in control  # judged row by row, not as a blanket
    assert {"riskrated.toml", "riskrated.baseline.json",
            "riskrated.ratchet.json", "riskrated.decisions.lock.json",
            "src/riskrated.decisions.lock.json", "d.json"} <= control
    diff = runner.Diff(frozenset({"app/x.py"}), {}, frozenset({"proj/app/x.py",
                       ".github/workflows/ci.yml"}), "proj/")
    assert runner.gate_control_changed(diff, config, settings) == [".github/workflows/ci.yml"]
    plain = runner.Diff(frozenset({"app/x.py"}), {}, frozenset({"proj/app/x.py"}), "proj/")
    assert runner.gate_control_changed(plain, config, settings) == []
    nested = runner.Diff(frozenset({"riskrated.decisions.reviews/a.json"}), {})
    assert runner.gate_control_changed(nested, config, settings)


def test_pr_fail_on_any_and_none(tmp_path: Path) -> None:
    assert _classify(tmp_path, ["PRC-03: bad"], set(), "pr", "any")[0].blocking
    (f,) = _classify(tmp_path, ["PRC-01: bad"], {"tests/test_pricing.py"}, "pr", "none")
    assert not f.blocking


def test_gate_blocks_everything_except_accepted(tmp_path: Path) -> None:
    reg, root = _register(tmp_path)
    ok = Finding("g", "trace", "PRC-03: x")
    accepted = Finding("g", "trace", "PRC-01: y", accepted=True)
    runner.classify([ok, accepted], reg, "risk_register.yaml", root, "gate", "any", None)
    assert ok.blocking and not accepted.blocking
    assert accepted.level == "note" and ok.level == "error"


def test_finding_without_a_path_points_at_its_register_row(tmp_path: Path) -> None:
    (f,) = _classify(tmp_path, ["PRC-02 (score 15): missing thing"], set(), "gate", "any")
    assert f.file == "risk_register.yaml" and f.line and f.row == "PRC-02"


def _report(*steps: StepResult, enforced: bool = True) -> CiReport:
    return CiReport("gate", "p", "a" * 40, "enforce" if enforced else "report-only", None, None,
                    "any", list(steps), enforced)


def test_exit_codes() -> None:
    clean = StepResult("gates", ["rr"], 0, 0.1)
    blocking = StepResult("gates", ["rr"], 1, 0.1, [Finding("gates", "c", "m", blocking=True)])
    broken = StepResult("routes", ["rr"], 2, 0.1)
    assert _report(clean).exit_code == 0
    assert _report(blocking).exit_code == 1
    assert _report(clean, broken).exit_code == 2  # a step that cannot judge is never a pass
    assert _report(blocking, broken).exit_code == 2
    report_only = _report(blocking, enforced=False)
    assert (report_only.exit_code, report_only.verdict) == (0, "REPORT-ONLY")


# ------------------------------------------------------------------------------------ formats


def _sample() -> CiReport:
    f1 = Finding("gates", "coverage", "PRC-09: missing", row="PRC-09", file="risk_register.yaml",
                 line=46, blocking=True)
    f2 = Finding("gates", "trace", "PRC-02: dead | pipe", accepted=True)
    return _report(StepResult("gates", ["rr", "check", "all"], 1, 0.5, [f1, f2]),
                   StepResult("routes", ["rr"], 2, 0.1, [], ["tool error (exit 2): bad table"]))


def test_sarif_gives_every_result_a_location_and_a_stable_fingerprint() -> None:
    doc = json.loads(formats.render_sarif(_sample(), "risk_register.yaml"))
    results = doc["runs"][0]["results"]
    assert doc["version"] == "2.1.0" and len(results) == 2
    for r in results:
        loc = r["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] and loc["region"]["startLine"] >= 1
    assert [r["level"] for r in results] == ["error", "note"]
    assert results[0]["partialFingerprints"] == json.loads(
        formats.render_sarif(_sample(), "x"))["runs"][0]["results"][0]["partialFingerprints"]


def test_junit_is_well_formed_and_counts_failures_and_errors() -> None:
    root = ET.fromstring(formats.render_junit(_sample()))
    suites = {s.get("name"): s for s in root}
    assert suites["riskrated.gates"].get("failures") == "1"
    assert suites["riskrated.routes"].get("errors") == "1"
    assert root.find(".//skipped") is not None  # the accepted finding


def test_codequality_and_markdown_and_result_json() -> None:
    cq = json.loads(formats.render_codequality(_sample(), "risk_register.yaml"))
    assert [c["severity"] for c in cq] == ["blocker", "info"]
    md = formats.render_markdown(_sample())
    assert md.startswith(formats.MARKER) and "dead \\| pipe" in md and "tool error" in md
    assert "not a compliance" in md
    result = _sample().to_dict()
    assert result["schema"] == "riskrated-ci/1" and result["counts"]["blocking"] == 1


def test_no_formatter_output_contains_a_dash_that_is_not_ascii() -> None:
    text = formats.render_markdown(_sample()) + formats.render_junit(_sample())
    assert "\u2014" not in text and "\u2013" not in text


# ----------------------------------------------------------------------------------- publish


def test_workflow_commands_escape_and_cap() -> None:
    result = _sample().to_dict()
    (line,) = publish.workflow_commands(result)
    assert line.startswith("::error file=risk_register.yaml,line=46,title=riskrated coverage::")
    nasty = {"steps": [{"findings": [
        {"blocking": True, "file": "a,b:c.py", "line": None, "gate": "g", "message": "x\ny%"}
        for _ in range(25)]}]}
    cmds = publish.workflow_commands(nasty)
    assert len(cmds) == 10
    assert cmds[0] == "::error file=a%2Cb%3Ac.py,title=riskrated g::x%0Ay%25"


def test_publish_github_writes_the_job_summary_without_a_token(tmp_path: Path) -> None:
    out = tmp_path / "ci"
    formats.write_all(_sample(), out, ("md",), "risk_register.yaml")
    summary = tmp_path / "step-summary.md"
    msgs = publish.publish_github(out / "ci-result.json", out / "summary.md", comment=False,
                                  annotate=True, env={"GITHUB_STEP_SUMMARY": str(summary)})
    assert "riskrated publish gate" in summary.read_text(encoding="utf-8")
    assert msgs[0].startswith("::error ")


def test_comment_is_updated_in_place_and_failure_never_changes_the_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"number": 7}), encoding="utf-8")
    env = {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "o/r", "GITHUB_EVENT_PATH": str(event)}
    calls: list[tuple[str, str]] = []

    def fake(method: str, url: str, token: str, body: dict[str, object] | None = None):  # type: ignore[no-untyped-def]
        calls.append((method, url))
        if method == "GET":
            return [{"id": 1, "body": "other"}, {"id": 42, "body": formats.MARKER + " old"}]
        return {}

    monkeypatch.setattr(publish, "_request", fake)
    assert "updated comment 42" in publish.upsert_comment("new", env)
    assert calls[-1] == ("PATCH", "https://api.github.com/repos/o/r/issues/comments/42")

    def boom(*a: object, **k: object):  # type: ignore[no-untyped-def]
        raise OSError("read-only token")

    monkeypatch.setattr(publish, "_request", boom)
    out = tmp_path / "ci"
    formats.write_all(_sample(), out, ("md",), "r.yaml")
    msgs = publish.publish_github(out / "ci-result.json", out / "summary.md", comment=True,
                                  annotate=False, env=env)
    assert msgs[-1].startswith("warning: pull request comment not posted")


# ---------------------------------------------------------------------------------- templates


def test_every_template_exists_and_runs_the_right_command(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["ci", "template"]) == 0
    listed = capsys.readouterr().out.split()
    for platform in ci_cli.PLATFORMS:
        assert platform in listed
        assert main(["ci", "template", platform]) == 0
        text = capsys.readouterr().out
        assert "rr ci" in text and "RISKRATED_INSTALL" in text
        assert "\u2014" not in text and "\u2013" not in text
        assert "/Users/" not in text


# ------------------------------------------------------------------------------- end to end


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.email=a@b", "-c", "user.name=a", *args], cwd=root,
                   check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    dest = tmp_path / "repo"
    shutil.copytree(EXAMPLE, dest, ignore=shutil.ignore_patterns(
        "__pycache__", ".pytest_cache", ".riskrated"))
    (dest / ".gitignore").write_text(".riskrated/\n__pycache__/\n.pytest_cache/\n")
    monkeypatch.setenv("PATH", str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"])
    monkeypatch.chdir(dest)
    for var in ("GITHUB_ACTIONS", "GITLAB_CI", "GITHUB_BASE_REF"):
        monkeypatch.delenv(var, raising=False)
    _git(dest, "init", "-q", "-b", "main")
    _git(dest, "add", "-A")
    _git(dest, "commit", "-qm", "base")
    return dest


def test_clean_repository_passes_gate_and_pr(repo: Path) -> None:
    assert main(["ci", "gate"]) == 0
    result = json.loads((repo / ".riskrated/ci/ci-result.json").read_text())
    assert result["verdict"] == "PASS" and [s["name"] for s in result["steps"]] == ["run", "gates"]
    _git(repo, "checkout", "-qb", "feature")
    (repo / "README.txt").write_text("hi\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "docs")
    assert main(["ci", "pr", "--base", "main"]) == 0


def test_tool_error_names_the_error_not_the_provisional_rows_notice() -> None:
    notice = "rr: 3 provisional risk row(s) in /p/register.yaml (model drafted): A-1, A-2, A-3\n"
    assert runner._tool_error_line(
        notice + "rr: error: layer 'x': command printed no scenario names\n", ""
    ) == "rr: error: layer 'x': command printed no scenario names"
    assert runner._tool_error_line(notice + "Traceback boom\n", "") == "Traceback boom"
    assert runner._tool_error_line(notice, "").startswith("rr: 3 provisional")
    assert runner._tool_error_line("", "") == "no output"


def test_out_dir_outside_the_project_is_refused_without_blaming_a_symlink(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["ci", "gate", "--out", "../elsewhere"]) == 2
    err = capsys.readouterr().err
    assert "must stay inside the project" in err and "symlink" not in err
    assert not (repo.parent / "elsewhere").exists()


def test_pr_reports_the_new_problem_gate_reports_both(repo: Path) -> None:
    register = repo / "risk_register.yaml"
    register.write_text(register.read_text().replace(
        "test_full_discount_gives_zero_not_negative", "test_ghost"))  # an old problem on main
    _git(repo, "commit", "-qam", "old problem")
    _git(repo, "checkout", "-qb", "feature")
    register.write_text(register.read_text() + NEW_ROW)
    _git(repo, "commit", "-qam", "new row")

    assert main(["ci", "pr", "--base", "main"]) == 1
    pr = json.loads((repo / ".riskrated/ci/ci-result.json").read_text())
    by_row = {f["row"]: f for s in pr["steps"] for f in s["findings"]}
    assert by_row["PRC-09"]["blocking"] is True and by_row["PRC-09"]["touched"] is True
    assert by_row["PRC-02"]["blocking"] is False and by_row["PRC-02"]["touched"] is False

    assert main(["ci", "gate"]) == 1
    gate = json.loads((repo / ".riskrated/ci/ci-result.json").read_text())
    assert {f["row"] for s in gate["steps"] for f in s["findings"] if f["blocking"]} == {
        "PRC-09", "PRC-02"}


def test_missing_base_and_broken_step_are_tool_errors_not_passes(repo: Path) -> None:
    assert main(["ci", "pr", "--base", "no-such-branch"]) == 2
    assert main(["ci", "gate", "--step", "routes"]) == 2  # selected but no [routes] table


def test_pr_judges_only_added_route_files_gate_judges_all(repo: Path) -> None:
    config = repo / "riskrated.toml"
    config.write_text(config.read_text() + '\n[routes]\nglobs = ["routes/*.py"]\n'
                      'security_row_pattern = "^SEC-"\n')
    (repo / "routes").mkdir()
    (repo / "routes" / "old_route.py").write_text("X = 1\n")  # an old, unmapped route file on main
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "old route")
    _git(repo, "checkout", "-qb", "feature")
    (repo / "routes" / "new_route.py").write_text("X = 2\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "new route")

    assert main(["ci", "pr", "--base", "main", "--no-run"]) == 1
    pr_log = (repo / ".riskrated/ci/logs/routes.log").read_text()
    assert "new_route.py" in pr_log and "old_route.py" not in pr_log

    assert main(["ci", "gate", "--no-run"]) == 1
    gate_log = (repo / ".riskrated/ci/logs/routes.log").read_text()
    assert "new_route.py" in gate_log and "old_route.py" in gate_log


# ------------------------------------------------- a pull request cannot loosen its own gate


def _pr_result(repo: Path) -> dict[str, object]:
    return json.loads((repo / ".riskrated/ci/ci-result.json").read_text())  # type: ignore[no-any-return]


def _edit_config(repo: Path, old: str, new: str) -> None:
    config = repo / "riskrated.toml"
    text = config.read_text()
    assert old in text
    config.write_text(text.replace(old, new, 1))
    _git(repo, "commit", "-qam", "edit config")


def _loosened(result: dict[str, object]) -> list[str]:
    return [f["message"] for s in result["steps"] for f in s["findings"]  # type: ignore[index,attr-defined]
            if f["gate"] == "ci-config-loosened"]


def test_pr_that_sets_report_only_still_fails_and_names_the_key(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _git(repo, "checkout", "-qb", "feature")
    (repo / "risk_register.yaml").write_text((repo / "risk_register.yaml").read_text() + NEW_ROW)
    _git(repo, "commit", "-qam", "new row")
    _edit_config(repo, "[gate]", '[mode]\nstage = "report-only"\n\n[gate]')
    assert main(["ci", "pr", "--base", "main"]) == 1
    result = _pr_result(repo)
    assert result["verdict"] == "FAIL" and result["stage"] == "enforce"
    assert _loosened(result) == [
        "[ci-config-loosened] [mode] stage: base enforce, head report-only"
    ]
    assert "[ci-config-loosened]" in capsys.readouterr().err


def test_pr_that_only_loosens_the_config_fails_with_no_other_finding(repo: Path) -> None:
    _git(repo, "checkout", "-qb", "feature")
    _edit_config(repo, "[gate]", '[mode]\nstage = "report-only"\n\n[gate]')
    assert main(["ci", "pr", "--base", "main"]) == 1
    assert len(_pr_result(repo)["steps"][0]["findings"]) == 1  # type: ignore[index]


def test_pr_cannot_raise_min_score_or_switch_fail_on_off(repo: Path) -> None:
    _git(repo, "checkout", "-qb", "feature")
    (repo / "risk_register.yaml").write_text((repo / "risk_register.yaml").read_text() + NEW_ROW)
    _git(repo, "commit", "-qam", "new row")
    _edit_config(repo, "min_score = 12", "min_score = 25\n\n[ci.pr]\nfail_on = \"none\"")
    assert main(["ci", "pr", "--base", "main"]) == 1
    result = _pr_result(repo)
    assert sorted(_loosened(result)) == [
        "[ci-config-loosened] [ci.pr] fail_on: base touched, head none",
        "[ci-config-loosened] [gate] min_score: base 12, head 25",
    ]
    # the row PRC-09 has score 20: it is still gated at the base's min_score of 12
    gates = next(s for s in result["steps"] if s["name"] == "gates")  # type: ignore[attr-defined]
    assert any("PRC-09" in f["message"] and f["blocking"] for f in gates["findings"])
    assert result["fail_on"] == "touched"


def test_pr_that_tightens_the_config_is_not_flagged_and_is_honoured(repo: Path) -> None:
    _edit_config(repo, "[gate]", '[mode]\nstage = "report-only"\n\n[gate]')
    _git(repo, "checkout", "-qb", "feature")
    _edit_config(repo, '[mode]\nstage = "report-only"\n\n', "")
    assert main(["ci", "pr", "--base", "main"]) == 0
    result = _pr_result(repo)
    assert _loosened(result) == [] and result["stage"] == "enforce"


def test_unchanged_config_adds_no_config_finding(repo: Path) -> None:
    _git(repo, "checkout", "-qb", "feature")
    (repo / "README.txt").write_text("hi\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "docs")
    assert main(["ci", "pr", "--base", "main"]) == 0
    assert _loosened(_pr_result(repo)) == []


def test_adoption_pr_without_a_base_config_uses_the_head_config(repo: Path) -> None:
    _git(repo, "rm", "-q", "--cached", "riskrated.toml")
    _git(repo, "commit", "-qm", "main has no config yet")
    _git(repo, "checkout", "-qb", "feature")
    config = repo / "riskrated.toml"
    config.write_text(
        config.read_text().replace("[gate]", '[mode]\nstage = "report-only"\n\n[gate]')
    )
    _git(repo, "add", "riskrated.toml")
    _git(repo, "commit", "-qm", "adopt riskrated")
    assert main(["ci", "pr", "--base", "main"]) == 0
    result = _pr_result(repo)
    assert _loosened(result) == [] and result["stage"] == "report-only"


def test_stricter_takes_the_stricter_of_every_key() -> None:
    from riskrated.pipeline.baseconfig import GateKeys, stricter

    base = GateKeys("report-only", 12, "any")
    head = GateKeys("enforce", 8, "none")
    keys, loosened = stricter(base, head)
    assert keys == GateKeys("enforce", 8, "any")
    assert [x.key for x in loosened] == ["[ci.pr] fail_on"]


# ---------------------------------------------------------------- markdown injection (red team M3)

HOSTILE = "tests/test_x.py::test_p[@everyone [x](http://evil.example) <img src=x>`b` & |]"


def _hostile_report() -> CiReport:
    blocking = Finding(
        "gates", "trace", f"PRC-01: test failed: {HOSTILE}", file="tests/a`b.py", line=3,
        blocking=True, detail=[HOSTILE],
    )
    quiet = Finding("gates", "trace", f"PRC-02: {HOSTILE}", detail=[HOSTILE])
    return _report(StepResult("gates", ["rr", "check", "all"], 1, 0.5, [blocking, quiet]),
                   StepResult("routes", ["rr"], 2, 0.1, [], [f"tool error (exit 2): {HOSTILE}"]))


def test_markdown_neutralizes_text_taken_from_the_repository() -> None:
    md = formats.render_markdown(_hostile_report())
    safe = (
        "tests/test_x.py::test_p\\[\\@\u200beveryone \\[x\\](http://evil.example) "
        "\\<img src=x\\>\\`b\\` \\& \\|\\]"
    )
    # a backtick in a path cannot end the code span; the blocking and the quiet detail lines
    assert f"- **trace** `tests/a'b.py:3`: PRC-01: test failed: {safe}" in md
    assert f"  - {safe}" in md
    assert f"- trace (existing, not touched by this change): PRC-02: {safe}" in md
    assert f"**routes**: tool error (exit 2): {safe}" in md
    rest = md.replace(safe, "")  # nothing else carries the text, and nothing is left live
    for live in ("@everyone", "<img", "[x](", "`b`", "evil.example"):
        assert live not in rest


def test_json_junit_and_sarif_keep_the_text_raw() -> None:
    report = _hostile_report()
    assert report.to_dict()["steps"][0]["findings"][0]["detail"] == [HOSTILE]
    sarif = json.loads(formats.render_sarif(report, "x"))
    assert sarif["runs"][0]["results"][0]["message"]["text"].endswith(HOSTILE)
    junit = ET.fromstring(formats.render_junit(report))
    assert any(HOSTILE in (c.get("name") or "") for c in junit.iter("testcase"))


def test_markdown_escapes_step_names_and_gates_taken_from_the_config() -> None:
    name = "check @octocat|[click](https://evil.example)"
    blocking = Finding(name, name, "bad", blocking=True)
    quiet = Finding(name, name, "old")
    md = formats.render_markdown(
        _report(StepResult(name, ["rr"], 1, 0.1, [blocking, quiet]),
                StepResult("x", ["rr"], 2, 0.1, [], ["tool error (exit 2): boom"])))
    safe = "check \\@\u200boctocat\\|\\[click\\](https://evil.example)"
    assert f"| {safe} | findings | 2 | 0.1 |" in md
    assert f"- **{safe}**: bad" in md and f"- {safe} (existing, not touched" in md
    for live in ("@octocat", "[click](", "|[click"):
        assert live not in md.replace(safe, "")


def test_junit_drops_characters_xml_cannot_carry_and_json_keeps_them() -> None:
    raw = "bad\x00name\x1b[31m and \x0b\x0c\x08 done\ttab\nline"
    report = _report(StepResult("gates", ["rr"], 1, 0.1, [
        Finding("gates", "tr\x01ace", raw, file="a\x02.py", blocking=True)]),
        StepResult("routes", ["rr"], 2, 0.1, [], [f"tool error (exit 2): {raw}"]))
    junit = ET.fromstring(formats.render_junit(report))  # raises on an illegal character
    names = [c.get("name") for c in junit.iter("testcase")]
    assert "badname[31m and  done\ttab\nline" in names
    assert report.to_dict()["steps"][0]["findings"][0]["message"] == raw


def test_sarif_uri_is_percent_encoded_and_the_line_is_at_least_one() -> None:
    report = _report(StepResult("gates", ["rr"], 1, 0.1, [
        Finding("gates", "trace", "m", file="dir with space/f#1%zz?.py", line=-4),
        Finding("gates", "trace", "m", file="ok.py", line=0)]))
    first, second = json.loads(formats.render_sarif(report, "x"))["runs"][0]["results"]
    loc = first["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "dir%20with%20space/f%231%25zz%3F.py"
    assert loc["region"]["startLine"] == 1
    assert second["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
