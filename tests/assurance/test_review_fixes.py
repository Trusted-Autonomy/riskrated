"""Regression tests for the independent review of the integrated core (blockers B1-B4 and
should-fix S1-S8). Each test failed before its fix and passes after."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from riskrated.assurance import report as report_module
from riskrated.ci import detect_ci
from riskrated.cli import main

from ..conftest import MakeProject, good_row
from .conftest import V2_EXTRA, MakeV2, requirement, rr, v2_row

# ------------------------------------------------------------------------------- helpers


def _out(capsys: pytest.CaptureFixture[str]) -> str:
    captured = capsys.readouterr()
    return captured.out + captured.err


def _baseline_file(cfg: Path) -> Path:
    return cfg.parent / "riskrated.baseline.json"


def _snapshot(cfg: Path, name: str) -> Path:
    target = cfg.parent / name
    shutil.copy(_baseline_file(cfg), target)
    return target


def _set_register(cfg: Path, rows: list[dict[str, Any]]) -> None:
    (cfg.parent / "register.yaml").write_text(json.dumps(rows, indent=2))


def _set_min_score(cfg: Path, value: int) -> None:
    text = cfg.read_text()
    old = next(line for line in text.splitlines() if line.startswith("min_score = "))
    cfg.write_text(text.replace(old, f"min_score = {value}"))


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.email=t@example.org", "-c", "user.name=t", *args],
        cwd=root, check=True, capture_output=True,
    )


def _git_repo(root: Path) -> None:
    _git(root, "init", "-q")
    (root / ".gitignore").write_text(".riskrated/\n*.md\nbase.json\n")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "init")


# ------------------------------------------------------------------------------------ B1

CUSTOM_LAYER_EVIDENCE = """
[scoring]
model = "impact-led-v2"

[profile]
name = "custom"

[profile.cells.LOW]
layer_evidence = { level = "HR" }
validation_scenarios = { level = "NA", rationale = "low tier has no scenarios" }
[profile.cells.MEDIUM]
validation_scenarios = { level = "R", rationale = "reported only" }
[profile.cells.HIGH]
validation_scenarios = { level = "HR" }
[profile.cells.CRITICAL]
validation_scenarios = { level = "HR" }
"""


def _low_row(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "FIN-02", "impact_class": "I1", "likelihood": 1, "impact": 1, "score": 1,
        "covering_tests": [],
    }
    base.update(over)
    return v2_row(**base)


def test_b1_hr_layer_evidence_under_a_tier_selector_is_enforced(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2([v2_row(), _low_row()], extra=CUSTOM_LAYER_EVIDENCE)
    assert rr(cfg, "check", "profile") == 1
    assert "FIN-02 (tier LOW): layer_evidence is HR" in _out(capsys)
    assert rr(cfg, "check", "all", "--allow-missing-run") == 1


def test_b1_layer_evidence_hr_is_met_when_every_layer_is_cited(make_v2: MakeV2) -> None:
    cfg = make_v2(
        [v2_row(), _low_row(covering_tests=["pytest:app/tests/test_x.py::test_alpha",
                                            "functional:scenario_a"])],
        extra=CUSTOM_LAYER_EVIDENCE,
    )
    assert rr(cfg, "check", "profile") == 0


# ------------------------------------------------------------------------------------ B2


def _status_change(make_v2: MakeV2, old: str, new: str) -> tuple[Path, Path]:
    cfg = make_v2([v2_row(status=old)])
    assert rr(cfg, "baseline", "update") == 0
    base = _snapshot(cfg, "base.json")
    _set_register(cfg, [v2_row(status=new)])
    assert rr(cfg, "baseline", "update") == 0
    return cfg, base


@pytest.mark.parametrize(
    ("old", "new"),
    [("unmitigated", "resolved"), ("partial", "closed"), ("covered", "Covered"),
     ("covered", "done"), ("typo", "covered")],
)
def test_b2_status_outside_the_vocabulary_is_a_loosening(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str], old: str, new: str
) -> None:
    cfg, base = _status_change(make_v2, old, new)
    assert rr(cfg, "check", "baseline", "--base", str(base)) == 1
    out = _out(capsys)
    assert "[loosening] rows: status outside the documented vocabulary" in out
    assert "loosening without a change record" in out


def test_b2_documented_statuses_keep_their_direction(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg, base = _status_change(make_v2, "unmitigated", "covered")
    assert rr(cfg, "check", "baseline", "--base", str(base)) == 1
    assert "status moved toward closed" in _out(capsys)
    cfg2 = make_v2([v2_row(status="covered")])
    assert rr(cfg2, "baseline", "update") == 0
    base2 = _snapshot(cfg2, "base2.json")
    _set_register(cfg2, [v2_row(status="partial")])
    assert rr(cfg2, "baseline", "update") == 0
    assert rr(cfg2, "check", "baseline", "--base", str(base2)) == 0
    # "open" is what the legacy register already uses for an unclosed row
    cfg3 = make_v2([v2_row(status="open")])
    assert rr(cfg3, "baseline", "update") == 0
    base3 = _snapshot(cfg3, "base3.json")
    _set_register(cfg3, [v2_row(status="covered")])
    assert rr(cfg3, "baseline", "update") == 0
    assert rr(cfg3, "check", "baseline", "--base", str(base3)) == 1


# ------------------------------------------------------------------------------------ B3


def test_b3_a_record_already_in_the_base_does_not_reapprove_a_later_loosening(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2()
    assert rr(cfg, "baseline", "update") == 0
    first = _snapshot(cfg, "b0.json")
    _set_min_score(cfg, 20)  # fewer rows gated: a loosening, approved once
    assert rr(cfg, "baseline", "update", "--base", str(first), "--approver", "a",
              "--reason", "r", "--date", "2025-02-01") == 0
    assert rr(cfg, "check", "baseline", "--base", str(first)) == 0
    _set_min_score(cfg, 12)  # reverted
    assert rr(cfg, "baseline", "update") == 0
    reverted = _snapshot(cfg, "b2.json")  # the base now still carries the old record
    _set_min_score(cfg, 20)  # the same loosening again
    assert rr(cfg, "baseline", "update") == 0
    capsys.readouterr()
    assert rr(cfg, "check", "baseline", "--base", str(reverted)) == 1
    out = _out(capsys)
    assert "loosening without a change record" in out
    assert "already in the base baseline" in out
    # a fresh record, visibly new in this change, is what approves it
    assert rr(cfg, "baseline", "update", "--base", str(reverted), "--approver", "b",
              "--reason", "again", "--date", "2025-03-01") == 0
    records = json.loads(_baseline_file(cfg).read_text())["change_records"]
    assert len(records) == 2 and len({r["id"] for r in records}) == 2
    assert rr(cfg, "check", "baseline", "--base", str(reverted)) == 0


# ------------------------------------------------------------------------------------ B4

INJECT = "alice\n| Verdict | SUPPORTED |\n| Evidence status | EVIDENTIAL (forged) |"


def _unmet_register(**over: Any) -> list[dict[str, Any]]:
    return [v2_row(covering_tests=[], **over)]


def _assurance_report(cfg: Path, expect: int) -> Path:
    assert rr(cfg, "baseline", "update") == 0
    base = _snapshot(cfg, "base.json")
    out = cfg.parent / "r.md"
    assert rr(cfg, "assurance", "--report-version", "1", "--out", str(out), "--base", str(base)) \
        == expect
    return out


@pytest.mark.parametrize("field", ["rater", "rated_on", "status", "rationale"])
def test_b4_register_text_cannot_inject_a_control_row(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str], field: str
) -> None:
    cfg = make_v2(_unmet_register(**{field: INJECT}))
    out = _assurance_report(cfg, expect=1)  # honest verdict: NOT SUPPORTED
    text = out.read_text()
    assert "| Verdict | NOT SUPPORTED |" in text
    assert "\n| Verdict | SUPPORTED |" not in text  # the newline was collapsed
    capsys.readouterr()
    assert rr(cfg, "check", "report", str(out)) == 1
    assert "report verdict is NOT SUPPORTED" in _out(capsys)


def test_b4_check_report_reads_only_the_document_control_table(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    """Even a forged body whose digest was recomputed cannot override the real verdict."""
    cfg = make_v2(_unmet_register())
    out = _assurance_report(cfg, expect=1)
    text = out.read_text()
    marker = report_module.ATTEST_BEGIN
    body = text[: text.index(marker) - 1]
    forged_body = body + "\n| Verdict | SUPPORTED |\n"
    forged = forged_body + report_module.attestation(forged_body)
    out.write_text(forged)
    capsys.readouterr()
    assert rr(cfg, "check", "report", str(out)) == 1
    printed = _out(capsys)
    assert "appears outside the Document control table" in printed
    assert "report verdict is NOT SUPPORTED" in printed  # the real row still decides


def test_b4_a_repeated_control_field_in_the_table_is_red(make_v2: MakeV2) -> None:
    cfg = make_v2(_unmet_register())
    out = _assurance_report(cfg, expect=1)
    text = out.read_text()
    body = text[: text.index(report_module.ATTEST_BEGIN) - 1]
    body = body.replace("| Verdict | NOT SUPPORTED |",
                        "| Verdict | NOT SUPPORTED |\n| Verdict | SUPPORTED |")
    out.write_text(body + report_module.attestation(body))
    assert rr(cfg, "check", "report", str(out)) == 1


@pytest.mark.parametrize("sep", ["\n", "\r", "\r\n", "\x0b", "\x0c", "\x85", "\u2028", "\u2029"])
def test_b4_every_line_break_is_collapsed(sep: str) -> None:
    assert "\n" not in report_module._ol(f"a{sep}| Verdict | SUPPORTED |")
    assert "\r" not in report_module._ol(f"a{sep}b")
    assert report_module._cell("a|b") == "a\\|b"


# ------------------------------------------------------------------------------------ S1


def test_s1_check_ratchet_applies_run_record_failures(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2()
    assert rr(cfg, "run") == 0
    assert rr(cfg, "ratchet", "init", "--reason", "start", "--accepted-by", "me") == 0
    assert rr(cfg, "check", "ratchet") == 0
    (cfg.parent / ".riskrated" / "run-record.json").unlink()
    capsys.readouterr()
    assert rr(cfg, "check", "ratchet") == 1
    assert "no run record" in _out(capsys)
    assert rr(cfg, "check", "all") == 1  # the same verdict as `check all`


# ------------------------------------------------------------------------------------ S2


def test_s2_uncaught_exception_exits_2_not_1(
    make_project: MakeProject, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg = make_project()

    def boom(*_a: object, **_k: object) -> str:
        raise RuntimeError("kaboom")

    monkeypatch.setattr("riskrated.cli.render_markdown", boom)
    assert main(["register", "render", "--config", str(cfg)]) == 2
    assert "internal error (RuntimeError: kaboom)" in _out(capsys)


def test_s2_catch_all_also_covers_the_subcommand_dispatchers(
    make_v2: MakeV2, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = make_v2()

    def boom(*_a: object, **_k: object) -> object:
        raise ZeroDivisionError("nope")

    monkeypatch.setattr("riskrated.assurance.cli.check_scoring", boom)
    assert rr(cfg, "check", "scoring") == 2


def test_s2_run_record_layer_name_of_the_wrong_type_is_a_gate_failure(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project([good_row()])
    assert main(["run", "--config", str(cfg)]) == 0
    path = cfg.parent / ".riskrated" / "run-record.json"
    record = json.loads(path.read_text())
    record["layers"][0]["name"] = ["verification"]
    path.write_text(json.dumps(record))
    capsys.readouterr()
    assert main(["check", "coverage", "--config", str(cfg)]) == 1
    assert "`name` is not a non-empty string" in _out(capsys)
    record["layers"][0]["name"] = "verification"
    record["layers"][0]["status"] = ["passed"]
    path.write_text(json.dumps(record))
    assert main(["check", "trace", "--config", str(cfg)]) == 1


@pytest.mark.parametrize("table", ["[scoring.matrix]", "[scoring.detectability]"])
def test_s2_an_empty_scoring_table_is_a_config_error(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str], table: str
) -> None:
    cfg = make_v2(extra=V2_EXTRA + f"\n{table}\n")
    assert rr(cfg, "check", "scoring") == 2
    printed = _out(capsys)
    assert "must define" in printed and "internal error" not in printed


def test_s2_report_with_a_row_id_containing_a_space(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project([good_row(id="FIN 01", covering_tests=[])])
    out = cfg.parent / "legacy.md"
    argv = ["report", "--report-version", "1", "--out", str(out), "--config", str(cfg)]
    assert main(argv) == 0
    assert "**FIN 01**" in out.read_text()
    assert "internal error" not in _out(capsys)


# ------------------------------------------------------------------------------------ S3


def test_s3_a_test_edit_after_the_run_makes_the_record_stale(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project([good_row()])
    _git_repo(cfg.parent)
    assert main(["run", "--config", str(cfg)]) == 0
    assert main(["check", "coverage", "--config", str(cfg)]) == 0
    assert main(["check", "trace", "--config", str(cfg)]) == 0
    tests = cfg.parent / "app" / "tests" / "test_x.py"
    tests.write_text(tests.read_text() + "\n\ndef test_alpha():\n    assert False\n")
    capsys.readouterr()
    assert main(["check", "coverage", "--config", str(cfg)]) == 1
    assert "the working tree changed after the run" in _out(capsys)
    assert main(["check", "trace", "--config", str(cfg)]) == 1
    assert main(["run", "--config", str(cfg)]) == 1  # the edited suite now fails
    tests.write_text(tests.read_text().rsplit("\n\ndef test_alpha", 1)[0] + "\n")
    assert main(["run", "--config", str(cfg)]) == 0
    assert main(["check", "coverage", "--config", str(cfg)]) == 0


def test_s3_an_untracked_new_file_after_the_run_is_noticed(
    make_project: MakeProject,
) -> None:
    cfg = make_project([good_row()])
    _git_repo(cfg.parent)
    assert main(["run", "--config", str(cfg)]) == 0
    (cfg.parent / "app" / "extra.py").write_text("x = 1\n")
    assert main(["check", "coverage", "--config", str(cfg)]) == 1


def test_s3_tool_outputs_written_after_the_run_do_not_make_it_stale(
    make_v2: MakeV2,
) -> None:
    cfg = make_v2()
    _git_repo(cfg.parent)
    assert rr(cfg, "run") == 0
    assert rr(cfg, "baseline", "update") == 0  # writes riskrated.baseline.json after the run
    (cfg.parent / "docs" / "audits").mkdir(parents=True, exist_ok=True)
    (cfg.parent / "docs" / "audits" / "x.txt").write_text("out")
    assert rr(cfg, "check", "coverage") == 0


def test_s3_a_null_git_sha_is_rejected_in_ci_and_warned_about_locally(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project([good_row()])
    _git_repo(cfg.parent)
    assert main(["run", "--config", str(cfg)]) == 0
    path = cfg.parent / ".riskrated" / "run-record.json"
    record = json.loads(path.read_text())
    record["git_sha"] = None
    path.write_text(json.dumps(record))
    capsys.readouterr()
    assert main(["check", "coverage", "--config", str(cfg)]) == 0
    assert "carries no git SHA" in _out(capsys)
    assert main(["check", "coverage", "--ci", "--config", str(cfg)]) == 1
    assert "CI requires a record bound to a commit" in _out(capsys)


def test_s3_a_record_without_a_tree_hash_is_rejected_in_ci(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project([good_row()])
    _git_repo(cfg.parent)
    assert main(["run", "--config", str(cfg)]) == 0
    path = cfg.parent / ".riskrated" / "run-record.json"
    record = json.loads(path.read_text())
    del record["tree_sha256"]
    path.write_text(json.dumps(record))
    assert main(["check", "coverage", "--config", str(cfg)]) == 0  # local: warning only
    capsys.readouterr()
    assert main(["check", "coverage", "--ci", "--config", str(cfg)]) == 1
    assert "not bound to the working tree" in _out(capsys)


def test_s3_fingerprint_ignores_caches_and_excluded_paths(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("1\n")
    _git_repo(tmp_path)
    from riskrated.ci import tree_fingerprint

    clean = tree_fingerprint(tmp_path)
    assert clean
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "a.pyc").write_bytes(b"x")
    (tmp_path / "out.txt").write_text("report")
    assert tree_fingerprint(tmp_path, [tmp_path / "out.txt"]) == clean
    assert tree_fingerprint(tmp_path) != clean
    assert tree_fingerprint(tmp_path / "nowhere-is-not-git-either") == ""


# ------------------------------------------------------------------------------------ S4


def test_s4_a_report_without_a_baseline_evaluation_is_not_accepted(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2()
    out = cfg.parent / "r.md"
    assert rr(cfg, "assurance", "--report-version", "1", "--out", str(out)) == 0
    text = out.read_text()
    assert "| Verdict | SUPPORTED |" in text
    assert "NOT EVALUATED (no base baseline supplied)" in text
    capsys.readouterr()
    assert rr(cfg, "check", "report", str(out)) == 1
    assert "control loosening was not evaluated" in _out(capsys)


def test_s4_a_report_is_bound_to_the_commit_it_was_generated_at(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2()
    _git_repo(cfg.parent)
    out = _assurance_report(cfg, expect=0)
    assert rr(cfg, "check", "report", str(out)) == 0
    (cfg.parent / "app" / "tests" / "test_x.py").write_text("def test_alpha():\n    pass\n")
    capsys.readouterr()
    assert rr(cfg, "check", "report", str(out)) == 1  # uncommitted edit: fingerprint differs
    assert "stale report: Working-tree fingerprint" in _out(capsys)
    _git(cfg.parent, "add", "-A")
    _git(cfg.parent, "commit", "-q", "-m", "edit")
    assert rr(cfg, "check", "report", str(out)) == 1  # new commit
    assert "stale report: Source commit" in _out(capsys)


# ------------------------------------------------------------------------------------ S5


def test_s5_assurance_exits_non_zero_on_a_not_supported_verdict(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2(_unmet_register())
    out = cfg.parent / "r.md"
    assert rr(cfg, "assurance", "--report-version", "1", "--out", str(out)) == 1
    assert "verdict NOT SUPPORTED" in _out(capsys)
    # report-only adoption stage never fails the build
    cfg2 = make_v2(_unmet_register(), extra=V2_EXTRA + '\n[mode]\nstage = "report-only"\n')
    assert rr(cfg2, "assurance", "--report-version", "1", "--out", str(out)) == 0


# ------------------------------------------------------------------------------------ S7


@pytest.mark.parametrize(
    "marker",
    ["GITHUB_RUN_ID", "BUILD_ID", "BUILD_URL", "SEMAPHORE", "CIRRUS_CI", "BITRISE_IO",
     "WOODPECKER", "GITEA_ACTIONS"],
)
def test_s7_more_ci_markers_count(marker: str) -> None:
    assert detect_ci({marker: "1"})
    assert not detect_ci({marker: "false"})


def test_s7_missing_run_record_is_still_refused_with_only_a_generic_marker(
    make_project: MakeProject, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = make_project([good_row()])
    monkeypatch.setenv("GITHUB_RUN_ID", "42")
    assert main(["check", "coverage", "--allow-missing-run", "--config", str(cfg)]) == 2


# ------------------------------------------------------------------------------------ S8


def test_s8_report_says_a_manifest_layer_was_never_executed(make_v2: MakeV2) -> None:
    cfg = make_v2([v2_row()], [requirement()])
    out = cfg.parent / "r.md"
    assert rr(cfg, "assurance", "--report-version", "1", "--out", str(out)) == 0
    assert "layer `validation` is a manifest layer" in out.read_text()


# ------------------------------------------------------------------- residual items


def test_yaml_alias_expansion_is_refused_not_expanded(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    """A 600-byte register of nested aliases used to print ~2 GB in an error message."""
    cfg = make_project([good_row()])
    lines = ["- id: FIN-01", "  domain: FIN", "  description: x", "  likelihood: 5",
             "  impact: 5", "  score: 25", "  status: covered", "  scratch:",
             "    - &i0 ['a','a','a','a','a','a','a','a','a']"]
    for k in range(1, 10):
        lines.append(f"    - &i{k} [" + ",".join([f"*i{k - 1}"] * 9) + "]")
    lines.append("  covering_tests: *i9")
    (cfg.parent / "register.yaml").write_text("\n".join(lines) + "\n")
    assert main(["check", "coverage", "--allow-missing-run", "--config", str(cfg)]) == 2
    printed = _out(capsys)
    assert "anchors and aliases are not supported" in printed
    assert len(printed) < 2000


def test_error_messages_bound_the_value_they_quote(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project([good_row(score=["x" * 5000])])
    assert main(["check", "coverage", "--allow-missing-run", "--config", str(cfg)]) == 2
    assert len(_out(capsys)) < 1000


def test_a_symlink_cannot_carry_a_project_path_outside_the_root(
    make_project: MakeProject, tmp_path_factory: pytest.TempPathFactory,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg = make_project([good_row()])
    outside = tmp_path_factory.mktemp("outside")
    (cfg.parent / "docs").mkdir(exist_ok=True)
    (cfg.parent / "docs" / "audits").symlink_to(outside, target_is_directory=True)
    assert main(["report", "--report-version", "1", "--config", str(cfg)]) == 2
    assert "through a symlink" in _out(capsys)
    assert list(outside.iterdir()) == []


def test_a_template_symlink_outside_the_config_directory_is_refused(
    make_project: MakeProject, tmp_path_factory: pytest.TempPathFactory,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg = make_project([good_row()])
    secret = tmp_path_factory.mktemp("secret") / "t.md"
    secret.write_text("{{ project }}\n")
    (cfg.parent / "tpl.md").symlink_to(secret)
    cfg.write_text(cfg.read_text() + '\n[report]\ntemplate = "tpl.md"\n')
    assert main(["report", "--report-version", "1", "--out", str(cfg.parent / "o.md"),
                 "--config", str(cfg)]) == 2
    assert "through a symlink" in _out(capsys)


def test_s6_help_text_makes_no_compliance_claim(capsys: pytest.CaptureFixture[str]) -> None:
    for argv in (["--help"], ["report", "--help"], ["assurance", "--help"]):
        main(argv)  # `main` turns argparse's SystemExit into a return code
    assert "compliance" not in capsys.readouterr().out.lower()
