"""Report v2 (5.7), staged adoption and the ratchet (5.8)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from riskrated.cli import main

from ..conftest import MakeProject, good_row
from .conftest import MakeV2, rr, v2_row

BODY_END = "<!-- rr:attestation:begin -->"


def _report(cfg: Path, name: str = "r.md", *extra: str, expect: int = 0) -> Path:
    out = cfg.parent / name
    assert rr(cfg, "assurance", "--report-version", "1.0.0", "--out", str(out), *extra) == expect
    return out


def _body(report: Path) -> str:
    return report.read_text().split(BODY_END)[0]


# ------------------------------------------------------------------------- report v2


def test_evidential_report_checks_green_and_puts_baseline_deltas_first(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2()
    assert rr(cfg, "baseline", "update") == 0
    base = cfg.parent / "base.json"
    shutil.copy(cfg.parent / "riskrated.baseline.json", base)
    report = _report(cfg, "r.md", "--base", str(base))
    text = report.read_text()
    assert text.index("## 1. Control-baseline changes") < text.index("## 2. Top-level claim")
    assert text.index("## 2. Top-level claim") < text.index("## 3. Argument and evidence")
    for heading in ("Assumptions", "Out of scope", "Residual risk", "Waivers"):
        assert heading in text
    assert "Verdict | SUPPORTED" in text
    assert "(UNSIGNED)" in text and "signature: none" in text
    capsys.readouterr()
    assert rr(cfg, "check", "report", str(report)) == 0


def test_report_body_is_deterministic_across_runs(make_v2: MakeV2) -> None:
    cfg = make_v2()
    a = _report(cfg, "a.md")
    b = _report(cfg, "b.md")
    assert _body(a) == _body(b)
    assert a.read_text().split("digest_sha256: ")[1][:64] == (
        b.read_text().split("digest_sha256: ")[1][:64]
    )
    # nothing time- or machine-dependent sits in the digested body
    assert "Generated at" not in _body(a) and "Git commit" not in _body(a)


def test_tampered_or_stale_report_is_red(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2()
    assert rr(cfg, "baseline", "update") == 0
    base = cfg.parent / "base.json"
    shutil.copy(cfg.parent / "riskrated.baseline.json", base)
    report = _report(cfg, "r.md", "--base", str(base))
    original = report.read_text()
    report.write_text(original.replace("Verdict | SUPPORTED", "Verdict | SUPPORTED "))
    assert rr(cfg, "check", "report", str(report)) == 1
    assert "does not match its recorded digest" in capsys.readouterr().out
    report.write_text(original)
    assert rr(cfg, "check", "report", str(report)) == 0
    # the register moves on after the report was written: stale
    rows = json.loads((cfg.parent / "register.yaml").read_text())
    rows[0]["description"] = "reworded"
    (cfg.parent / "register.yaml").write_text(json.dumps(rows))
    assert rr(cfg, "check", "report", str(report)) == 1
    assert "stale report: Register SHA-256" in capsys.readouterr().out


def test_report_with_unmet_claims_has_a_not_supported_verdict(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2([v2_row(covering_tests=[])])
    report = _report(cfg, "r.md", expect=1)  # a NOT SUPPORTED verdict is a non-zero exit
    assert "Verdict | NOT SUPPORTED" in report.read_text()
    assert rr(cfg, "check", "report", str(report)) == 1
    assert "not SUPPORTED" in capsys.readouterr().out


def test_skip_tests_report_is_non_evidential_and_refused_in_ci(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = make_v2()
    report = _report(cfg, "s.md", "--skip-tests")
    text = report.read_text()
    assert "NON-EVIDENTIAL" in text.split("##")[0]  # the banner is at the very top
    assert "Layers: NOT RUN (--skip-tests)" in text
    assert rr(cfg, "check", "report", str(report)) == 1
    assert "report is not evidential" in capsys.readouterr().out
    # refused with --ci, and with a CI marker in the environment
    out = cfg.parent / "ci.md"
    argv = ["assurance", "--report-version", "1", "--skip-tests", "--out", str(out)]
    assert rr(cfg, *argv, "--ci") == 2
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert rr(cfg, *argv) == 2
    assert not out.exists()


def test_a_report_without_attestation_is_not_a_v2_report(
    make_v2: MakeV2, tmp_path: Path
) -> None:
    cfg = make_v2()
    junk = tmp_path / "junk.md"
    junk.write_text("# nothing\n")
    assert rr(cfg, "check", "report", str(junk)) == 1


def test_1a_report_command_is_unchanged(make_project: MakeProject) -> None:
    cfg = make_project()
    out = cfg.parent / "old.md"
    argv = ["report", "--report-version", "1.0.0", "--out", str(out), "--config", str(cfg)]
    assert main(argv) == 0
    assert "## 1. Control-baseline" not in out.read_text()


# ------------------------------------------------------------------------- check all


def test_check_all_green_then_red_on_a_regression(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_v2()
    assert rr(cfg, "run") == 0
    assert rr(cfg, "check", "all") == 0
    assert "rr check all: GREEN" in capsys.readouterr().out
    rows = json.loads((cfg.parent / "register.yaml").read_text())
    rows[0]["covering_tests"] = [rows[0]["covering_tests"][0]]
    (cfg.parent / "register.yaml").write_text(json.dumps(rows))
    assert rr(cfg, "run") == 0
    assert rr(cfg, "check", "all") == 1
    assert "rr check all: RED" in capsys.readouterr().out


def test_check_all_needs_a_run_record_in_ci(make_project: MakeProject) -> None:
    cfg = make_project()
    assert rr(cfg, "check", "all") == 1  # no run record: fail closed
    assert rr(cfg, "check", "all", "--allow-missing-run") == 0
    assert rr(cfg, "check", "all", "--allow-missing-run", "--ci") == 2


# ------------------------------------------------------------------------- stage


def test_report_only_stage_reports_and_does_not_fail(
    make_v2: MakeV2, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = [v2_row(covering_tests=[])]
    enforce = make_v2(bad)
    assert rr(enforce, "run") == 0
    assert rr(enforce, "check", "all") == 1
    from .conftest import V2_EXTRA

    cfg = make_v2(bad, extra=V2_EXTRA + '\n[mode]\nstage = "report-only"\n')
    assert rr(cfg, "run") == 0
    capsys.readouterr()
    assert rr(cfg, "check", "all") == 0
    out = capsys.readouterr().out
    assert "FAIL" in out and "stage report-only: findings reported, build not failed" in out
    assert rr(cfg, "check", "profile") == 0
    assert main(["check", "coverage", "--config", str(cfg)]) == 0  # the 1a gate honours it too
    assert "stage report-only" in capsys.readouterr().out


# ------------------------------------------------------------------------- ratchet

LEGACY_BAD = [
    good_row(id="FIN-01", covering_tests=["pytest:app/tests/test_x.py::test_alpha"]),
    good_row(id="FIN-02", covering_tests=["functional:scenario_a"]),
]


def test_ratchet_accepts_today_blocks_new_and_demands_tightening(
    make_project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = make_project(LEGACY_BAD)
    assert rr(cfg, "run") == 0
    assert rr(cfg, "check", "all") == 1
    assert rr(cfg, "ratchet", "init", "--reason", "legacy debt", "--accepted-by", "dana") == 0
    assert rr(cfg, "ratchet", "init", "--reason", "x", "--accepted-by", "y") == 2  # no overwrite
    capsys.readouterr()
    assert rr(cfg, "check", "all") == 0
    assert "[accepted by ratchet]" in capsys.readouterr().out
    # a NEW finding fails
    cfg = make_project(LEGACY_BAD + [good_row(id="FIN-03", covering_tests=[])])
    assert rr(cfg, "run") == 0
    capsys.readouterr()
    assert rr(cfg, "check", "all") == 1
    assert "new finding (not in the ratchet): coverage: FIN-03" in capsys.readouterr().out
    assert rr(cfg, "ratchet", "update") == 1  # the ratchet never grows
    # fixing one makes the ratchet stale until it is tightened
    fixed = good_row(id="FIN-02", covering_tests=["functional:scenario_a"])
    cfg = make_project([good_row(id="FIN-01"), fixed])
    assert rr(cfg, "run") == 0
    capsys.readouterr()
    assert rr(cfg, "check", "all") == 1
    assert "ratchet is stale" in capsys.readouterr().out
    assert rr(cfg, "ratchet", "update") == 0
    assert rr(cfg, "check", "all") == 0
    accepted = json.loads((cfg.parent / "riskrated.ratchet.json").read_text())["accepted"]
    assert len(accepted) == 1 and "FIN-02" in accepted[0]


def test_ratchet_needs_an_existing_file(make_project: MakeProject) -> None:
    cfg = make_project(LEGACY_BAD)
    assert rr(cfg, "run") == 0
    assert rr(cfg, "ratchet", "update") == 2
    assert rr(cfg, "check", "ratchet") == 2


def test_ratchet_file_is_validated(make_project: MakeProject) -> None:
    cfg = make_project(LEGACY_BAD)
    assert rr(cfg, "run") == 0
    (cfg.parent / "riskrated.ratchet.json").write_text('{"accepted": []}')
    assert rr(cfg, "check", "all") == 2
