"""`scan-stale-subject`: the scan was taken against code that has since changed."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.cli import EXIT_GATE_FAILURE, EXIT_OK, main

from .helpers import bandit_report, commit_all, git, project, sec_row, write_json
from .test_scans_cli import SCANS, Env

TRACKED = SCANS.replace("[scans]\n", '[scans]\ndir = "evidence/scans"\n')


def db(env: Env) -> Path:
    return env.root / "server" / "src" / "app" / "db.py"


@pytest.fixture
def env(tmp_path: Path) -> Env:
    env = Env(tmp_path, TRACKED)
    assert env.record_bandit() == EXIT_OK
    return env


def test_uncommitted_edit_after_the_scan_is_stale(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    assert env.rr("check") == EXIT_OK
    db(env).write_text("X = 2\n")
    assert env.rr("check") == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert "scan-stale-subject: bandit: scanned at " in out
    assert "working tree since" in out
    db(env).write_text("X = 1\n")  # reverted: the scanned state again
    assert env.rr("check") == EXIT_OK


def test_a_new_untracked_file_after_the_scan_is_stale(env: Env) -> None:
    (env.root / "server" / "src" / "app" / "new.py").write_text("Y = 1\n")
    assert env.rr("check") == EXIT_GATE_FAILURE


def test_committing_only_the_scan_record_does_not_make_it_stale(env: Env) -> None:
    commit_all(env.root, "record scan evidence")
    assert git(env.root, "ls-files", "evidence/scans/bandit.json")
    assert env.rr("check") == EXIT_OK


def test_a_code_commit_after_the_scan_is_stale_and_names_the_file(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    commit_all(env.root, "record")
    db(env).write_text("X = 3\n")
    commit_all(env.root, "change the query")
    assert env.rr("check") == EXIT_GATE_FAILURE
    out = capsys.readouterr().out
    assert "1 file(s) changed since (server/src/app/db.py)" in out


def test_paths_limit_what_makes_a_scan_stale(tmp_path: Path) -> None:
    scans = TRACKED + (
        '\n[[scans.scan]]\nname = "bandit"\nkind = "sast"\ntool = "bandit"\n'
        'paths = ["server/src/**"]\n'
    )
    env = Env(tmp_path, scans)
    assert env.record_bandit() == EXIT_OK
    (env.root / "README.md").write_text("docs\n")
    commit_all(env.root, "docs only")
    assert env.rr("check") == EXIT_OK
    db(env).write_text("X = 9\n")
    commit_all(env.root, "code")
    assert env.rr("check") == EXIT_GATE_FAILURE


def test_warn_mode_reports_without_failing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = Env(tmp_path, TRACKED.replace('fail_on', 'stale_subject = "warn"\nfail_on'))
    assert env.record_bandit() == EXIT_OK
    db(env).write_text("X = 2\n")
    assert env.rr("check") == EXIT_OK
    out = capsys.readouterr().out
    assert "scan-stale-subject (warning)" in out and "PASS" in out


def test_off_mode_ignores_changes(tmp_path: Path) -> None:
    env = Env(tmp_path, TRACKED.replace('fail_on', 'stale_subject = "off"\nfail_on'))
    assert env.record_bandit() == EXIT_OK
    db(env).write_text("X = 2\n")
    assert env.rr("check") == EXIT_OK


def test_a_record_made_outside_git_cannot_be_tied_to_the_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "plain"
    cfg = project(root, scans=TRACKED, rows=[sec_row("bandit")], repo=False)
    report = write_json(tmp_path / "bandit.json", bandit_report())
    assert main(["scans", "record", "--name", "bandit", "--kind", "sast", "--tool", "bandit",
                 "--tool-version", "1.7.9", "--report", str(report),
                 "--config", str(cfg)]) == EXIT_OK
    assert "not a git checkout" in capsys.readouterr().err
    assert main(["check", "scans", "--config", str(cfg), "--as-of", "2026-11-10"]) \
        == EXIT_GATE_FAILURE
    assert "carries no subject commit" in capsys.readouterr().out


def test_an_unreachable_recorded_commit_is_reported(
    env: Env, capsys: pytest.CaptureFixture[str]
) -> None:
    path = env.root / "evidence" / "scans" / "bandit.json"
    path.write_text(path.read_text().replace(
        _sha(path), "0123456789abcdef0123456789abcdef01234567"))
    db(env).write_text("X = 5\n")
    commit_all(env.root, "move on")
    assert env.rr("check") == EXIT_GATE_FAILURE
    assert "which this checkout cannot compare" in capsys.readouterr().out


def _sha(path: Path) -> str:
    return str(json.loads(path.read_text())["subject"]["git_sha"])
