"""scripts/check_dco.py: the sign-off rule that CONTRIBUTING.md promises."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_dco.py"
spec = importlib.util.spec_from_file_location("check_dco", SCRIPT)
assert spec and spec.loader
check_dco = importlib.util.module_from_spec(spec)
sys.modules["check_dco"] = check_dco
spec.loader.exec_module(check_dco)


def git(repo: Path, *args: str, email: str = "a@example.com") -> str:
    env = {
        "GIT_AUTHOR_NAME": "A", "GIT_AUTHOR_EMAIL": email,
        "GIT_COMMITTER_NAME": "A", "GIT_COMMITTER_EMAIL": email,
        "HOME": str(repo), "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
    }
    return subprocess.run(
        ["git", "-c", "commit.gpgsign=false", *args],
        cwd=repo, env=env, capture_output=True, text=True, check=True,
    ).stdout


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "f").write_text("0", encoding="utf-8")
    git(tmp_path, "add", "f")
    git(tmp_path, "commit", "-q", "-m", "base")  # unsigned, before the range
    return tmp_path


def add(repo: Path, n: int, message: str, email: str = "a@example.com") -> None:
    (repo / "f").write_text(str(n), encoding="utf-8")
    git(repo, "add", "f", email=email)
    git(repo, "commit", "-q", "-m", message, email=email)


def test_signed_commit_passes_and_unsigned_fails(repo: Path) -> None:
    add(repo, 1, "one\n\nSigned-off-by: A <a@example.com>")
    add(repo, 2, "two")
    bad = check_dco.missing(check_dco.read_commits("main~2..main", cwd=str(repo)))
    assert [c.body.strip() for c in bad] == ["two"]


def test_the_commit_before_the_range_is_not_checked(repo: Path) -> None:
    add(repo, 1, "one\n\nSigned-off-by: A <a@example.com>")
    assert check_dco.missing(check_dco.read_commits("main~1..main", cwd=str(repo))) == []


def test_signoff_must_match_the_author_or_committer_email(repo: Path) -> None:
    add(repo, 1, "one\n\nSigned-off-by: Someone Else <other@example.com>")
    commits = check_dco.read_commits("main~1..main", cwd=str(repo))
    assert len(check_dco.missing(commits)) == 1


def test_email_match_ignores_case(repo: Path) -> None:
    add(repo, 1, "one\n\nSigned-off-by: A <A@Example.COM>")
    assert check_dco.missing(check_dco.read_commits("main~1..main", cwd=str(repo))) == []


def test_a_merge_commit_is_skipped(repo: Path) -> None:
    git(repo, "checkout", "-q", "-b", "side")
    add(repo, 1, "side\n\nSigned-off-by: A <a@example.com>")
    git(repo, "checkout", "-q", "main")
    (repo / "g").write_text("x", encoding="utf-8")
    git(repo, "add", "g")
    git(repo, "commit", "-q", "-m", "main work\n\nSigned-off-by: A <a@example.com>")
    git(repo, "merge", "-q", "--no-ff", "-m", "merge side", "side")
    commits = check_dco.read_commits("main~2..main", cwd=str(repo))
    assert any(c.parents == 2 for c in commits)
    assert check_dco.missing(commits) == []
