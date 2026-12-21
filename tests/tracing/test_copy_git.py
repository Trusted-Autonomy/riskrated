"""`[tracing] copy_git = true` copies `.git` only when it is self-contained.

A `.git` that is a file, one whose config sets `core.worktree`, or one that borrows objects through
`info/alternates` points back at another repository, so git run in the sandbox could change it.
Invented repositories, built with git itself where git makes the layout.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from riskrated.tracing import runner
from riskrated.tracing.runner import RunnerError

ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
       "PATH": __import__("os").environ["PATH"], "HOME": "/nonexistent"}


def git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, env=ENV, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "proj"
    root.mkdir()
    (root / "a.py").write_text("X = 1\n")
    git(root, "init", "-q", "-b", "main")
    git(root, "add", ".")
    git(root, "commit", "-qm", "one")
    return root


def test_a_standalone_repository_is_copied_with_its_history(repo: Path, tmp_path: Path) -> None:
    runner.copy_project(repo, tmp_path / "box", [], copy_git=True)
    assert (tmp_path / "box" / ".git" / "HEAD").is_file()


def test_git_is_left_out_when_copy_git_is_off_even_for_a_worktree(
    repo: Path, tmp_path: Path
) -> None:
    git(repo, "worktree", "add", "-q", str(tmp_path / "wt"), "-b", "side")
    runner.copy_project(tmp_path / "wt", tmp_path / "box", [])
    assert not (tmp_path / "box" / ".git").exists()


def test_a_linked_worktree_is_refused(repo: Path, tmp_path: Path) -> None:
    git(repo, "worktree", "add", "-q", str(tmp_path / "wt"), "-b", "side")
    assert (tmp_path / "wt" / ".git").is_file()
    with pytest.raises(RunnerError, match=r"`\.git` is a file"):
        runner.copy_project(tmp_path / "wt", tmp_path / "box", [], copy_git=True)
    assert not (tmp_path / "box").exists()


def test_core_worktree_is_refused(repo: Path, tmp_path: Path) -> None:
    git(repo, "config", "core.worktree", str(tmp_path / "elsewhere"))
    with pytest.raises(RunnerError, match="core.worktree"):
        runner.copy_project(repo, tmp_path / "box", [], copy_git=True)


def test_a_worktree_setting_outside_core_is_not_core_worktree(repo: Path, tmp_path: Path) -> None:
    git(repo, "config", "notes.worktree", "x")
    runner.copy_project(repo, tmp_path / "box", [], copy_git=True)


def test_alternates_are_refused(repo: Path, tmp_path: Path) -> None:
    info = repo / ".git" / "objects" / "info"
    info.mkdir(parents=True, exist_ok=True)
    (info / "alternates").write_text(str(tmp_path / "other" / "objects") + "\n")
    with pytest.raises(RunnerError, match="alternates"):
        runner.copy_project(repo, tmp_path / "box", [], copy_git=True)


def test_a_clone_made_with_shared_objects_is_refused(repo: Path, tmp_path: Path) -> None:
    clone = tmp_path / "shared"
    subprocess.run(["git", "clone", "-q", "--shared", str(repo), str(clone)], env=ENV, check=True)
    with pytest.raises(RunnerError, match="alternates"):
        runner.copy_project(clone, tmp_path / "box", [], copy_git=True)
