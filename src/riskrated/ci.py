"""CI detection and git facts.

CI detection deliberately does not hinge on one environment variable (plan 00, rule 4):
any of several well-known CI markers counts, and `--ci` forces it. A false positive only
makes local runs stricter; a false negative would let a missing run record through, so the
list errs wide. This is a convenience guard, not a security boundary: an attacker who controls
the environment can unset variables, which is why plan 01 section 5.8 also requires the gate
to run from a protected workflow.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

# Variables whose mere presence (with a non-falsy value) indicates CI.
CI_MARKERS = (
    "CI",
    "CONTINUOUS_INTEGRATION",
    "BUILD_NUMBER",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "CIRCLECI",
    "TRAVIS",
    "BUILDKITE",
    "TF_BUILD",
    "JENKINS_URL",
    "TEAMCITY_VERSION",
    "APPVEYOR",
    "DRONE",
    "CODEBUILD_BUILD_ID",
    "BITBUCKET_BUILD_NUMBER",
    # generic run/build identifiers set by vendors not listed above (S7)
    "GITHUB_RUN_ID",
    "BUILD_ID",
    "BUILD_URL",
    "SEMAPHORE",
    "CIRRUS_CI",
    "BITRISE_IO",
    "WOODPECKER",
    "GITEA_ACTIONS",
)
_FALSY = {"", "0", "false", "no", "off"}


def detect_ci(env: Mapping[str, str] | None = None, *, forced: bool = False) -> bool:
    if forced:
        return True
    source = os.environ if env is None else env
    return any(source.get(name, "").strip().lower() not in _FALSY for name in CI_MARKERS)


@dataclass(frozen=True)
class GitInfo:
    sha: str
    short_sha: str
    branch: str
    dirty: bool

    @property
    def known(self) -> bool:
        return bool(self.sha)


def _git(root: Path, *args: str) -> str:
    try:
        result = subprocess.run(
            ["git", *args], cwd=root, capture_output=True, text=True, check=False
        )
    except OSError:
        return ""
    return result.stdout.strip() if result.returncode == 0 else ""


def git_info(root: Path) -> GitInfo:
    sha = _git(root, "rev-parse", "HEAD")
    return GitInfo(
        sha=sha,
        short_sha=sha[:12],
        branch=_git(root, "rev-parse", "--abbrev-ref", "HEAD"),
        dirty=bool(_git(root, "status", "--porcelain")),
    )


# Names that are never part of the tested inputs (tool caches), wherever they sit.
_CACHE_PARTS = frozenset({
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".hypothesis", ".git",
})


def _git_paths(root: Path, *args: str) -> list[str] | None:
    try:
        done = subprocess.run(["git", *args], cwd=root, capture_output=True, check=False)
    except OSError:
        return None
    if done.returncode != 0:
        return None
    return [p.decode("utf-8", "surrogateescape") for p in done.stdout.split(b"\0") if p]


def tree_fingerprint(root: Path, exclude: Sequence[Path] = ()) -> str:
    """Hash of the working tree's uncommitted state, or "" when git is unavailable.

    A run record stores this next to the git SHA, so a record cannot be reused after an edit
    (committed or not) that the recorded run never saw: the SHA pins the commit, this pins the
    modified-tracked and untracked-not-ignored files (name and content hash, or `deleted`).
    `exclude` lists tool-owned outputs (the run record itself, the report directory, the
    baseline and ratchet files) that are written *after* a run and must not count.
    """
    if not _git(root, "rev-parse", "HEAD"):
        return ""
    changed = _git_paths(root, "diff", "HEAD", "--name-only", "--relative", "-z")
    untracked = _git_paths(root, "ls-files", "--others", "--exclude-standard", "-z")
    if changed is None or untracked is None:
        return ""
    skip = [p.resolve() for p in exclude]
    entries: list[str] = []
    for rel in sorted(set(changed) | set(untracked)):
        path = (root / rel).resolve()
        if _CACHE_PARTS.intersection(Path(rel).parts):
            continue
        if any(path == s or s in path.parents for s in skip):
            continue
        try:
            digest = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "deleted"
        except OSError:
            digest = "unreadable"
        entries.append(f"{rel}\0{digest}")
    return hashlib.sha256("\n".join(entries).encode("utf-8", "surrogateescape")).hexdigest()
