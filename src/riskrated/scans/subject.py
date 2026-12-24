"""What a scan record was taken against: the git commit and the uncommitted state.

Git runs in a child process, as everywhere else in riskrated; nothing here reads the network.

Committing a scan record moves HEAD past the commit it was taken at, so "the record's commit is
not HEAD" cannot by itself mean "stale": a record kept in the repository is always at least one
commit behind. The check therefore asks which files changed between the recorded commit and the
working tree, leaves out riskrated's own evidence files (the scan records, the baseline, the
report files the project declared, the register, the config and the rest of what riskrated reads
as its own evidence), and calls the record stale only when scanned code changed.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

from ..assurance.settings import DEFAULT_LOCK_PATH
from ..ci import git_info, tree_fingerprint
from ..config import Config
from ..decisions.dispositions import DISPOSITIONS_FILENAME
from ..pathglob import matches_any, normalize


@dataclass(frozen=True)
class Subject:
    git_sha: str | None
    tree_sha256: str | None
    dirty: bool


def _own_files(config: Config) -> list[str]:
    """Project-relative files and folders riskrated itself reads or writes as evidence: the
    config, the register, riskrated's working folder, the decisions lock and the dispositions.
    Editing one (to cite the scan, say) is not a change to the scanned code."""
    own = [".riskrated", DEFAULT_LOCK_PATH, DISPOSITIONS_FILENAME, config.assurance.lock_path,
           config.register_path]
    try:
        own.append(config.config_path.resolve().relative_to(config.root.resolve()).as_posix())
    except ValueError:
        pass
    return [normalize(p).rstrip("/") for p in dict.fromkeys(own) if p]


def evidence_paths(config: Config) -> list[Path]:
    """Files riskrated or the scan tools write: left out of the tree fingerprint and diffs."""
    scans = config.scans
    if scans is None:
        return []
    paths = [config.resolve(scans.dir), config.resolve(scans.baseline)]
    paths.extend(config.root / own for own in _own_files(config))
    for decl in scans.scans:
        if decl.report:
            paths.extend(p for p in config.root.glob(decl.report) if p.is_file())
    return paths


def evidence_prefixes(config: Config) -> tuple[list[str], tuple[str, ...]]:
    """(exact-or-directory relative paths, report globs) that never make a record stale."""
    scans = config.scans
    if scans is None:
        return [], ()
    paths = [normalize(scans.dir).rstrip("/"), normalize(scans.baseline), *_own_files(config)]
    globs = tuple(normalize(d.report) for d in scans.scans if d.report)
    return paths, globs


def current_subject(config: Config) -> Subject:
    git = git_info(config.root)
    if not git.known:
        return Subject(None, None, False)
    tree = tree_fingerprint(config.root, evidence_paths(config))
    return Subject(git.sha, tree or None, git.dirty)


def changed_files(root: Path, since_sha: str) -> list[str] | None:
    """Paths that differ between commit `since_sha` and the working tree (None: git cannot say)."""
    try:
        done = subprocess.run(
            ["git", "diff", "--name-only", "--no-renames", "--relative", "-z", since_sha, "--"],
            cwd=root, capture_output=True, check=False,
        )
    except OSError:
        return None
    if done.returncode != 0:
        return None
    return sorted(
        normalize(p.decode("utf-8", "surrogateescape")) for p in done.stdout.split(b"\0") if p
    )


def relevant_changes(
    config: Config, changed: list[str], scan_paths: tuple[str, ...]
) -> list[str]:
    """`changed` without riskrated's own evidence files; limited to `scan_paths` when given."""
    paths, globs = evidence_prefixes(config)
    out: list[str] = []
    for path in changed:
        if any(path == p or path.startswith(p + "/") for p in paths):
            continue
        if matches_any(path, globs):
            continue
        if scan_paths and not matches_any(path, scan_paths):
            continue
        out.append(path)
    return out
