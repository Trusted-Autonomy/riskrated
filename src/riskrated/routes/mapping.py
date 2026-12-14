"""Route files, the rows that cover them, and which route files are new.

A row covers a route file when one of its `implementation:` entries names it (a trailing
`::symbol` or `:12-40` line range is dropped) or its `routes:` list does. A row is a *security*
row when `[routes]` says so (domain, id pattern or tag). Nothing here parses route code: whether a
file really defines routes, and whether the row describes the right risk, is for the reader.

Git runs in a child process (`git ls-files`, `git diff --name-status`); there is no network.
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from ..config import Config
from ..errors import ConfigError
from ..pathglob import matches_any, normalize
from ..register import Register
from .register_keys import read_row_keys
from .settings import RoutesSettings

_LINE_SUFFIX = re.compile(r":\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*\Z")
_SKIP_DIRS = {".git", ".hg", ".venv", "venv", "node_modules", "__pycache__", ".tox", ".mypy_cache"}


@dataclass(frozen=True)
class Cover:
    row_id: str
    score: int
    security: bool


@dataclass
class RouteMap:
    files: list[str]  # existing route files, sorted
    covers: dict[str, list[Cover]] = field(default_factory=dict)  # route file -> rows
    dead: dict[str, list[str]] = field(default_factory=dict)  # missing path -> row ids

    def security_rows(self, path: str) -> list[Cover]:
        return [c for c in self.covers.get(path, []) if c.security]


def entry_path(entry: str) -> str:
    """The file path inside an `implementation:` entry (`a/b.py::fn`, `a/b.py:12-40`)."""
    text = entry.strip().split("::", 1)[0]
    return normalize(_LINE_SUFFIX.sub("", text))


def is_route_path(path: str, settings: RoutesSettings) -> bool:
    return matches_any(path, settings.globs) and not matches_any(path, settings.exclude)


def _git_files(root: Path) -> list[str] | None:
    try:
        done = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=root, capture_output=True, check=False,
        )
    except OSError:
        return None
    if done.returncode != 0:
        return None
    return [normalize(p.decode("utf-8", "surrogateescape")) for p in done.stdout.split(b"\0") if p]


def _walked_files(root: Path) -> list[str]:
    out: list[str] = []
    for current, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        base = Path(current).relative_to(root)
        out.extend((base / n).as_posix() for n in names)
    return out


def discover(config: Config, settings: RoutesSettings) -> list[str]:
    """Existing files (relative to the project root) the route globs match, sorted."""
    candidates = _git_files(config.root)
    if candidates is None:
        candidates = _walked_files(config.root)
    return sorted(
        p for p in set(candidates)
        if is_route_path(p, settings) and (config.root / p).is_file()
    )


def build_map(config: Config, settings: RoutesSettings, register: Register) -> RouteMap:
    files = discover(config, settings)
    present = set(files)
    keys = read_row_keys(register.path)
    result = RouteMap(files=files)
    for row in register.rows:
        extra = keys.get(row.id)
        tags = extra.tags if extra else ()
        security = settings.is_security_row(row.id, row.domain, tags)
        cover = Cover(row.id, row.score, security)
        explicit = {normalize(r) for r in extra.routes} if extra else set()
        named = {entry_path(e) for e in row.implementation}
        # an implementation entry counts only when it looks like a route file; a `routes:` entry
        # always counts, because the author said so
        paths = {p for p in named if is_route_path(p, settings)} | explicit
        for path in sorted(paths):
            if path in present:
                result.covers.setdefault(path, []).append(cover)
            elif not (config.root / path).exists():
                result.dead.setdefault(path, []).append(row.id)
    return result


def _git(root: Path, args: list[str], what: str) -> bytes:
    try:
        done = subprocess.run(["git", *args], cwd=root, capture_output=True, check=False)
    except OSError as exc:
        raise ConfigError(
            f"cannot run git to find route files added {what}: {exc}; install git or run "
            f"without --base-ref (and use the baseline file instead)"
        ) from exc
    if done.returncode != 0:
        detail = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ConfigError(
            f"`git {' '.join(args[:3])} ...` failed while finding route files added {what}: "
            f"{detail[-1] if detail else 'no message'}. Check that the ref exists and that the "
            f"checkout has history (CI: fetch-depth 0), or use the baseline file instead"
        )
    return done.stdout


def added_since(root: Path, ref: str) -> set[str]:
    """Files added between `ref` and HEAD, plus staged and untracked-not-ignored files."""
    if ref.startswith("-"):
        raise ConfigError(f"--base-ref {ref!r} looks like an option; pass a branch, tag or commit")
    what = f"since {ref!r}"
    tokens = _git(
        root, ["diff", "--name-status", "--no-renames", "--relative", "-z", f"{ref}...HEAD", "--"],
        what,
    ).split(b"\0")
    added = _parse_added(tokens)
    staged = _git(
        root, ["diff", "--cached", "--name-status", "--no-renames", "--relative", "-z", "--"], what
    ).split(b"\0")
    added |= _parse_added(staged)
    untracked = _git(root, ["ls-files", "-z", "--others", "--exclude-standard"], what)
    added |= {
        normalize(p.decode("utf-8", "surrogateescape")) for p in untracked.split(b"\0") if p
    }
    return added


def _parse_added(tokens: list[bytes]) -> set[str]:
    out: set[str] = set()
    items = [t for t in tokens if t]
    for status, path in zip(items[0::2], items[1::2], strict=False):
        if status.startswith(b"A"):
            out.add(normalize(path.decode("utf-8", "surrogateescape")))
    return out


def subject_files(
    config: Config, route_files: Iterable[str], base_ref: str | None
) -> tuple[list[str], str]:
    """(route files the gate looks at, scope description)."""
    files = sorted(route_files)
    if base_ref is None:
        return files, "every route file"
    new = added_since(config.root, base_ref)
    return [f for f in files if f in new], f"route files added since {base_ref}"
