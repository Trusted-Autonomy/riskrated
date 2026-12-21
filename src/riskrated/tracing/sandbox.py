"""Safe sandbox copies and writes (the target tree must never be modified).

`copy_project` makes a copy that contains **no symlinks**: a symlink to a file is replaced by a copy
of the file it points at, so a later write into the sandbox can never land on the original through
a link (an absolute link would otherwise keep pointing at the original tree). A symlink to a
directory that resolves outside the project, or that points at the project or one of its parents,
is refused (it could pull in an unbounded or unrelated tree, or loop). `write_text` re-checks,
immediately before every write, that the destination is a regular path that stays under the
sandbox root.
"""

from __future__ import annotations

import os
import re
import shutil
from collections.abc import Collection
from pathlib import Path


class SandboxError(Exception):
    """A copy or write would not stay inside the sandbox."""


def _ignored(name: str, names: Collection[str]) -> bool:
    return name in names or name.endswith(".pyc")


def reject_escaping_dir_links(src: Path, names: Collection[str]) -> None:
    """Refuse symlinked directories that leave the project or loop back onto it."""
    root = src.resolve()
    for current, dirs, files in os.walk(src, followlinks=False):
        dirs[:] = [d for d in dirs if not _ignored(d, names)]
        for name in [*dirs, *files]:
            path = Path(current) / name
            if not path.is_symlink():
                continue
            try:
                target = path.resolve(strict=True)
            except (OSError, RuntimeError):
                continue  # dangling or looping link: skipped by the copy (ignore_dangling_symlinks)
            if not path.is_dir():
                continue
            inside = target == root or root in target.parents
            if not inside:
                raise SandboxError(
                    f"symlinked directory {path} resolves outside the project ({target}); "
                    "refusing to copy it into the sandbox"
                )
            parent_real = path.parent.resolve()
            if target == parent_real or target in parent_real.parents:
                raise SandboxError(f"symlinked directory {path} points at one of its own parents")


def copy_project(src: Path, dst: Path, names: Collection[str]) -> None:
    """Copy `src` to `dst` without symlinks (file links are dereferenced), skipping `names`."""
    reject_escaping_dir_links(src, names)

    def ignore(directory: str, entries: list[str]) -> list[str]:
        # `os.path.exists` follows a link relative to its own directory (copytree's
        # `ignore_dangling_symlinks` would resolve it against the current directory instead).
        return [
            e
            for e in entries
            if _ignored(e, names) or not os.path.exists(os.path.join(directory, e))
        ]

    shutil.copytree(src, dst, ignore=ignore, symlinks=False)


_WORKTREE_KEY = re.compile(r"^\s*worktree\s*=", re.IGNORECASE)
_SECTION = re.compile(r"^\s*\[([^\]\s\"]+)")


def refuse_linked_git(src: Path) -> None:
    """A copied `.git` must be self-contained. Refuse one that points back at the original
    repository, where a git command run in the sandbox (a checkout, a gc) would change it: a `.git`
    that is a file (a linked worktree or a submodule), `core.worktree` in `.git/config`, and
    `objects/info/alternates`."""
    git = src / ".git"
    if git.is_symlink() or not git.exists():
        return
    why = None
    if git.is_file():
        why = "`.git` is a file (a linked worktree or a submodule): it points at another repository"
    elif _has_core_worktree(git / "config"):
        why = "`.git/config` sets `core.worktree`: git in the sandbox would act on that directory"
    elif (git / "objects" / "info" / "alternates").exists():
        why = "`.git/objects/info/alternates` borrows objects from another repository"
    if why:
        raise SandboxError(
            f"[tracing] copy_git = true cannot copy {git}: {why}. Set copy_git = false, or use a "
            "standalone clone (`git clone --no-hardlinks`) as the project."
        )


def _has_core_worktree(config: Path) -> bool:
    try:
        lines = config.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    section = ""
    for line in lines:
        opened = _SECTION.match(line)
        if opened:
            section = opened.group(1).lower()
        elif section == "core" and _WORKTREE_KEY.match(line):
            return True
    return False


def checked_path(root: Path, path: Path) -> Path:
    """`path` after verifying it is not a symlink and resolves under `root`."""
    if path.is_symlink():
        raise SandboxError(f"refusing to write through the symlink {path}")
    root_real = root.resolve()
    parent = path.parent.resolve()
    if parent != root_real and root_real not in parent.parents:
        raise SandboxError(f"refusing to write {path}: it resolves outside the sandbox {root_real}")
    return parent / path.name


def write_text(root: Path, path: Path, text: str) -> None:
    """Write `text` to `path` after `checked_path`; never follows a symlink out of `root`."""
    checked_path(root, path).write_text(text, encoding="utf-8")
