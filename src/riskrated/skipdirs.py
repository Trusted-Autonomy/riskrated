"""One folder policy for `rr scan`, `rr plan` and `rr draft`: which folders are not project source.

Two kinds of default entry, in the tables below:

- `ALWAYS`: skipped wherever they appear (VCS metadata, dependency stores, tool caches, riskrated's
  own `.riskrated/`).
- `BESIDE`: a name that is build output only when a build file sits in the same parent folder
  (`target` beside `Cargo.toml`). Without that file the folder is source and is read.
  `INSIDE` is the same idea for a marker inside the folder (`venv` holding `pyvenv.cfg`).

`[scan] include` (an allow-list) and `[scan] exclude` (extra folders and files) come from
`riskrated.toml`. The exact meaning of an `exclude` entry is `FolderPolicy` below and
`docs/folders.md`. `rr draft` is stricter on purpose: what it sends to a model never depends on a
marker file, so its egress deny list is built from `draft_names()`, every name in these tables,
unconditionally.

A leaf module apart from `pathglob`; the config parser and every walker import it.
"""

from __future__ import annotations

import fnmatch
import os
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

from . import pathglob

if TYPE_CHECKING:
    from .scan_settings import ScanSettings

ALWAYS: frozenset[str] = frozenset({
    ".git", ".hg", ".svn",
    ".venv", "site-packages", "__pypackages__",
    "node_modules",
    ".riskrated",
    "__pycache__", ".tox", ".nox", ".eggs", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    ".next", ".gradle", ".idea", ".vscode",
})

_DOTNET = ("*.csproj", "*.fsproj", "*.vbproj", "*.sln")
_JVM_NATIVE = ("pom.xml", "build.gradle", "build.gradle.kts", "CMakeLists.txt")

BESIDE: dict[str, tuple[str, ...]] = {
    "target": ("Cargo.toml", "pom.xml"),
    "build": (*_JVM_NATIVE, "package.json", "setup.py", "pyproject.toml"),
    "dist": ("package.json", "pyproject.toml", "setup.py"),
    "out": (*_JVM_NATIVE, "package.json", *_DOTNET),
    "bin": (*_JVM_NATIVE, *_DOTNET),
    "obj": _DOTNET,
    "vendor": ("go.mod", "composer.json", "Gemfile"),
    "Library": ("ProjectSettings",),
}
INSIDE: dict[str, tuple[str, ...]] = {"venv": ("pyvenv.cfg",)}

# Skipped by nothing but `rr draft`: vendored code has no marker file to look for, and a project
# may keep its own code there. Draft never sends it to a model.
DRAFT_ONLY: frozenset[str] = frozenset({"third_party"})


def draft_names() -> frozenset[str]:
    """Every folder name `rr draft` never sends to a model, with or without a marker file."""
    return ALWAYS | frozenset(BESIDE) | frozenset(INSIDE) | DRAFT_ONLY


class Reason(NamedTuple):
    name: str
    detail: str | None  # None: skipped everywhere; else "Cargo.toml beside it" and the like

    def text(self) -> str:
        return self.name if self.detail is None else f"{self.name} ({self.detail})"


def _has(entries: Iterable[str], markers: Sequence[str]) -> str | None:
    names = set(entries)
    for marker in markers:
        if "*" in marker:
            hit = next((n for n in sorted(names) if fnmatch.fnmatchcase(n, marker)), None)
            if hit is not None:
                return hit
        elif marker in names:
            return marker
    return None


def _lead(parts: Sequence[str], pattern: str) -> bool:
    """True when a folder at `parts` can still hold something the glob `pattern` matches."""
    segments = pattern.split("/")
    for i, part in enumerate(parts):
        if i >= len(segments):
            return True
        if segments[i] == "**":
            return True
        if not pathglob.matches(part, segments[i]):
            return False
    return True


class FolderPolicy:
    """Which files under `root` are read. Paths are root-relative POSIX strings or part tuples.

    `include` (when not empty) limits reading to those paths or globs; the skip table still
    applies inside them, but not to the folders they name.

    `exclude` entries (always win over `include`) mean exactly one of two things, by shape:

    * no `/` in the entry (`generated`, `gen*`): a FOLDER whose own name matches, anywhere under
      the root. It never names a file.
    * a `/` in the entry (`docs/api`, `docs/*`, `src/gen/*.rs`, `**/build.rs`): matched against the
      whole root-relative POSIX path of every folder and every file, anchored at the root. `*`
      stays inside one path segment, `**` crosses segments (`pathglob.py`). A folder that matches
      is not read at all; a file that matches is dropped.

    `by_default` collects what the default table skipped, for the one-line summary; `removed`
    counts the files each `exclude` entry kept out of the scan (reset by `walk()`).
    """

    def __init__(
        self, root: Path, include: Sequence[str] = (), exclude: Sequence[str] = ()
    ) -> None:
        self.root = root.resolve()
        self.include = tuple(include)
        self.exclude = tuple(exclude)
        self.by_default: dict[str, Reason] = {}
        self.removed: dict[str, int] = dict.fromkeys(self.exclude, 0)
        self._dirs: dict[tuple[str, ...], bool] = {}
        self._dir_pattern: dict[tuple[str, ...], str] = {}
        self._listing: dict[Path, frozenset[str]] = {}

    @classmethod
    def for_settings(cls, root: Path, settings: ScanSettings | None) -> FolderPolicy:
        if settings is None:
            return cls(root)
        return cls(root, settings.include, settings.exclude)

    def skipped_line(self) -> str | None:
        parts = []
        if self.by_default:
            names = ", ".join(r.text() for r in self.by_default.values())
            parts.append(f"skipped by default: {names}")
        removed = [(p, n) for p, n in self.removed.items() if n]
        if removed:
            parts.append(
                "skipped by [scan] exclude: "
                + ", ".join(f"{p} ({n} file{'' if n == 1 else 's'})" for p, n in removed)
            )
        return "; ".join(parts) or None

    def exclude_notes(self) -> list[str]:
        """One line per `exclude` entry that kept no file out of the scan (a typo shows up here).
        Meaningful after the policy has been used (`walk()`, or `keeps()` for every file)."""
        notes = []
        for pattern, count in self.removed.items():
            if count:
                continue
            hint = (
                ""
                if "/" in pattern
                else f' (an entry without "/" names folders; to exclude files write "**/{pattern}")'
            )
            notes.append(f"note: exclude {pattern} matched no files{hint}")
        return notes

    # --- the decision -------------------------------------------------------------------------

    def _entries(self, directory: Path) -> frozenset[str]:
        found = self._listing.get(directory)
        if found is None:
            try:
                found = frozenset(os.listdir(directory))
            except OSError:
                found = frozenset()
            self._listing[directory] = found
        return found

    def table_reason(self, parts: tuple[str, ...]) -> Reason | None:
        """The default-table reason the folder at `parts` is skipped, else None."""
        name = parts[-1]
        if name in ALWAYS:
            return Reason(name, None)
        markers = BESIDE.get(name)
        if markers is not None:
            hit = _has(self._entries(self.root.joinpath(*parts[:-1])), markers)
            if hit is not None:
                return Reason(name, f"{hit} beside it")
        markers = INSIDE.get(name)
        if markers is not None:
            hit = _has(self._entries(self.root.joinpath(*parts)), markers)
            if hit is not None:
                return Reason(name, f"{hit} inside it")
        return None

    def _in_include(self, parts: tuple[str, ...]) -> bool:
        return any(pathglob.matches("/".join(parts), p) for p in self.include)

    def _inside_include(self, parts: tuple[str, ...]) -> bool:
        """`parts` is an included path or lies below one."""
        return any(self._in_include(parts[:k]) for k in range(1, len(parts) + 1))

    def _leads_to_include(self, parts: tuple[str, ...]) -> bool:
        return any(_lead(parts, p) for p in self.include)

    def _excluded_by(self, parts: tuple[str, ...], *, is_dir: bool) -> str | None:
        """The first `exclude` entry that removes the folder (`is_dir`) or file at `parts`."""
        full = "/".join(parts)
        for pattern in self.exclude:
            if "/" not in pattern:
                if is_dir and pathglob.matches(parts[-1], pattern):
                    return pattern
            elif pathglob.matches(full, pattern):
                return pattern
        return None

    def dir_skipped(self, parts: tuple[str, ...]) -> bool:
        """The folder at `parts` is not read (its own name only; callers check ancestors)."""
        known = self._dirs.get(parts)
        if known is not None:
            return known
        skipped = False
        hit = self._excluded_by(parts, is_dir=True)
        if hit is not None:
            skipped = True
            self._dir_pattern[parts] = hit
        else:
            named = bool(self.include) and (
                self._in_include(parts)
                or (not self._inside_include(parts) and self._leads_to_include(parts))
            )
            if not named:
                reason = self.table_reason(parts)
                if reason is not None:
                    skipped = True
                    self.by_default.setdefault(reason.name, reason)
        self._dirs[parts] = skipped
        return skipped

    def _descend(self, parts: tuple[str, ...]) -> bool:
        if self.dir_skipped(parts):
            return False
        if self.include:
            return self._inside_include(parts) or self._leads_to_include(parts)
        return True

    def _count_below(self, parts: tuple[str, ...]) -> int:
        """Files under an excluded folder that the scan would otherwise have read: the default
        skip table still applies inside it and `include` still limits what counts."""
        total = 0
        for current, dirs, files in os.walk(self.root.joinpath(*parts), followlinks=False):
            here = (*parts, *Path(current).relative_to(self.root.joinpath(*parts)).parts)
            dirs[:] = [d for d in dirs if self.table_reason((*here, d)) is None]
            total += sum(
                1 for f in files if not self.include or self._inside_include((*here, f))
            )
        return total

    def keeps(self, rel: str) -> bool:
        """True when the file `rel` (root-relative) is read: in the allow-list when one is set,
        and under no skipped folder, and not removed by an `exclude` entry."""
        parts = tuple(p for p in pathglob.normalize(rel).split("/") if p)
        if not parts:
            return False
        if self.include and not self._inside_include(parts):
            return False
        for i in range(len(parts) - 1):
            if self.dir_skipped(parts[: i + 1]):
                pattern = self._dir_pattern.get(parts[: i + 1])
                if pattern is not None:
                    self.removed[pattern] += 1
                return False
        pattern = self._excluded_by(parts, is_dir=False)
        if pattern is not None:
            self.removed[pattern] += 1
            return False
        return True

    def walk(self) -> list[Path]:
        """Every file under the root that the policy reads, sorted. Never follows symlinked
        folders."""
        found: list[Path] = []
        self.removed = dict.fromkeys(self.exclude, 0)
        for current, dirs, files in os.walk(self.root, followlinks=False):
            here = Path(current).relative_to(self.root).parts
            kept = []
            for d in sorted(dirs):
                parts = (*here, d)
                if self._descend(parts):
                    kept.append(d)
                elif parts in self._dir_pattern:
                    self.removed[self._dir_pattern[parts]] += self._count_below(parts)
            dirs[:] = kept
            for name in files:
                parts = (*here, name)
                if self.include and not self._inside_include(parts):
                    continue
                pattern = self._excluded_by(parts, is_dir=False)
                if pattern is not None:
                    self.removed[pattern] += 1
                    continue
                found.append(Path(current) / name)
        found.sort()
        return found
