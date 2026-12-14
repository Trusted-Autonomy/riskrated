"""Automatic language discovery for register drafting.

Nothing here is configured: the languages of a project are read from its files. Config, markup and
data files (yaml, json, md, toml, lock, txt, images) are not source and are ignored. A language is
`decisions` supported only when the decision engine's language registry has an analyzer for it
(`riskrated.decisions.languages`); every other language is
`outline`: the model reads the source text and nothing deterministic is derived from it.
"""

from __future__ import annotations

import os
import stat
import subprocess
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path, PurePosixPath

from riskrated.decisions import languages as decision_languages
from riskrated.decisions.suffixes import cpp_project, language_of
from riskrated.errors import GrammarMissingError
from riskrated.plan.facts import SKIP_DIRS
from riskrated.tracing import tracers

from .model import SUPPORT_DECISIONS, SUPPORT_OUTLINE, LanguageFact, SkippedFile

MAX_FILE_BYTES = 1_000_000
_SNIFF_BYTES = 4096
_GIT_TIMEOUT_SECONDS = 60

# manifest file name (or suffix, for `*.csproj`) to the languages it says something about
_MANIFESTS: dict[str, tuple[str, ...]] = {
    "pyproject.toml": ("python",),
    "setup.py": ("python",),
    "package.json": ("typescript", "javascript"),
    "tsconfig.json": ("typescript",),
    "CMakeLists.txt": ("c", "cpp"),
    "compile_commands.json": ("c", "cpp"),
    "Cargo.toml": ("rust",),
    "go.mod": ("go",),
    "pom.xml": ("java", "kotlin", "scala"),
    "build.gradle": ("java", "kotlin", "scala"),
    "build.gradle.kts": ("java", "kotlin", "scala"),
    "*.csproj": ("csharp",),
    "Package.swift": ("swift",),
    "Gemfile": ("ruby",),
    "composer.json": ("php",),
}


def is_test_path(rel_path: str, language: str | None) -> bool:
    """Whether a path is a test file by the usual naming conventions of its language. Conventions
    only: Rust unit tests live inside source files (`#[cfg(test)]`) and cannot be seen here."""
    path = PurePosixPath(rel_path)
    name = path.name
    stem = path.stem
    dirs = set(path.parts[:-1])
    lower = name.lower()
    if language == "python":
        return (
            name.startswith("test_")
            or stem.endswith("_test")
            or name == "conftest.py"
            or bool(dirs & {"tests", "test"})
        )
    if language in ("typescript", "javascript"):
        return ".test." in lower or ".spec." in lower or "__tests__" in dirs
    if language in ("c", "cpp"):
        return (
            stem.endswith("_test")
            or stem.endswith("Test")
            or name.startswith("test_")
            or bool(dirs & {"tests", "test"})
        )
    if language == "rust":
        return "tests" in dirs
    if language == "go":
        return name.endswith("_test.go")
    if language in ("java", "kotlin", "scala"):
        return (
            "src/test/" in "/".join(path.parts[:-1]) + "/"
            or stem.endswith(("Test", "Tests"))
        )
    if language == "csharp":
        in_tests_project = any(d.endswith((".Tests", ".Test")) for d in dirs)
        return stem.endswith(("Test", "Tests")) or in_tests_project
    if language == "swift":
        return stem.endswith(("Test", "Tests")) or "Tests" in dirs
    # ruby, php, shell, sql and anything else: the common conventions
    return (
        name.startswith("test_")
        or stem.endswith(("_test", "_spec", "Test"))
        or bool(dirs & {"tests", "test", "spec", "__tests__"})
    )


@dataclass(frozen=True)
class ProjectFiles:
    paths: list[str]  # posix, relative to the root, sorted
    notes: list[str] = field(default_factory=list)  # files skipped for being unreadable as text
    skipped: list[SkippedFile] = field(default_factory=list)  # source-language files not read


def _git_listing(root: Path) -> list[str] | None:
    """Tracked plus untracked-not-ignored files, or None when `root` is not in a git checkout
    (or git is missing or too slow)."""
    try:
        inside = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=root, capture_output=True, timeout=_GIT_TIMEOUT_SECONDS, check=False,
        )
        if inside.returncode != 0 or inside.stdout.strip() != b"true":
            return None
        listed = subprocess.run(
            ["git", "ls-files", "-z", "-co", "--exclude-standard"],
            cwd=root, capture_output=True, timeout=_GIT_TIMEOUT_SECONDS, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if listed.returncode != 0:
        return None
    out = []
    for raw in listed.stdout.split(b"\0"):
        if raw:
            try:
                out.append(raw.decode("utf-8"))
            except UnicodeDecodeError:
                continue
    return out


def _walk_listing(root: Path) -> list[str]:
    out: list[str] = []
    for current, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        base = Path(current)
        for name in names:
            out.append((base / name).relative_to(root).as_posix())
    return out


def _count_lines_of(path: Path) -> int:
    """Lines in a file, read in blocks (it may be too large to read whole)."""
    total = 0
    last = b""
    try:
        with path.open("rb") as handle:
            while block := handle.read(1 << 20):
                total += block.count(b"\n")
                last = block[-1:]
    except OSError:
        return 0
    return total + (1 if last and last != b"\n" else 0)


def discover_files(root: Path) -> ProjectFiles:
    """The project's readable files. Skips `SKIP_DIRS`, symlinks (a link could point outside the
    root), non-regular files, binaries (a NUL in the first 4 KB), files over 1 MB, and source files
    that are not UTF-8 (reported in `notes`). A source-language file skipped for being binary,
    too large or not UTF-8 is also recorded in `skipped`, so the coverage ledger can say so."""
    root = root.resolve()
    candidates = _git_listing(root)
    if candidates is None:
        candidates = _walk_listing(root)
    cpp_headers = cpp_project(candidates)
    paths: list[str] = []
    notes: list[str] = []
    skipped: list[SkippedFile] = []
    dir_ok: dict[str, bool] = {}
    for rel in sorted(set(candidates)):
        parts = PurePosixPath(rel).parts
        if not parts or ".." in parts or PurePosixPath(rel).is_absolute():
            continue
        if SKIP_DIRS & set(parts[:-1]):
            continue
        parent = "/".join(parts[:-1])
        if parent not in dir_ok:
            real_parent = os.path.realpath(root / parent) if parent else str(root)
            dir_ok[parent] = real_parent == str(root / parent) if parent else True
        if not dir_ok[parent]:
            continue  # a symlinked directory in the path: the file may live outside the root
        full = root / rel
        try:
            info = full.lstat()
        except OSError:
            continue  # tracked but deleted
        if not stat.S_ISREG(info.st_mode):
            continue
        is_source = language_of(rel, cpp_headers=cpp_headers) is not None
        if info.st_size > MAX_FILE_BYTES:
            if is_source:
                skipped.append(SkippedFile(rel, "too-large", _count_lines_of(full)))
            continue
        try:
            with full.open("rb") as handle:
                head = handle.read(_SNIFF_BYTES)
                if b"\0" in head:
                    if is_source:
                        skipped.append(SkippedFile(rel, "binary"))
                    continue
                if is_source:
                    try:
                        (head + handle.read()).decode("utf-8")
                    except UnicodeDecodeError:
                        notes.append(f"{rel}: skipped, not valid UTF-8 text")
                        skipped.append(SkippedFile(rel, "not-utf8"))
                        continue
        except OSError:
            continue
        paths.append(rel)
    return ProjectFiles(paths=paths, notes=notes, skipped=skipped)


def list_project_files(root: Path) -> list[str]:
    return discover_files(root).paths


def count_lines(raw: bytes) -> int:
    if not raw:
        return 0
    return raw.count(b"\n") + (0 if raw.endswith(b"\n") else 1)


def _manifests(rel_paths: list[str]) -> dict[str, list[str]]:
    """language -> manifest paths found at the root or one directory down."""
    found: dict[str, list[str]] = {}
    for rel in rel_paths:
        parts = PurePosixPath(rel).parts
        if len(parts) > 2:
            continue
        name = parts[-1]
        langs = _MANIFESTS.get(name)
        if langs is None and name.endswith(".csproj"):
            langs = _MANIFESTS["*.csproj"]
        if langs is None:
            continue
        for lang in langs:
            found.setdefault(lang, []).append(rel)
    return found


@cache
def decisions_ready(language: str) -> bool:
    """True when the decision engine has an analyzer for `language` and it can run here. An
    analyzer whose optional grammar is not installed is registered but cannot read a file."""
    if language not in decision_languages.known():
        return False
    try:
        decision_languages.get(language).extract("", f"probe.{language}", condition_cap=12)
    except GrammarMissingError:
        return False
    except Exception:  # noqa: BLE001 - only the grammar's presence is being probed
        return True
    return True


def _derivation_note(language: str) -> str:
    if decisions_ready(language):
        support = decision_languages.get(language)
        tracing = (
            "Run-time tracing (MC/DC measurement) exists for it."
            if tracers.get(language) is not None
            else "No run-time tracing (MC/DC measurement) exists for it yet."
        )
        note = (
            f"Derived deterministically: compound decisions and guard shapes (analyzer "
            f"{support.analyzer_id}). {tracing} Not derived: what a decision protects; the model "
            "reads source text for that."
        )
    elif language in decision_languages.known():
        note = (
            f"Outline support: an analyzer for {language} exists but its optional grammar is not "
            f"installed (`pip install 'riskrated[{language}]'`), so the model reads {language} "
            "source text and nothing is derived deterministically."
        )
    else:
        note = (
            f"Outline support: the model reads {language} source text. Nothing is derived "
            f"deterministically: no decision extraction and no MC/DC analysis for {language} yet."
        )
    if language == "rust":
        note += (
            " Inline unit tests (`#[cfg(test)]`) cannot be seen from file names, so only files "
            "under `tests/` count as tests."
        )
    if language in ("c", "cpp"):
        note += (
            " Source is read before the preprocessor runs: macro bodies and `#if` branches are "
            "not expanded (every branch is read as written), and a call to an ALL_CAPS macro with "
            "`&&` or `||` inside is one opaque decision."
        )
        if language == "c":
            note += " `.h` headers are read as C; a C++ header named `.h` cannot be read."
        else:
            note += " `.h` headers are read as C; name C++ headers `.hpp`, `.hh` or `.hxx`."
    return note


def detect(root: Path, rel_paths: list[str]) -> list[LanguageFact]:
    """Per-language file and line counts (test files included), sorted by lines descending then
    name. Reads each source file once under `root`; an unreadable file is not counted."""
    root = root.resolve()
    cpp_headers = cpp_project(rel_paths)
    files: dict[str, int] = {}
    lines: dict[str, int] = {}
    for rel in rel_paths:
        lang = language_of(rel, cpp_headers=cpp_headers)
        if lang is None:
            continue
        try:
            raw = (root / rel).read_bytes()
        except OSError:
            continue
        files[lang] = files.get(lang, 0) + 1
        lines[lang] = lines.get(lang, 0) + count_lines(raw)
    manifests = _manifests(rel_paths)
    facts = []
    for lang in files:
        parts = []
        if lang in manifests:
            parts.append(f"Manifests: {', '.join(sorted(manifests[lang]))}.")
        parts.append(_derivation_note(lang))
        facts.append(
            LanguageFact(
                name=lang,
                files=files[lang],
                lines=lines[lang],
                support=SUPPORT_DECISIONS if decisions_ready(lang) else SUPPORT_OUTLINE,
                notes=" ".join(parts),
            )
        )
    return sorted(facts, key=lambda f: (-f.lines, f.name))
