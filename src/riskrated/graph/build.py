"""Read a project's source files and build the code graph (`rr graph build`).

Files come from the same folder policy as `rr scan` (`docs/folders.md`): skipped folders, `[scan]
include` and `exclude`. A file that does not parse is listed in the graph's `parse_failures` and
the rest is built; a language whose grammar is missing is an error, never a silent skip.
"""

from __future__ import annotations

import hashlib
import tomllib
from collections.abc import Collection, Iterable, Mapping
from pathlib import Path

from ..skipdirs import FolderPolicy
from . import python_facts, typescript_facts
from .facts import FileFacts
from .model import CodeGraph, GraphError
from .resolve import Resolver, Settings

LANGUAGES = ("python", "typescript")
_PY_SUFFIXES = (".py",)


def language_of(path: str) -> str | None:
    """`python` or `typescript` (which also covers the JavaScript suffixes), else None."""
    lower = path.lower()
    if lower.endswith(_PY_SUFFIXES):
        return "python"
    if lower.endswith(typescript_facts.SUFFIXES) and not lower.endswith(".d.ts"):
        return "typescript"
    return None


def console_scripts(root: Path) -> tuple[tuple[str, str], ...]:
    """(module, function) pairs of `[project.scripts]` and `[project.gui-scripts]`."""
    path = root / "pyproject.toml"
    if not path.is_file():
        return ()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise GraphError(f"{path}: cannot read: {exc}") from exc
    project = data.get("project", {})
    out: list[tuple[str, str]] = []
    for table in ("scripts", "gui-scripts"):
        entries = project.get(table, {}) if isinstance(project, dict) else {}
        for target in entries.values() if isinstance(entries, dict) else ():
            if isinstance(target, str) and ":" in target:
                module, _, func = target.partition(":")
                out.append((module.strip(), func.split("[")[0].strip()))
    return tuple(sorted(set(out)))


def graph_from_sources(
    sources: Mapping[str, str],
    settings: Settings | None = None,
    languages: Collection[str] = LANGUAGES,
) -> CodeGraph:
    """Build a graph from `{relative path: source text}`; used by the CLI and by tests."""
    files: dict[str, FileFacts] = {}
    hashes: dict[str, str] = {}
    failures: list[dict[str, str]] = []
    for path in sorted(sources):
        language = language_of(path)
        if language is None or language not in languages:
            continue
        text = sources[path]
        hashes[path] = hashlib.sha256(text.encode("utf-8")).hexdigest()
        try:
            if language == "python":
                files[path] = python_facts.extract(text, path)
            else:
                files[path] = typescript_facts.extract(text, path)
        except (SyntaxError, ValueError, RecursionError) as exc:
            failures.append({"path": path, "reason": f"{type(exc).__name__}: {exc}"[:200]})
    graph = Resolver(files, settings or Settings()).build()
    graph.files = hashes
    graph.parse_failures = failures
    graph.stats["languages"] = sorted({f.language for f in files.values()})
    graph.stats["parse_failures"] = len(failures)
    return graph


def read_sources(
    root: Path, policy: FolderPolicy, languages: Iterable[str]
) -> dict[str, str]:
    wanted = set(languages)
    out: dict[str, str] = {}
    has_typescript = False
    for file in policy.walk():
        rel = file.relative_to(root.resolve()).as_posix()
        language = language_of(rel)
        if language is None or language not in wanted:
            continue
        try:
            out[rel] = file.read_bytes().decode("utf-8", errors="replace")
        except OSError as exc:
            raise GraphError(f"cannot read {rel}: {exc}") from exc
        if language == "typescript":
            has_typescript = True
    if has_typescript:
        typescript_facts._parser("typescript")  # raises GrammarMissingError with the hint
    return out


def build_graph(
    root: Path,
    policy: FolderPolicy,
    settings: Settings,
    languages: Collection[str] = LANGUAGES,
) -> CodeGraph:
    sources = read_sources(root, policy, languages)
    return graph_from_sources(
        sources,
        Settings(settings.route_globs, settings.route_exclude, console_scripts(root)),
        languages,
    )
