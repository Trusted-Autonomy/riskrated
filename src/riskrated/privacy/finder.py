"""Personal-data candidate finder: a deterministic listing of code that LOOKS like it holds personal
data, for a person to classify. See docs/how-it-finds-personal-data.md.

It reads names (identifiers, columns, keys) and matches their words against a small table
(`candidates.yaml`). It never reads or judges data values, it cannot see personal data inside JSON
blobs, free text or names built at run time, and it makes no statement that code is free of
personal data. Zero candidates means zero names matched, nothing more.

Python is read with `ast`; SQL and migration files, TypeScript/JavaScript, Rust, C, C++, Go, Java,
C# and JSON are read with conservative line patterns (`finder_rules`). Nothing is executed or
imported, and there is no network.
"""

from __future__ import annotations

import ast
import os
import re
import warnings
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from .. import pathglob
from .finder_lex import Scanned, scan
from .finder_names import (
    CATEGORIES,
    FinderError,
    NameTable,
    default_name_table,
    load_name_table,
)
from .finder_rules import Hit, log_hits, pattern_hits, sql_hits

__all__ = [
    "CATEGORIES", "KINDS", "LIMITS", "Candidate", "CandidateReport", "FinderError", "NameTable",
    "find_candidates", "load_name_table",
]

KINDS: tuple[str, ...] = ("field", "column", "key", "log-call")
CONTEXT_MAX = 160
MAX_FILE_BYTES = 1024 * 1024

SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules", "target", "dist", "build",
    "vendor", "vendored", "third_party", "site-packages", "bower_components", ".next",
    "__pycache__", ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".hypothesis",
    ".riskrated",
})
SKIP_FILES = frozenset({"package-lock.json", "npm-shrinkwrap.json"})

LANG_BY_EXTENSION: dict[str, str] = {
    ".py": "python", ".pyi": "python", ".sql": "sql",
    ".ts": "js", ".tsx": "js", ".mts": "js", ".cts": "js",
    ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
    ".rs": "rust", ".c": "c",
    ".h": "cpp", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
    ".hxx": "cpp", ".go": "go", ".java": "java", ".cs": "csharp", ".json": "json",
}

LIMITS: tuple[str, ...] = (
    "Candidates only: each line is a name that matched a name rule. A person classifies it. A "
    "candidate is not a finding and not a statement that personal data exists there.",
    "Names, not values: the scan reads identifier, column and key names. It never examines data "
    "values and cannot see personal data inside JSON blobs, free text, or names built at run time.",
    "Read: Python (syntax tree), SQL, TypeScript, JavaScript, Rust, C, C++, Go, Java, C# and JSON "
    "(line patterns, conservative). Other file types are not read.",
    "The name rules are a short list (candidates.yaml). Personal data held under a name that is "
    "not on the list is not listed. Zero candidates means zero were listed under these name "
    "rules, not that none exist.",
)


@dataclass(frozen=True)
class Candidate:
    path: str      # posix, relative to the scanned root
    line: int      # 1-based
    name: str      # the identifier, column or key that matched, as written
    kind: str      # one of KINDS
    category: str  # one of CATEGORIES (neutral labels)
    context: str   # the source line, comments dropped, string literals of 6+ chars as <value>


@dataclass(frozen=True)
class CandidateReport:
    candidates: tuple[Candidate, ...]
    files_scanned: int
    files_skipped: int
    limits: tuple[str, ...]


# ---- Python (syntax tree) ----

_LOG_METHODS = frozenset({
    "debug", "info", "warning", "warn", "error", "exception", "critical", "fatal", "log",
    "trace", "success",
})
_KEY_TEXT = re.compile(r"[A-Za-z_][\w\-. ]{0,63}")
_COLUMN_CALLS = frozenset({"Column", "mapped_column"})


class _PythonHits(ast.NodeVisitor):
    def __init__(self, table: NameTable) -> None:
        self.table = table
        self.hits: list[Hit] = []

    def _add(self, name: str, line: int, kind: str) -> None:
        if self.table.match(name):
            self.hits.append((line, name, kind))

    def _target(self, node: ast.expr) -> None:
        if isinstance(node, ast.Name):
            self._add(node.id, node.lineno, "field")
        elif isinstance(node, ast.Attribute):
            self._add(node.attr, node.lineno, "field")
        elif isinstance(node, (ast.Tuple, ast.List)):
            for element in node.elts:
                self._target(element)
        elif isinstance(node, ast.Starred):
            self._target(node.value)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._target(target)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._target(node.target)
        self.generic_visit(node)

    def visit_arg(self, node: ast.arg) -> None:
        self._add(node.arg, node.lineno, "field")
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        for key in node.keys:
            self._key(key)
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        self._key(node.slice)
        self.generic_visit(node)

    def visit_keyword(self, node: ast.keyword) -> None:
        if node.arg is not None:
            self._add(node.arg, node.lineno, "key")
        self.generic_visit(node)

    def _key(self, node: ast.expr | None) -> None:
        if (
            isinstance(node, ast.Constant) and isinstance(node.value, str)
            and _KEY_TEXT.fullmatch(node.value)
        ):
            self._add(node.value, node.lineno, "key")

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        callee = func.id if isinstance(func, ast.Name) else (
            func.attr if isinstance(func, ast.Attribute) else ""
        )
        if callee in _COLUMN_CALLS and node.args:
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                self._add(first.value, first.lineno, "column")
        if self._is_log_call(func):
            self._log_arguments(node)
        self.generic_visit(node)

    @staticmethod
    def _is_log_call(func: ast.expr) -> bool:
        if isinstance(func, ast.Name):
            return func.id == "print"
        return (
            isinstance(func, ast.Attribute) and func.attr in _LOG_METHODS
            and "log" in ast.unparse(func.value).lower()
        )

    def _log_arguments(self, node: ast.Call) -> None:
        roots: list[ast.AST] = [*node.args, *(k.value for k in node.keywords)]
        for root in roots:
            for sub in ast.walk(root):
                if isinstance(sub, ast.Name):
                    self._add(sub.id, sub.lineno, "log-call")
                elif isinstance(sub, ast.Attribute):
                    self._add(sub.attr, sub.lineno, "log-call")
        for keyword in node.keywords:
            if keyword.arg is not None:
                self._add(keyword.arg, keyword.lineno, "log-call")


def _python_hits(text: str, table: NameTable) -> list[Hit] | None:
    """Hits, or None when the file does not parse."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    visitor = _PythonHits(table)
    visitor.visit(tree)
    return visitor.hits


# ---- walking ----


def _check_globs(globs: Sequence[str], what: str) -> None:
    for pattern in globs:
        problem = pathglob.validate(pattern)
        if problem is not None or not pattern.strip():
            raise FinderError(f"invalid {what} glob {pattern!r}: {problem or 'empty'}")


def _walk(root: Path) -> Iterator[tuple[str, str]]:
    """(relative posix path, language) of every file of a read language, in sorted order."""
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        here = Path(current)
        for name in sorted(files):
            lang = LANG_BY_EXTENSION.get(os.path.splitext(name)[1].lower())
            if lang is None or name in SKIP_FILES or name.endswith((".min.js", ".min.mjs")):
                continue
            yield (here / name).relative_to(root).as_posix(), lang


def _read(full: Path) -> str | None:
    """File text, or None for a symlink, an over-size file, binary or non-UTF-8 content."""
    try:
        if full.is_symlink() or full.stat().st_size > MAX_FILE_BYTES:
            return None
        raw = full.read_bytes()
        if b"\x00" in raw:
            return None
        return raw.decode("utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return None


def _finish(path: str, hits: list[Hit], scanned: Scanned, table: NameTable) -> list[Candidate]:
    logged = {(line, name) for line, name, kind in hits if kind == "log-call"}
    out: list[Candidate] = []
    for line, name, kind in sorted(set(hits)):
        if kind != "log-call" and (line, name) in logged:
            continue
        match = table.match(name)
        assert match is not None
        context = scanned.display(line, name)
        if len(context) > CONTEXT_MAX:
            context = context[:CONTEXT_MAX - 3] + "..."
        out.append(Candidate(path, line, name, kind, match.category, context))
    return out


def find_candidates(
    root: Path, *, include: Sequence[str] = (), exclude: Sequence[str] = (),
    name_table: NameTable | None = None,
) -> CandidateReport:
    """List candidate personal-data names under `root`.

    `include` and `exclude` are posix globs relative to `root` (`pathglob` syntax: `**`, `*`, `?`);
    no `include` means the whole tree. Directories such as `.git`, `node_modules`, `.venv`,
    `target`, `dist`, `build` and vendored code are never entered. Raises FinderError for a root
    that is not a directory or a malformed glob. Output is sorted by (path, line, name, kind).
    """
    if not root.is_dir():
        raise FinderError(f"root is not a directory: {root}")
    _check_globs(include, "include")
    _check_globs(exclude, "exclude")
    table = name_table if name_table is not None else default_name_table()

    candidates: list[Candidate] = []
    scanned_files = skipped = 0
    unparsed: list[str] = []
    for rel, lang in _walk(root):
        if include and not pathglob.matches_any(rel, tuple(include)):
            continue
        if exclude and pathglob.matches_any(rel, tuple(exclude)):
            continue
        text = _read(root / rel)
        if text is None:
            skipped += 1
            continue
        lexed = scan(text, lang)
        if lang == "python":
            hits = _python_hits(text, table)
            if hits is None:
                skipped += 1
                unparsed.append(rel)
                continue
            scanned_files += 1
        else:
            scanned_files += 1
            hits = sql_hits(lexed, table) if lang == "sql" else pattern_hits(lexed, lang, table)
            hits += log_hits(lexed, lang, table)
        candidates.extend(_finish(rel, hits, lexed, table))

    candidates.sort(key=lambda c: (c.path, c.line, c.name, c.kind))
    limits = list(LIMITS)
    if skipped:
        limits.append(
            f"Files of a read type that were not scanned: {skipped} (binary, over 1 MiB, not "
            "UTF-8, a symbolic link, or Python that does not parse)."
        )
    if unparsed:
        shown = ", ".join(unparsed[:5])
        more = f" and {len(unparsed) - 5} more" if len(unparsed) > 5 else ""
        limits.append(f"Python that did not parse: {shown}{more}.")
    return CandidateReport(tuple(candidates), scanned_files, skipped, tuple(limits))
