"""Which files exist, what language or format each is, and how a rule gets them parsed.

Everything here is deterministic and read-only: a file is opened as UTF-8 text, never executed,
never imported. A file that is too large, not UTF-8, a symlink, or does not parse is *not read*
(and is reported as such), never guessed at.
"""

from __future__ import annotations

import ast
import posixpath
from dataclasses import dataclass, field
from pathlib import Path

from . import config as cfg
from .lex import Lexed, lex_js

# Languages the kit can read for source and test rules (an AST or a lexer exists for each).
SOURCE_LANGUAGES: tuple[str, ...] = ("python", "javascript", "typescript")
# Languages recognised by extension but not readable yet: reported as present and unread.
UNREAD_LANGUAGES: tuple[str, ...] = ("go", "java", "kotlin", "rust", "c", "cpp")
# Config and document formats a config rule can read.
CONFIG_LANGUAGES: tuple[str, ...] = (
    "yaml",
    "toml",
    "json",
    "ini",
    "dotenv",
    "dockerfile",
    "docs",
    "requirements-txt",
    "pyproject",
    "package-json",
    "tsconfig",
    "ci-yaml",
    "github-workflow",
    "gitlab-ci",
    "dependabot-config",
    "renovate-config",
    "ruff-config",
    "bandit-config",
    "eslint-config",
    "semgrep-config",
    "mypy-config",
    "cmake",
    "makefile",
    "meson",
    "toolchain-pin",
)

MAX_FILE_BYTES = 1_000_000
MAX_SCRIPT_BYTES = 200_000  # a shell script a CI command calls (read as text, never run)
MAX_TOTAL_BYTES = 64_000_000

_SOURCE_EXT = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
}
_CI_FILES = (
    ".gitlab-ci.yml",
    ".circleci/config.yml",
    "azure-pipelines.yml",
    "bitbucket-pipelines.yml",
    ".travis.yml",
)
_TEST_DIRS = {"tests", "test", "__tests__", "spec", "specs"}
_EXAMPLE_SUFFIXES = (".example", ".sample", ".dist", ".template", ".default")
_PIN_FILES = {
    ".python-version",
    ".nvmrc",
    ".node-version",
    ".tool-versions",
    ".ruby-version",
    "rust-toolchain",
    "rust-toolchain.toml",
    ".sdkmanrc",
    ".terraform-version",
}
# presence only: never opened, whatever their size or syntax
_PRESENCE_ONLY = {"toolchain-pin"}


@dataclass(frozen=True)
class FileClass:
    tags: frozenset[str]
    is_test: bool = False

    @property
    def source_language(self) -> str | None:
        for tag in self.tags:
            if tag in SOURCE_LANGUAGES or tag in UNREAD_LANGUAGES:
                return tag
        return None


_EMPTY = FileClass(frozenset())


def is_test_path(rel: str) -> bool:
    parts = rel.lower().split("/")
    name = parts[-1]
    if any(p in _TEST_DIRS for p in parts[:-1]):
        return True
    stem = name.rsplit(".", 1)[0]
    return (
        name == "conftest.py"
        or stem.startswith("test_")
        or stem.endswith(("_test", ".test", ".spec", "_spec"))
    )


def classify(rel: str) -> FileClass:
    """Tags for a repository-relative POSIX path, from its name and place only (nothing opened)."""
    name = posixpath.basename(rel)
    lower = name.lower()
    tags: set[str] = set()
    base = lower
    for suffix in _EXAMPLE_SUFFIXES:
        if base.endswith(suffix) and len(base) > len(suffix):
            base = base[: -len(suffix)]
            break
    ext = posixpath.splitext(base)[1]

    if ext in _SOURCE_EXT:
        tags.add(_SOURCE_EXT[ext])
        if base.startswith("eslint.config."):
            tags.add("eslint-config")
        return FileClass(frozenset(tags), is_test_path(rel))
    if base in _PIN_FILES:
        return FileClass(frozenset({"toolchain-pin"}))
    if (
        base == "dockerfile"
        or base.startswith("dockerfile.")
        or ext == ".dockerfile"
        or (base == "containerfile")
    ):
        tags.add("dockerfile")
    if base == ".env" or base.startswith(".env.") or ext == ".env":
        tags.add("dotenv")
    if base in ("cmakelists.txt",) or ext == ".cmake":
        tags.add("cmake")
    if base in ("makefile", "gnumakefile") or ext == ".mk":
        tags.add("makefile")
    if base == "meson.build":
        tags.add("meson")
    if ext == ".txt" and (
        base.startswith(("requirements", "constraints")) or ("requirements/" in rel.lower())
    ):
        tags.add("requirements-txt")
    elif "cmake" not in tags and (
        ext in (".md", ".markdown", ".rst", ".txt") or base in ("readme", "security")
    ):
        tags.add("docs")
    if ext in (".yml", ".yaml"):
        tags.add("yaml")
        if rel.startswith(".github/workflows/"):
            tags.update(("ci-yaml", "github-workflow"))
        elif rel == ".gitlab-ci.yml":
            tags.update(("ci-yaml", "gitlab-ci"))
        elif rel in _CI_FILES or rel.startswith(".buildkite/"):
            tags.add("ci-yaml")
        if rel in (".github/dependabot.yml", ".github/dependabot.yaml"):
            tags.add("dependabot-config")
        if base in (".eslintrc.yml", ".eslintrc.yaml"):
            tags.add("eslint-config")
        if base in (".semgrep.yml", ".semgrep.yaml", "semgrep.yml", "semgrep.yaml") or (
            rel.startswith(".semgrep/")
        ):
            tags.add("semgrep-config")
        if base in ("bandit.yaml", "bandit.yml", ".bandit.yaml", ".bandit.yml"):
            tags.add("bandit-config")
    elif ext == ".toml":
        tags.add("toml")
        if base == "pyproject.toml":
            tags.add("pyproject")
        if base in ("ruff.toml", ".ruff.toml"):
            tags.add("ruff-config")
    elif ext == ".json":
        tags.add("json")
        if base == "package.json":
            tags.add("package-json")
        if base == "tsconfig.json" or (base.startswith("tsconfig.") and base.endswith(".json")):
            tags.add("tsconfig")
        if base in ("renovate.json", ".renovaterc.json") or rel in (
            ".github/renovate.json",
            ".gitlab/renovate.json",
        ):
            tags.add("renovate-config")
        if base == ".eslintrc.json":
            tags.add("eslint-config")
    elif base == ".renovaterc":
        tags.update(("json", "renovate-config"))
    elif base == ".eslintrc":
        tags.update(("json", "eslint-config"))
    elif ext == ".json5" and base.startswith(("renovate", ".renovate")):
        tags.add("renovate-config")
    elif base == ".bandit":
        tags.update(("ini", "bandit-config"))
    elif ext in (".ini", ".cfg") or base in (".flake8", ".mypy.ini"):
        tags.add("ini")
        if base in ("mypy.ini", ".mypy.ini", "setup.cfg"):
            tags.add("mypy-config")
    return FileClass(frozenset(tags)) if tags else _EMPTY


@dataclass
class SourceFile:
    """One parsed file. Only the form for its tags is set; the rest stay empty."""

    path: str
    tags: frozenset[str]
    is_test: bool
    text: str
    tree: ast.Module | None = None
    lexed: Lexed | None = None
    config: cfg.Config | None = None
    instructions: tuple[cfg.Instruction, ...] = ()
    code: str = ""  # text with `#` comments removed (makefile, cmake, meson, requirements)
    cacheable: bool = field(default=True, repr=False)

    @property
    def language(self) -> str | None:
        for tag in sorted(self.tags):
            if tag in SOURCE_LANGUAGES:
                return tag
        return None

    @property
    def directory(self) -> str:
        return posixpath.dirname(self.path)


class Unreadable(Exception):  # noqa: N818 - carries a reason, not an error to raise upward
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _read_text(path: Path, limit: int = MAX_FILE_BYTES) -> str:
    try:
        if path.is_symlink():
            raise Unreadable("symlink")
        size = path.stat().st_size
        if size > limit:
            raise Unreadable(f"larger than {limit // 1000} KB")
        return path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Unreadable("not UTF-8 text") from exc
    except OSError as exc:
        raise Unreadable("cannot be opened") from exc


def parse_file(root: Path, rel: str, klass: FileClass) -> SourceFile:
    """Open and parse `rel`. Raises `Unreadable` with a short reason (no path, no message)."""
    tags = klass.tags
    if tags & _PRESENCE_ONLY or (tags == {"renovate-config"} and rel.endswith(".json5")):
        return SourceFile(rel, tags, klass.is_test, "")
    path = root / rel
    text = _read_text(path)
    sf = SourceFile(rel, tags, klass.is_test, text)
    if "\x00" in text:
        raise Unreadable("contains a NUL byte")
    try:
        if "python" in tags:
            sf.tree = ast.parse(text, filename=rel)
            sf.cacheable = False
        elif tags & {"javascript", "typescript"}:
            sf.lexed = lex_js(text)
            sf.cacheable = False
        elif tags & {"yaml", "toml", "json", "dotenv", "ini"}:
            kind = next(t for t in ("yaml", "toml", "json", "dotenv", "ini") if t in tags)
            sf.config = cfg.parse_config(kind, text, jsonc="tsconfig" in tags)
        elif "dockerfile" in tags:
            sf.instructions = cfg.parse_dockerfile(text)
        elif tags & {"cmake", "makefile", "meson", "requirements-txt"}:
            sf.code = cfg.strip_hash_comments(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError, cfg.ConfigError) as exc:
        raise Unreadable(f"does not parse ({type(exc).__name__})") from exc
    return sf


class FileStore:
    """Parsed config and document files, cached for the life of one project's facts.

    Source files are not cached: a syntax tree is large and each source rule parses what it needs.
    """

    def __init__(self, root: Path) -> None:
        self.root = root
        self._cache: dict[str, SourceFile | Unreadable] = {}
        self._scripts: dict[str, str | Unreadable] = {}

    def script(self, rel: str) -> str:
        """The text of a script a CI command calls. Raises `Unreadable` for a file that is a
        symlink, resolves outside the project, is too large (`MAX_SCRIPT_BYTES`) or is not text."""
        hit = self._scripts.get(rel)
        if isinstance(hit, Unreadable):
            raise hit
        if hit is not None:
            return hit
        try:
            path = self.root / rel
            if not path.resolve().is_relative_to(self.root.resolve()):
                raise Unreadable("outside the project")
            text = _read_text(path, MAX_SCRIPT_BYTES)
            if "\x00" in text:
                raise Unreadable("contains a NUL byte")
        except (Unreadable, OSError) as exc:
            failed = exc if isinstance(exc, Unreadable) else Unreadable("cannot be opened")
            self._scripts[rel] = failed
            raise failed from None
        self._scripts[rel] = text
        return text

    def open(self, rel: str, klass: FileClass) -> SourceFile:
        hit = self._cache.get(rel)
        if isinstance(hit, Unreadable):
            raise hit
        if hit is not None:
            return hit
        try:
            sf = parse_file(self.root, rel, klass)
        except Unreadable as exc:
            self._cache[rel] = exc
            raise
        if sf.cacheable:
            self._cache[rel] = sf
        return sf


def under(rel: str, directory: str) -> bool:
    """True when `rel` is `directory` itself or below it (`directory` "" is the root)."""
    return directory == "" or rel == directory or rel.startswith(directory + "/")


def ancestors(directory: str) -> list[str]:
    """`a/b` -> ["a/b", "a", ""]."""
    out = [directory]
    while directory:
        directory = posixpath.dirname(directory)
        out.append(directory)
    return out
