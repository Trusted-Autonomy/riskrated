"""Source file suffix to language name: the one table the draft and the decision scan share.

Plain code, no model. `.h` is `c` unless the project holds C++ sources.
"""

from __future__ import annotations

from pathlib import PurePosixPath

LANGUAGES: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".c": "c",
    ".h": "c",  # ambiguous: see `language_of`
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
    ".rs": "rust",
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".cs": "csharp",
    ".erl": "erlang",
    ".hrl": "erlang",
    ".swift": "swift",
    ".rb": "ruby",
    ".php": "php",
    ".scala": "scala",
    ".sh": "shell",
    ".bash": "shell",
    ".sql": "sql",
}

# A project holding any of these treats its `.h` headers as C++.
_CPP_MARKERS = frozenset({".cpp", ".cc", ".cxx", ".hpp"})


def cpp_project(rel_paths: list[str]) -> bool:
    """True when the project holds C++ sources, so its `.h` headers are C++."""
    return any(PurePosixPath(p).suffix in _CPP_MARKERS for p in rel_paths)


def language_of(rel_path: str, *, cpp_headers: bool = False) -> str | None:
    """The language of a file by extension, or None when it is not source. `.h` is `c` unless the
    caller says the project is C++ (`cpp_headers`, from `cpp_project`)."""
    suffix = PurePosixPath(rel_path).suffix
    name = LANGUAGES.get(suffix)
    if name == "c" and suffix == ".h" and cpp_headers:
        return "cpp"
    return name
