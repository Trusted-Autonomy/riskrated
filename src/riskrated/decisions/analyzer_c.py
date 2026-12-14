"""C decision analyzer on tree-sitter-c. The tree walk is shared with C++ in `analyzer_cfamily`.

Needs the optional ``c`` extra (``tree-sitter`` and ``tree-sitter-c``). Without it, any C file in an
enabled scan raises ``GrammarMissingError`` (exit 2): a missing grammar never turns into a skipped
file. `.c` and `.h` are read as C; a `.h` header that is really C++ is a per-file parse failure (see
docs/languages.md, "C and C++").
"""

from __future__ import annotations

import importlib
from typing import Any

from riskrated.decisions import analyzer_cfamily as cf
from riskrated.decisions.ir import Decision
from riskrated.decisions.solver import DEFAULT_CONDITION_CAP, EvalModel
from riskrated.errors import GrammarMissingError

LANGUAGE = "c"
SEMANTICS = EvalModel.SHORT_CIRCUIT
ANALYZER_ID = "c-ts-v1"
GRAMMAR_PACKAGE = "tree-sitter-c"
INSTALL_HINT = "pip install 'riskrated[c]'  (or: uv sync --extra c)"
EXTENSIONS = (".c", ".h")


class ParseFailure(Exception):
    """The source could not be parsed. Callers must fail closed for in-scope files."""


_PARSER: Any = None


def grammar_version() -> str | None:
    """The installed tree-sitter-c version, or None when the extra is not installed."""
    from importlib import metadata

    try:
        return metadata.version(GRAMMAR_PACKAGE)
    except metadata.PackageNotFoundError:
        return None


def _parser() -> Any:
    global _PARSER
    if _PARSER is None:
        try:
            ts = importlib.import_module("tree_sitter")
            grammar = importlib.import_module("tree_sitter_c")
            _PARSER = ts.Parser(ts.Language(grammar.language()))
        except ImportError as exc:
            raise GrammarMissingError(
                "cannot read C files: the optional grammar packages (tree-sitter, "
                f"tree-sitter-c) are not installed. Install them with: {INSTALL_HINT}. "
                "C files are never skipped silently; to scan other languages only, drop c from "
                "--languages or [scan] languages"
            ) from exc
    return _PARSER


_DIALECT = cf.Dialect(
    language=LANGUAGE,
    analyzer_id=ANALYZER_ID,
    package=GRAMMAR_PACKAGE,
    cpp=False,
    parser=lambda: _parser(),  # resolved at call time so the module attribute can be replaced
    grammar_version=grammar_version,
    failure=ParseFailure,
    blank_cpp_guards=True,
    header_hint=(
        "A .h file is read as C; if this header is C++, the C grammar cannot read it (name C++ "
        "headers .hpp, .hh or .hxx and enable the cpp language)."
    ),
)


def extract(
    source: str, path: str, *, condition_cap: int = DEFAULT_CONDITION_CAP
) -> list[Decision]:
    """Analyzer plugin entry point: ``extract(source, path) -> list[Decision]``.

    Raises `ParseFailure` for source that cannot be parsed *or analyzed* and
    `GrammarMissingError` when the ``c`` extra is not installed."""
    return cf.extract_with(_DIALECT, source, path, condition_cap)
