"""C++ decision analyzer on tree-sitter-cpp. The tree walk is shared with C in `analyzer_cfamily`.

Needs the optional ``cpp`` extra (``tree-sitter`` and ``tree-sitter-cpp``). Without it, any C++ file
in an enabled scan raises ``GrammarMissingError`` (exit 2): a missing grammar never turns into a
skipped file. Suffixes: `.cc .cpp .cxx .hpp .hh .hxx`. `.h` belongs to the C analyzer.
"""

from __future__ import annotations

import importlib
from typing import Any

from riskrated.decisions import analyzer_cfamily as cf
from riskrated.decisions.ir import Decision
from riskrated.decisions.solver import DEFAULT_CONDITION_CAP, EvalModel
from riskrated.errors import GrammarMissingError

LANGUAGE = "cpp"
SEMANTICS = EvalModel.SHORT_CIRCUIT
ANALYZER_ID = "cpp-ts-v1"
GRAMMAR_PACKAGE = "tree-sitter-cpp"
INSTALL_HINT = "pip install 'riskrated[cpp]'  (or: uv sync --extra cpp)"
EXTENSIONS = (".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx")


class ParseFailure(Exception):
    """The source could not be parsed. Callers must fail closed for in-scope files."""


_PARSER: Any = None


def grammar_version() -> str | None:
    """The installed tree-sitter-cpp version, or None when the extra is not installed."""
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
            grammar = importlib.import_module("tree_sitter_cpp")
            _PARSER = ts.Parser(ts.Language(grammar.language()))
        except ImportError as exc:
            raise GrammarMissingError(
                "cannot read C++ files: the optional grammar packages (tree-sitter, "
                f"tree-sitter-cpp) are not installed. Install them with: {INSTALL_HINT}. "
                "C++ files are never skipped silently; to scan other languages only, drop cpp "
                "from --languages or [scan] languages"
            ) from exc
    return _PARSER


_DIALECT = cf.Dialect(
    language=LANGUAGE,
    analyzer_id=ANALYZER_ID,
    package=GRAMMAR_PACKAGE,
    cpp=True,
    parser=lambda: _parser(),  # resolved at call time so the module attribute can be replaced
    grammar_version=grammar_version,
    failure=ParseFailure,
)


def extract(
    source: str, path: str, *, condition_cap: int = DEFAULT_CONDITION_CAP
) -> list[Decision]:
    """Analyzer plugin entry point: ``extract(source, path) -> list[Decision]``.

    Raises `ParseFailure` for source that cannot be parsed *or analyzed* and
    `GrammarMissingError` when the ``cpp`` extra is not installed."""
    return cf.extract_with(_DIALECT, source, path, condition_cap)
