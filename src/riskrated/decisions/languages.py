"""Language registry: which source languages the decision engine can read, and how.

Every caller that used to call the Python analyzer directly (scan, lockfile, drift, impact, the
decision map, the tracer) asks this registry for the analyzer that owns a file's suffix. Adding
a language is one module with an `extract` function plus one `register` call at the bottom of
this file; see docs/languages.md for the checklist.

Source files in a language that is registered but not *enabled* for a run are never analyzed,
silently or otherwise. Enabling is explicit: `--languages` or `[scan] languages` in the config.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath

from riskrated.decisions import (
    analyzer_c,
    analyzer_cpp,
    analyzer_go,
    analyzer_java,
    analyzer_kotlin,
    analyzer_python,
    analyzer_rust,
    analyzer_typescript,
)
from riskrated.decisions.ir import Decision
from riskrated.decisions.solver import EvalModel
from riskrated.errors import ConfigError

DEFAULT_LANGUAGES: tuple[str, ...] = ("python",)

Extract = Callable[..., list[Decision]]


@dataclass(frozen=True, slots=True)
class LanguageSupport:
    """Everything the engine needs to know about one language."""

    language: str
    extensions: tuple[str, ...]  # lower-case, with the leading dot
    analyzer_id: str
    semantics: EvalModel
    extract: Extract  # extract(source, path, *, condition_cap) -> list[Decision]
    parse_failure: type[Exception]
    grammar: str | None  # grammar provenance for the lock, None when no grammar is involved
    # Tracing is not a field: a language is traceable when `riskrated.tracing.tracers` has a tracer
    # for it (a module in `riskrated/tracing/langs/`), so adding one never edits this file.
    separator: str = "."  # joins nested names in decision ids (``Class.method``, ``Type::name``)
    # scope_note(path) -> why an in-extension file is deliberately not analyzed, else None
    scope_note: Callable[[str], str | None] | None = None


_REGISTRY: dict[str, LanguageSupport] = {}


def register(support: LanguageSupport) -> None:
    """Add a language. Names and extensions are unique; a clash is a programming error."""
    if support.language in _REGISTRY:
        raise ValueError(f"language {support.language!r} is already registered")
    for ext in support.extensions:
        if not ext.startswith(".") or ext != ext.lower():
            raise ValueError(f"extension {ext!r} must be lower-case and start with a dot")
        for other in _REGISTRY.values():
            if ext in other.extensions:
                raise ValueError(
                    f"extension {ext!r} is already owned by language {other.language!r}"
                )
    _REGISTRY[support.language] = support


def unregister(language: str) -> None:
    """Remove a language (used by tests that register a fake one)."""
    _REGISTRY.pop(language, None)


def known() -> list[str]:
    return sorted(_REGISTRY)


def get(language: str) -> LanguageSupport:
    try:
        return _REGISTRY[language]
    except KeyError:
        raise ConfigError(
            f"unknown language {language!r} (known: {', '.join(known())}); "
            "fix the --languages value or the [scan] languages key"
        ) from None


def get_by_path(path: str) -> LanguageSupport | None:
    """The registered language that owns this file's suffix, enabled or not."""
    suffix = PurePosixPath(path.replace("\\", "/")).suffix.lower()
    if not suffix:
        return None
    for support in _REGISTRY.values():
        if suffix in support.extensions:
            return support
    return None


def enabled(names: Iterable[str] | None = None) -> list[LanguageSupport]:
    """Resolve names to supports, sorted by language name. None means the default set."""
    chosen = DEFAULT_LANGUAGES if names is None else tuple(names)
    if not chosen:
        raise ConfigError(
            "no languages enabled; pass at least one language to --languages or "
            "[scan] languages (for example python)"
        )
    seen: dict[str, LanguageSupport] = {}
    for name in chosen:
        seen[name] = get(name)
    return [seen[n] for n in sorted(seen)]


def parse_language_list(raw: str) -> list[str]:
    """Parse a `--languages python,rust` value strictly (no empty items, no unknown names)."""
    items = [part.strip() for part in raw.split(",")]
    if not items or any(not item for item in items):
        raise ConfigError(
            f"--languages {raw!r} has an empty item; give a comma-separated list such as "
            "python,rust"
        )
    for item in items:
        get(item)
    return items


def dir_globs(prefix: str, supports: Sequence[LanguageSupport]) -> list[str]:
    """Scope globs that cover every file of the enabled languages under ``prefix`` ("." or "" is
    the scan root). Python only gives the one glob it always did: ``**/*.py``."""
    base = "**/" if prefix in ("", ".") else f"{prefix.rstrip('/')}/**/"
    return sorted({f"{base}*{ext}" for s in supports for ext in s.extensions})


def names_of(supports: Sequence[LanguageSupport]) -> list[str]:
    return [s.language for s in supports]


def analyzers_of(supports: Sequence[LanguageSupport]) -> dict[str, str]:
    return {s.language: s.analyzer_id for s in supports}


def grammars_of(supports: Sequence[LanguageSupport]) -> dict[str, str]:
    return {s.language: s.grammar for s in supports if s.grammar}


register(
    LanguageSupport(
        language=analyzer_python.LANGUAGE,
        extensions=(".py",),
        analyzer_id=analyzer_python.ANALYZER_ID,
        semantics=analyzer_python.SEMANTICS,
        extract=analyzer_python.extract,
        parse_failure=analyzer_python.ParseFailure,
        grammar=None,
    )
)


_RUST_GRAMMAR_VERSION = analyzer_rust.grammar_version()

register(
    LanguageSupport(
        language=analyzer_rust.LANGUAGE,
        extensions=(".rs",),
        analyzer_id=analyzer_rust.ANALYZER_ID,
        semantics=analyzer_rust.SEMANTICS,
        extract=analyzer_rust.extract,
        parse_failure=analyzer_rust.ParseFailure,
        grammar=(
            f"{analyzer_rust.GRAMMAR_PACKAGE} {_RUST_GRAMMAR_VERSION}"
            if _RUST_GRAMMAR_VERSION
            else None
        ),
        separator="::",
    )
)


_TS_GRAMMAR_VERSION = analyzer_typescript.grammar_version()

register(
    LanguageSupport(
        language=analyzer_typescript.LANGUAGE,
        extensions=analyzer_typescript.EXTENSIONS,
        analyzer_id=analyzer_typescript.ANALYZER_ID,
        semantics=analyzer_typescript.SEMANTICS,
        extract=analyzer_typescript.extract,
        parse_failure=analyzer_typescript.ParseFailure,
        grammar=(
            f"{analyzer_typescript.GRAMMAR_PACKAGE} {_TS_GRAMMAR_VERSION}"
            if _TS_GRAMMAR_VERSION
            else None
        ),
        scope_note=analyzer_typescript.skip_note,
    )
)


_C_GRAMMAR_VERSION = analyzer_c.grammar_version()

register(
    LanguageSupport(
        language=analyzer_c.LANGUAGE,
        extensions=analyzer_c.EXTENSIONS,
        analyzer_id=analyzer_c.ANALYZER_ID,
        semantics=analyzer_c.SEMANTICS,
        extract=analyzer_c.extract,
        parse_failure=analyzer_c.ParseFailure,
        grammar=(
            f"{analyzer_c.GRAMMAR_PACKAGE} {_C_GRAMMAR_VERSION}" if _C_GRAMMAR_VERSION else None
        ),
    )
)


_JAVA_GRAMMAR_VERSION = analyzer_java.grammar_version()

register(
    LanguageSupport(
        language=analyzer_java.LANGUAGE,
        extensions=analyzer_java.EXTENSIONS,
        analyzer_id=analyzer_java.ANALYZER_ID,
        semantics=analyzer_java.SEMANTICS,
        extract=analyzer_java.extract,
        parse_failure=analyzer_java.ParseFailure,
        grammar=(
            f"{analyzer_java.GRAMMAR_PACKAGE} {_JAVA_GRAMMAR_VERSION}"
            if _JAVA_GRAMMAR_VERSION
            else None
        ),
        scope_note=analyzer_java.skip_note,
    )
)


_CPP_GRAMMAR_VERSION = analyzer_cpp.grammar_version()

register(
    LanguageSupport(
        language=analyzer_cpp.LANGUAGE,
        extensions=analyzer_cpp.EXTENSIONS,
        analyzer_id=analyzer_cpp.ANALYZER_ID,
        semantics=analyzer_cpp.SEMANTICS,
        extract=analyzer_cpp.extract,
        parse_failure=analyzer_cpp.ParseFailure,
        grammar=(
            f"{analyzer_cpp.GRAMMAR_PACKAGE} {_CPP_GRAMMAR_VERSION}"
            if _CPP_GRAMMAR_VERSION
            else None
        ),
        separator="::",
    )
)


_GO_GRAMMAR_VERSION = analyzer_go.grammar_version()

register(
    LanguageSupport(
        language=analyzer_go.LANGUAGE,
        extensions=(".go",),
        analyzer_id=analyzer_go.ANALYZER_ID,
        semantics=analyzer_go.SEMANTICS,
        extract=analyzer_go.extract,
        parse_failure=analyzer_go.ParseFailure,
        grammar=(
            f"{analyzer_go.GRAMMAR_PACKAGE} {_GO_GRAMMAR_VERSION}" if _GO_GRAMMAR_VERSION else None
        ),
    )
)

_KOTLIN_GRAMMAR_VERSION = analyzer_kotlin.grammar_version()

register(
    LanguageSupport(
        language=analyzer_kotlin.LANGUAGE,
        extensions=analyzer_kotlin.EXTENSIONS,
        analyzer_id=analyzer_kotlin.ANALYZER_ID,
        semantics=analyzer_kotlin.SEMANTICS,
        extract=analyzer_kotlin.extract,
        parse_failure=analyzer_kotlin.ParseFailure,
        grammar=(
            f"{analyzer_kotlin.GRAMMAR_PACKAGE} {_KOTLIN_GRAMMAR_VERSION}"
            if _KOTLIN_GRAMMAR_VERSION
            else None
        ),
        scope_note=analyzer_kotlin.skip_note,
    )
)
