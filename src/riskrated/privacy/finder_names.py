"""The name table of the personal-data candidate finder: which identifier words suggest which kind
of data. Data lives in `candidates.yaml`; this module loads it strictly and matches names.

Matching is word based. An identifier is cut into lowercase words at `_`, `-`, `.`, spaces, digits
and camel-case humps (`emailAddress` -> email, address; `IPAddress` -> ip, address). A table name
matches when its words appear next to each other, in order. A trailing `s` or `es` on an
identifier word is ignored. So `user_email`, `emails` and `emailAddress` match `email`; `emailer`
(one other word) and `mailbox` do not. There is no meaning analysis: `address_of_function`
matches `address`. That is a false positive the person classifying the list will discard.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..errors import RiskratedError
from ..standards.yamlio import load_strict_yaml

SCHEMA = "rr-privacy-candidates"
SCHEMA_VERSION = 1
DEFAULT_TABLE_PATH = Path(__file__).resolve().with_name("candidates.yaml")

CATEGORIES: tuple[str, ...] = (
    "identity", "contact", "government-id", "financial", "health", "biometric", "location",
    "online-id", "date-of-birth", "other",
)

_WORD = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
_NAME = re.compile(r"[a-z]+(?:_[a-z]+)*")
_TOP_KEYS = {"schema", "schema_version", "categories"}


class FinderError(RiskratedError):
    """The finder cannot run: a bad name table, root, glob or option. Exit code 2."""


def words(identifier: str) -> tuple[str, ...]:
    """Lowercase words of an identifier, cut at separators, digits and camel-case humps."""
    return tuple(w.lower() for w in _WORD.findall(identifier) if not w.isdigit())


def _forms(word: str) -> frozenset[str]:
    forms = {word}
    if len(word) > 3 and word.endswith("s") and not word.endswith("ss"):
        forms.add(word[:-1])
    if len(word) > 4 and word.endswith("es"):
        forms.add(word[:-2])
    return frozenset(forms)


@dataclass(frozen=True)
class Match:
    category: str
    name: str  # the table name that matched, e.g. "ip_address"


class NameTable:
    """category -> names, flattened to an index by first word for matching."""

    def __init__(self, categories: Sequence[tuple[str, Sequence[str]]]) -> None:
        self.categories = tuple((c, tuple(names)) for c, names in categories)
        self._index: dict[str, list[tuple[tuple[str, ...], str, str]]] = {}
        self._cache: dict[str, Match | None] = {}
        for category, names in self.categories:
            for name in names:
                ws = tuple(name.split("_"))
                self._index.setdefault(ws[0], []).append((ws, name, category))

    def match(self, identifier: str) -> Match | None:
        if identifier in self._cache:
            return self._cache[identifier]
        ids = [_forms(w) for w in words(identifier)]
        best: tuple[int, int, int, str] | None = None
        found: Match | None = None
        for pos, forms in enumerate(ids):
            for form in forms:
                for ws, name, category in self._index.get(form, ()):
                    if len(ids) - pos < len(ws):
                        continue
                    if all(ws[k] in ids[pos + k] for k in range(len(ws))):
                        rank = (-len(ws), pos, CATEGORIES.index(category), name)
                        if best is None or rank < best:
                            best, found = rank, Match(category, name)
        self._cache[identifier] = found
        return found


def _parse(path: Path, data: Any) -> dict[str, list[str]]:
    def bad(message: str) -> FinderError:
        return FinderError(f"{path}: {message}")

    if not isinstance(data, dict):
        raise bad("name table must be a mapping")
    unknown = sorted(set(data) - _TOP_KEYS)
    if unknown:
        raise bad(f"unknown key(s): {', '.join(unknown)} (allowed: {', '.join(sorted(_TOP_KEYS))})")
    if data.get("schema") != SCHEMA:
        raise bad(f"schema must be {SCHEMA!r}, got {data.get('schema')!r}")
    version = data.get("schema_version")
    if isinstance(version, bool) or version != SCHEMA_VERSION:
        raise bad(f"schema_version must be {SCHEMA_VERSION}, got {version!r}")
    cats = data.get("categories")
    if not isinstance(cats, dict) or not cats:
        raise bad("`categories` must be a non-empty mapping of category -> list of names")
    out: dict[str, list[str]] = {}
    for category, names in cats.items():
        if category not in CATEGORIES:
            raise bad(f"unknown category {category!r} (allowed: {', '.join(CATEGORIES)})")
        if not isinstance(names, list) or not names:
            raise bad(f"category {category!r} must be a non-empty list of names")
        for name in names:
            if not isinstance(name, str) or not _NAME.fullmatch(name):
                raise bad(
                    f"category {category!r}: {name!r} is not a lowercase snake_case name "
                    "(letters only, words joined by single underscores)"
                )
        out[category] = list(names)
    return out


def load_name_table(extra: Sequence[Path] = ()) -> NameTable:
    """The shipped table plus any extra files of the same shape. A name in two categories, or twice
    in one, is an error (never a silent override)."""
    merged: dict[str, str] = {}
    by_category: dict[str, list[str]] = {}
    for path in (DEFAULT_TABLE_PATH, *extra):
        if not path.is_file():
            raise FinderError(f"name table not found: {path}")
        parsed = _parse(path, load_strict_yaml(path))
        for category, names in parsed.items():
            for name in names:
                if name in merged:
                    where = "twice in the merged tables" if merged[name] == category else (
                        f"under both {merged[name]!r} and {category!r}"
                    )
                    raise FinderError(f"{path}: name {name!r} appears {where}")
                merged[name] = category
                by_category.setdefault(category, []).append(name)
    return NameTable(tuple(
        (c, tuple(sorted(by_category[c]))) for c in CATEGORIES if c in by_category
    ))


@lru_cache(maxsize=1)
def default_name_table() -> NameTable:
    return load_name_table()
