"""The `[vv]` table of riskrated.toml (provisional v1), parsed here (not by the core loader).

.. code-block:: toml

    [vv]
    roots    = ["src", "tests"]               # scanned for tags (default: the project root)
    source_roots = ["src"]                      # where static reach looks for code (default: guess)
    exclude  = ["vendor"]                      # extra directory names to skip
    languages = ["python", "rust", "typescript"]
    lock     = "riskrated.decisions.lock.json"  # the decisions lock (decision / vector ids)
    lock_root = "."                             # where the lock's paths are relative to
    spec     = "docs/spec.md"                   # harness-style spec (defines D8, D8.S1, P12 ...)
    plan_ids = "vv/plan-ids.txt"
    scope    = "vv/trace-scope.txt"             # ids that must be covered (harness UNCOVERED)
    harness  = "vv/harness.json"                # rr-vv-harness/1 emitted by the Rust harness
    min_strength = "medium"                     # static reach needed to call a tag plausible
    require  = ["rows", "decisions"]            # rows | decisions | vectors | requirements
    require_min_score = 12                      # rows below this score need no tag (default: gate)
    suspect  = "warn"                           # warn | error | off  (static reach disagrees)
    fail_on  = "error"                          # error | warn

    [vv.bind]                                   # harness-form id -> riskrated target(s)
    "D8"    = "dec:app/authz.py::decide::1"
    "D8.S1" = "dec:app/authz.py::decide::1#v3"
    "P12"   = ["req:REQ-12", "row:SEC-04"]
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from riskrated.errors import ConfigError
from riskrated.vvtags.grammar import KIND_HARNESS, LANGUAGES, Ref, parse_ref

REQUIRE_CHOICES = ("rows", "decisions", "vectors", "requirements")
SUSPECT_CHOICES = ("warn", "error", "off")
FAIL_ON_CHOICES = ("error", "warn")
STRENGTH_CHOICES = ("strong", "medium", "weak")

_KEYS = {
    "roots",
    "source_roots",
    "exclude",
    "languages",
    "lock",
    "lock_root",
    "spec",
    "plan_ids",
    "scope",
    "harness",
    "min_strength",
    "require",
    "require_min_score",
    "suspect",
    "fail_on",
    "bind",
}


@dataclass(frozen=True, slots=True)
class VvSettings:
    roots: tuple[str, ...] = (".",)
    source_roots: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    languages: tuple[str, ...] = LANGUAGES
    lock: str | None = None
    lock_root: str = "."
    spec: str | None = None
    plan_ids: str | None = None
    scope: str | None = None
    harness: str | None = None
    min_strength: str = "medium"
    require: tuple[str, ...] = ()
    require_min_score: int | None = None
    suspect: str = "warn"
    fail_on: str = "error"
    bind: dict[str, tuple[Ref, ...]] = field(default_factory=dict)


def _strs(value: Any, key: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f"[vv] {key} must be an array of non-empty strings")
    return tuple(value)


def _rel(value: Any, key: str) -> str:
    """A project-relative path that stays inside the project."""
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"[vv] {key} must be a non-empty string path")
    posix = PurePosixPath(value.replace("\\", "/"))
    if posix.is_absolute() or (len(value) > 1 and value[1] == ":") or ".." in posix.parts:
        raise ConfigError(f"[vv] {key} must be relative and stay inside the project, got {value!r}")
    return value


def _choice(value: Any, key: str, choices: tuple[str, ...]) -> str:
    if value not in choices:
        raise ConfigError(f"[vv] {key} must be one of {', '.join(choices)}")
    return str(value)


def parse_settings(table: dict[str, Any]) -> VvSettings:
    unknown = set(table) - _KEYS
    if unknown:
        raise ConfigError(f"[vv] unknown key(s): {', '.join(sorted(unknown))}")
    kw: dict[str, Any] = {}
    for key in ("roots", "source_roots"):
        if key in table:
            kw[key] = tuple(_rel(v, key) for v in _strs(table[key], key))
    if "exclude" in table:
        kw["exclude"] = _strs(table["exclude"], "exclude")
    if "languages" in table:
        langs = _strs(table["languages"], "languages")
        bad = [lang for lang in langs if lang not in LANGUAGES]
        if bad:
            raise ConfigError(f"[vv] languages: unknown {bad}; choose from {', '.join(LANGUAGES)}")
        kw["languages"] = langs
    for key in ("lock", "lock_root", "spec", "plan_ids", "scope", "harness"):
        if key in table:
            kw[key] = _rel(table[key], key)
    if "min_strength" in table:
        kw["min_strength"] = _choice(table["min_strength"], "min_strength", STRENGTH_CHOICES)
    if "suspect" in table:
        kw["suspect"] = _choice(table["suspect"], "suspect", SUSPECT_CHOICES)
    if "fail_on" in table:
        kw["fail_on"] = _choice(table["fail_on"], "fail_on", FAIL_ON_CHOICES)
    if "require" in table:
        req = _strs(table["require"], "require")
        bad = [r for r in req if r not in REQUIRE_CHOICES]
        if bad:
            raise ConfigError(
                f"[vv] require: unknown {bad}; choose from {', '.join(REQUIRE_CHOICES)}"
            )
        kw["require"] = req
    if "require_min_score" in table:
        v = table["require_min_score"]
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise ConfigError("[vv] require_min_score must be a non-negative integer")
        kw["require_min_score"] = v
    if "bind" in table:
        kw["bind"] = _parse_bind(table["bind"])
    return VvSettings(**kw)


def _parse_bind(raw: Any) -> dict[str, tuple[Ref, ...]]:
    if not isinstance(raw, dict):
        raise ConfigError("[vv.bind] must be a table of harness id = target(s)")
    out: dict[str, tuple[Ref, ...]] = {}
    for key, value in raw.items():
        head = parse_ref(key, 1)
        if head is None or head.kind != KIND_HARNESS:
            raise ConfigError(f"[vv.bind] key {key!r} is not a harness-form id (D8, D8.S1, P12)")
        items = [value] if isinstance(value, str) else value
        if not isinstance(items, list) or not items or not all(isinstance(i, str) for i in items):
            raise ConfigError(f"[vv.bind] {key!r}: expected a string or an array of strings")
        refs: list[Ref] = []
        for item in items:
            ref = parse_ref(item.strip(), 1)
            if ref is None or ref.kind == KIND_HARNESS:
                raise ConfigError(
                    f"[vv.bind] {key!r}: {item!r} is not a riskrated target "
                    "(row:ID, req:ID or dec:DECISION-ID[@HASH][#vN])"
                )
            refs.append(ref)
        out[key] = tuple(refs)
    return out


def load_settings(config_path: Path) -> VvSettings:
    """The `[vv]` table of `config_path` (defaults when the table is absent)."""
    try:
        data = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"{config_path}: {exc}") from exc
    table = data.get("vv", {})
    if not isinstance(table, dict):
        raise ConfigError("[vv] must be a table")
    return parse_settings(table)
