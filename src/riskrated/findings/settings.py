"""The `[findings]` table of riskrated.toml (provisional v1), parsed here, not by the core loader.

.. code-block:: toml

    [findings]
    reports = ["vv/04-security-review.md"]    # review reports: .md tables, .yaml, or .json
    imported = "riskrated.findings.json"       # where `rr findings import` writes by default
    verifications = ".riskrated/fix-verifications.json"   # `rr verify-fix` records
    known_open = "strict-xfail"                # strict-xfail | any-test | off
    min_severity = "info"                      # findings below this need no register row
    include_suspected = true                   # suspected findings (X-nn) need rows too
    probe = true                               # run known-open tests to catch an XPASS(strict)
    fail_on = ["review-finding-without-register-row", ...]   # default: every gap type

Without a `[findings]` table and without `finding:` keys in the register the gate is off.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from ..config import Config
from ..errors import ConfigError
from .model import GAP_KINDS, SEVERITIES

DEFAULT_IMPORTED = "riskrated.findings.json"
DEFAULT_VERIFICATIONS = ".riskrated/fix-verifications.json"
KNOWN_OPEN_MODES = ("strict-xfail", "any-test", "off")
_KEYS = {
    "reports", "imported", "verifications", "known_open", "min_severity", "include_suspected",
    "probe", "fail_on",
}


@dataclass(frozen=True)
class FindingsSettings:
    configured: bool = False
    reports: tuple[str, ...] = ()
    imported: str = DEFAULT_IMPORTED
    verifications: str = DEFAULT_VERIFICATIONS
    known_open: str = "strict-xfail"
    min_severity: str = "info"
    include_suspected: bool = True
    probe: bool = True
    fail_on: tuple[str, ...] = GAP_KINDS


def _rel(value: object, key: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"[findings] {key} must be a non-empty string path")
    posix = PurePosixPath(value.replace("\\", "/"))
    if posix.is_absolute() or (len(value) > 1 and value[1] == ":") or ".." in posix.parts:
        raise ConfigError(
            f"[findings] {key} must be relative and stay inside the project, got {value!r}"
        )
    return value


def _choice(value: object, key: str, choices: tuple[str, ...]) -> str:
    if not isinstance(value, str) or value not in choices:
        raise ConfigError(f"[findings] {key} must be one of {', '.join(choices)}, got {value!r}")
    return value


def _bool(value: object, key: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"[findings] {key} must be true or false, got {value!r}")
    return value


def parse_settings(table: object) -> FindingsSettings:
    if not isinstance(table, dict):
        raise ConfigError("[findings] must be a table")
    unknown = sorted(set(table) - _KEYS)
    if unknown:
        raise ConfigError(
            f"unknown key(s) in [findings]: {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(_KEYS))})"
        )
    kw: dict[str, Any] = {"configured": True}
    if "reports" in table:
        reports = table["reports"]
        if not isinstance(reports, list):
            raise ConfigError("[findings] reports must be a list of project-relative paths")
        kw["reports"] = tuple(_rel(r, "reports") for r in reports)
        if len(set(kw["reports"])) != len(kw["reports"]):
            raise ConfigError("[findings] reports lists the same path twice")
    for key in ("imported", "verifications"):
        if key in table:
            kw[key] = _rel(table[key], key)
    if "known_open" in table:
        kw["known_open"] = _choice(table["known_open"], "known_open", KNOWN_OPEN_MODES)
    if "min_severity" in table:
        kw["min_severity"] = _choice(table["min_severity"], "min_severity", SEVERITIES)
    for key in ("include_suspected", "probe"):
        if key in table:
            kw[key] = _bool(table[key], key)
    if "fail_on" in table:
        fail_on = table["fail_on"]
        if not isinstance(fail_on, list) or not all(isinstance(k, str) for k in fail_on):
            raise ConfigError("[findings] fail_on must be a list of gap type names")
        bad = sorted(set(fail_on) - set(GAP_KINDS))
        if bad:
            raise ConfigError(
                f"[findings] fail_on: unknown gap type(s) {', '.join(bad)} "
                f"(known: {', '.join(GAP_KINDS)})"
            )
        kw["fail_on"] = tuple(k for k in GAP_KINDS if k in fail_on)
    return FindingsSettings(**kw)


def load_settings(config: Config) -> FindingsSettings:
    try:
        raw = tomllib.loads(config.config_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{config.config_path}: cannot re-read for [findings]: {exc}") from exc
    if "findings" not in raw:
        return FindingsSettings()
    return parse_settings(raw["findings"])


def output_paths(config: Config) -> list[Path]:
    """Files this feature writes after a run. `current_tree_hash` leaves them out so that
    `rr verify-fix` or `rr findings import` does not make the run record look stale."""
    try:
        settings = load_settings(config)
    except ConfigError:
        settings = FindingsSettings()
    try:
        return [config.resolve(settings.imported), config.resolve(settings.verifications)]
    except ConfigError:
        return []
