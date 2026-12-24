"""`[scans]` settings (provisional v1). Read at config load; strict, like the rest of config.

    [scans]
    dir = ".riskrated/scans"              # where `rr scans record` writes <name>.json
    max_age_days = 30                     # ceiling on a scan's age; also the default expiry
    stale_subject = "gap"                 # "gap" | "warn" | "off": record made at another commit
    fail_on_severity = "high"             # new findings at or above this are gaps
    baseline = "riskrated.scans.baseline.json"   # accepted finding ids
    satisfies_layer = "verification"      # optional: `scan:` citations count for this layer
    exclude = ["scripts/**", "tests/**"]  # optional: `rr scans propose` skips findings here;
                                          # the gate still counts them

    [[scans.scan]]                        # optional: declare a scan the project must keep fresh
    name = "bandit"                       # citation is `scan:bandit`
    kind = "sast"                         # sast | dependency-audit | secret-scan | api-fuzz
    tool = "bandit"                       # selects the built-in parser (bandit, pip-audit)
    report = "reports/bandit.json"        # path or glob `rr scans record` reads by default
    max_age_days = 14                     # per-scan overrides
    stale_subject = "warn"
    fail_on_severity = "medium"
    paths = ["server/src/**"]             # only changes under these paths make the record stale

The table is absent by default and then nothing in this package runs.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from ..errors import ConfigError
from ..pathglob import validate
from ..settings_util import (
    check_keys,
    choice,
    non_empty_str,
    positive_int,
    rel_path,
    str_list,
    table,
)

SCAN_PREFIX = "scan:"
KINDS = ("sast", "dependency-audit", "secret-scan", "api-fuzz")
SEVERITIES = ("info", "low", "medium", "high", "critical")
STALE_MODES = ("gap", "warn", "off")
DEFAULT_DIR = ".riskrated/scans"
DEFAULT_MAX_AGE_DAYS = 30
DEFAULT_BASELINE = "riskrated.scans.baseline.json"
DEFAULT_FAIL_ON = "high"

_TABLE_KEYS = {
    "dir", "max_age_days", "stale_subject", "fail_on_severity", "baseline", "satisfies_layer",
    "exclude", "scan",
}
_SCAN_KEYS = {
    "name", "kind", "tool", "report", "max_age_days", "stale_subject", "fail_on_severity",
    "paths",
}
_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")


def valid_scan_name(name: str) -> bool:
    return _NAME_RE.match(name) is not None


@dataclass(frozen=True)
class ScanDecl:
    name: str
    kind: str
    tool: str | None = None
    report: str | None = None
    max_age_days: int | None = None
    stale_subject: str | None = None
    fail_on_severity: str | None = None
    paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScansSettings:
    dir: str = DEFAULT_DIR
    max_age_days: int = DEFAULT_MAX_AGE_DAYS
    stale_subject: str = "gap"
    fail_on_severity: str = DEFAULT_FAIL_ON
    baseline: str = DEFAULT_BASELINE
    satisfies_layer: str | None = None
    scans: tuple[ScanDecl, ...] = ()
    exclude: tuple[str, ...] = ()

    def decl(self, name: str) -> ScanDecl | None:
        return next((d for d in self.scans if d.name == name), None)

    def max_age_for(self, name: str) -> int:
        decl = self.decl(name)
        return decl.max_age_days if decl and decl.max_age_days else self.max_age_days

    def stale_mode_for(self, name: str) -> str:
        decl = self.decl(name)
        return decl.stale_subject if decl and decl.stale_subject else self.stale_subject

    def threshold_for(self, name: str) -> str:
        decl = self.decl(name)
        return decl.fail_on_severity if decl and decl.fail_on_severity else self.fail_on_severity

    def paths_for(self, name: str) -> tuple[str, ...]:
        decl = self.decl(name)
        return decl.paths if decl else ()


def _parse_decl(index: int, raw: object) -> ScanDecl:
    where = f"[[scans.scan]] #{index + 1}"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} must be a table")
    check_keys(raw, _SCAN_KEYS, where)
    for required in ("name", "kind"):
        if required not in raw:
            raise ConfigError(f"{where} is missing required key `{required}`")
    name = non_empty_str(raw["name"], f"{where}.name")
    if not valid_scan_name(name):
        raise ConfigError(
            f"{where}.name {name!r} must be 1-64 characters of letters, digits, '.', '_' or '-' "
            f"and start with a letter or digit (it becomes the file name and the `scan:` citation)"
        )
    paths = str_list(raw["paths"], f"{where}.paths", rel=True) if "paths" in raw else ()
    for pattern in paths:
        problem = validate(pattern)
        if problem:
            raise ConfigError(f"{where}.paths: bad glob {pattern!r}: {problem}")
    return ScanDecl(
        name=name,
        kind=choice(raw["kind"], KINDS, f"{where}.kind"),
        tool=non_empty_str(raw["tool"], f"{where}.tool") if "tool" in raw else None,
        report=rel_path(raw["report"], f"{where}.report") if "report" in raw else None,
        max_age_days=positive_int(raw["max_age_days"], f"{where}.max_age_days")
        if "max_age_days" in raw else None,
        stale_subject=choice(raw["stale_subject"], STALE_MODES, f"{where}.stale_subject")
        if "stale_subject" in raw else None,
        fail_on_severity=choice(
            raw["fail_on_severity"], SEVERITIES, f"{where}.fail_on_severity"
        ) if "fail_on_severity" in raw else None,
        paths=paths,
    )


def parse_scans(raw: Mapping[str, Any]) -> ScansSettings | None:
    """None when `[scans]` is absent (the feature is off); strict errors otherwise."""
    section = table(raw, "scans", _TABLE_KEYS)
    if section is None:
        return None
    raw_decls = section.get("scan", [])
    if not isinstance(raw_decls, list):
        raise ConfigError("[[scans.scan]] must be an array of tables")
    exclude = str_list(section["exclude"], "[scans].exclude", rel=True) \
        if section.get("exclude", []) != [] else ()
    for pattern in exclude:
        problem = validate(pattern)
        if problem:
            raise ConfigError(f"[scans].exclude: bad glob {pattern!r}: {problem}")
    decls = tuple(_parse_decl(i, item) for i, item in enumerate(raw_decls))
    names = [d.name for d in decls]
    if len(set(names)) != len(names):
        raise ConfigError("[[scans.scan]] names must be unique")
    return ScansSettings(
        dir=rel_path(section.get("dir", DEFAULT_DIR), "[scans].dir"),
        max_age_days=positive_int(
            section.get("max_age_days", DEFAULT_MAX_AGE_DAYS), "[scans].max_age_days"
        ),
        stale_subject=choice(
            section.get("stale_subject", "gap"), STALE_MODES, "[scans].stale_subject"
        ),
        fail_on_severity=choice(
            section.get("fail_on_severity", DEFAULT_FAIL_ON), SEVERITIES,
            "[scans].fail_on_severity",
        ),
        baseline=rel_path(section.get("baseline", DEFAULT_BASELINE), "[scans].baseline"),
        satisfies_layer=non_empty_str(section["satisfies_layer"], "[scans].satisfies_layer")
        if "satisfies_layer" in section else None,
        scans=decls,
        exclude=exclude,
    )
