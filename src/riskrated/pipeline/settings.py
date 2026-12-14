"""`[ci]` table of riskrated.toml. A leaf module: `config` imports it.

    [ci]
    out_dir = ".riskrated/ci"                    # where results are written
    formats = ["json", "md", "junit", "sarif"]   # also: "gitlab-codequality"
    run_suites = true                            # run `rr run` first (needed by the coverage gate)
    steps = ["gates", "routes", "drift"]         # default: every step whose table is configured
    extra_steps = ["check vv"]                   # any other `rr` command line
    base_ref = "origin/main"                     # PR base when the pipeline does not say

    [ci.pr]
    fail_on = "touched"        # touched (default) | any | none

    [ci.gate]
    fail_on = "any"            # any (default) | none

    [ci.scan]                  # the decision drift check (`rr scan --check ROOT`); needs `root`
    root = "server/src/app"
    tests = ["server/tests"]
    register = "vv/risk_register.yaml"           # default: [register].path
    dispositions = "riskrated.dispositions.json"

Strict like the rest of the config: unknown keys, wrong types, absolute paths and `..` are
configuration errors (exit 2), never ignored.
"""

from __future__ import annotations

import shlex
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .. import settings_util as su
from ..errors import ConfigError

FORMATS = ("json", "md", "junit", "sarif", "gitlab-codequality")
STEP_NAMES = ("gates", "routes", "authz", "mutation", "data-map", "drift", "baseline", "vv")
DEFAULT_FORMATS = ("json", "md", "junit", "sarif")
DEFAULT_OUT_DIR = ".riskrated/ci"
_TOP = {
    "out_dir", "formats", "run_suites", "steps", "extra_steps", "base_ref", "pr", "gate", "scan",
}


@dataclass(frozen=True)
class DriftScan:
    root: str
    tests: tuple[str, ...] = ()
    register: str | None = None
    dispositions: str | None = None


@dataclass(frozen=True)
class CiSettings:
    out_dir: str = DEFAULT_OUT_DIR
    formats: tuple[str, ...] = DEFAULT_FORMATS
    run_suites: bool = True
    steps: tuple[str, ...] | None = None  # None: every step whose table is configured
    extra_steps: tuple[tuple[str, ...], ...] = ()
    base_ref: str | None = None
    pr_fail_on: str = "touched"
    gate_fail_on: str = "any"
    drift: DriftScan | None = None


def _str_list(value: object, where: str, *, allow_empty: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ConfigError(f"{where} must be a list of non-empty strings")
    if not value and not allow_empty:
        raise ConfigError(f"{where} must not be empty")
    return tuple(value)


def parse_ci_settings(raw: Mapping[str, Any]) -> CiSettings | None:
    """None when the config has no `[ci]` table (defaults then apply to `rr ci`)."""
    table = su.table(raw, "ci", _TOP)
    if table is None:
        return None
    out_dir = DEFAULT_OUT_DIR
    if "out_dir" in table:
        out_dir = su.rel_path(table["out_dir"], "[ci].out_dir")
    formats: tuple[str, ...] = DEFAULT_FORMATS
    if "formats" in table:
        formats = _str_list(table["formats"], "[ci].formats")
        for f in formats:
            su.choice(f, FORMATS, "[ci].formats entry")
        if len(set(formats)) != len(formats):
            raise ConfigError(f"[ci].formats lists a format twice: {list(formats)!r}")
    run_suites = True
    if "run_suites" in table:
        if not isinstance(table["run_suites"], bool):
            raise ConfigError("[ci].run_suites must be true or false")
        run_suites = table["run_suites"]
    steps: tuple[str, ...] | None = None
    if "steps" in table:
        steps = _str_list(table["steps"], "[ci].steps")
        for s in steps:
            su.choice(s, STEP_NAMES, "[ci].steps entry")
        if len(set(steps)) != len(steps):
            raise ConfigError(f"[ci].steps lists a step twice: {list(steps)!r}")
    extra: list[tuple[str, ...]] = []
    if "extra_steps" in table:
        lines = _str_list(table["extra_steps"], "[ci].extra_steps", allow_empty=True)
        for i, line in enumerate(lines):
            where = f"[ci].extra_steps[{i}]"
            try:
                words = tuple(shlex.split(line))
            except ValueError as exc:
                raise ConfigError(f"{where} is not a valid command line: {exc}") from exc
            if not words or words[0] in {"ci", "run"}:
                raise ConfigError(
                    f"{where} must be an `rr` command other than `ci` or `run`: {line!r}"
                )
            extra.append(words)
    base_ref = su.non_empty_str(table["base_ref"], "[ci].base_ref") if "base_ref" in table else None
    if base_ref is not None and base_ref.startswith("-"):
        raise ConfigError(f"[ci].base_ref {base_ref!r} is not a git ref")
    pr = su.table(table, "pr", {"fail_on"}) or {}
    gate = su.table(table, "gate", {"fail_on"}) or {}
    pr_fail = su.choice(pr.get("fail_on", "touched"), ("touched", "any", "none"), "[ci.pr].fail_on")
    gate_fail = su.choice(gate.get("fail_on", "any"), ("any", "none"), "[ci.gate].fail_on")
    drift = _parse_drift(table)
    return CiSettings(
        out_dir=out_dir, formats=formats, run_suites=run_suites, steps=steps,
        extra_steps=tuple(extra), base_ref=base_ref, pr_fail_on=pr_fail, gate_fail_on=gate_fail,
        drift=drift,
    )


def _parse_drift(table: Mapping[str, Any]) -> DriftScan | None:
    scan = su.table(table, "scan", {"root", "tests", "register", "dispositions"})
    if scan is None:
        return None
    if "root" not in scan:
        raise ConfigError('[ci.scan] needs `root`, the directory to scan, for example root = "src"')
    tests = tuple(
        su.rel_path(p, "[ci.scan].tests entry")
        for p in _str_list(scan.get("tests", []), "[ci.scan].tests", allow_empty=True)
    )

    def opt(key: str) -> str | None:
        return su.rel_path(scan[key], f"[ci.scan].{key}") if key in scan else None

    return DriftScan(
        root=su.rel_path(scan["root"], "[ci.scan].root"),
        tests=tests,
        register=opt("register"),
        dispositions=opt("dispositions"),
    )
