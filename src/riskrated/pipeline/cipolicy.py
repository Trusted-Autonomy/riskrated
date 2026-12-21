"""The part of `riskrated.toml` that decides which checks `rr ci pr` runs, and what narrowing it.

A pull request can edit `riskrated.toml`. If `rr ci pr` read `[ci] steps`, `extra_steps`,
`run_suites`, `[ci.scan]` and the check tables from the head only, the pull request could remove
the check that would have flagged the change. So `rr ci pr` reads the same keys from the base ref
and compares them with the head: a step the base runs that the head no longer runs, or a section
the head narrows, is a `[ci-config-loosened]` finding and the removed step still runs.

The comparison reads the raw TOML of both sides with the same function, so base and head are
judged by one rule. Plain code, no model. Approval uses the baseline's change records (component
`ci`, see `assurance.baseline`): one record whose `to_sha256` is the hash of the head value
approves every loosening in this change.
"""

from __future__ import annotations

import shlex
import subprocess
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ..assurance.baseline import CI_COMPONENT, LOOSENING, Change, sha256_of
from ..assurance.settings import DEFAULT_BASELINE_PATH
from ..errors import ConfigError
from .baseconfig import Loosened
from .settings import STEP_NAMES, parse_ci_settings

# `[table]` that makes a step available -> the step. `gates` always runs; `drift` needs
# `[ci.scan]`; `baseline` is judged by the baseline file itself, not by this value.
_TABLE_STEPS = (
    ("routes", "routes"), ("authz", "authz"), ("mutation", "mutation"), ("data", "data-map"),
    ("vv", "vv"),
)


def _table(raw: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    value = raw.get(key)
    return value if isinstance(value, dict) else {}


def policy_value(raw: Mapping[str, Any]) -> dict[str, Any]:
    """The pull-request policy of one parsed `riskrated.toml`, as plain JSON values.

    Raises ConfigError for an invalid `[ci]` table (the caller treats a base like that as
    unreadable and keeps the head)."""
    settings = parse_ci_settings(raw)
    steps_set = settings.steps if settings is not None else None
    available = {"gates"}
    available.update(step for table, step in _TABLE_STEPS if table in raw)
    scan = None
    if settings is not None and settings.drift is not None:
        available.add("drift")
        d = settings.drift
        scan = {"root": d.root, "tests": sorted(d.tests), "register": d.register,
                "dispositions": d.dispositions}
    if steps_set is None:
        steps = [n for n in STEP_NAMES if n in available]
    else:
        steps = [n for n in steps_set if n in available and n != "baseline"]
    extra = sorted(shlex.join(w) for w in (settings.extra_steps if settings else ()))
    authz = _table(raw, "authz").get("functions")
    return {
        "baseline_path": _table(raw, "baseline").get("path", DEFAULT_BASELINE_PATH),
        "run_suites": settings.run_suites if settings is not None else True,
        "steps": sorted(set(steps) - {"baseline"}),
        "extra_steps": extra,
        "scan": scan,
        "authz_functions": sorted(authz) if isinstance(authz, list) else [],
    }


def loosened(base: Mapping[str, Any], head: Mapping[str, Any]) -> list[Loosened]:
    """What the head removes or narrows against the base. Additions are never reported."""
    out: list[Loosened] = []
    if base["run_suites"] and not head["run_suites"]:
        out.append(Loosened("[ci] run_suites", "true", "false"))
    for name in sorted(set(base["steps"]) - set(head["steps"])):
        out.append(Loosened(f"[ci] step {name}", "runs", "removed"))
    for entry in sorted(set(base["extra_steps"]) - set(head["extra_steps"])):
        out.append(Loosened("[ci] extra_steps", entry, "removed"))
    b_scan, h_scan = base["scan"], head["scan"]
    if b_scan is not None and h_scan is not None:
        for key in ("root", "register", "dispositions"):
            if b_scan[key] != h_scan[key]:
                out.append(Loosened(f"[ci.scan] {key}", str(b_scan[key]), str(h_scan[key])))
        for entry in sorted(set(b_scan["tests"]) - set(h_scan["tests"])):
            out.append(Loosened("[ci.scan] tests", entry, "removed"))
    for fn in sorted(set(base["authz_functions"]) - set(head["authz_functions"])):
        if "authz" in head["steps"]:
            out.append(Loosened("[authz] functions", fn, "removed"))
    if base["baseline_path"] != head["baseline_path"]:
        out.append(Loosened("[baseline] path", str(base["baseline_path"]),
                            str(head["baseline_path"])))
    return out


def removed_steps(base: Mapping[str, Any], head: Mapping[str, Any]) -> tuple[str, ...]:
    return tuple(sorted(set(base["steps"]) - set(head["steps"])))


def removed_extra(base: Mapping[str, Any], head: Mapping[str, Any]) -> tuple[tuple[str, ...], ...]:
    gone = sorted(set(base["extra_steps"]) - set(head["extra_steps"]))
    return tuple(tuple(shlex.split(e)) for e in gone)


def sha256_of_value(value: Mapping[str, Any]) -> str:
    """The hash a change record's `to_sha256` carries for the `ci` component."""
    return sha256_of(value)


def read_raw_at(config_dir: Path, name: str, ref: str) -> dict[str, Any] | None:
    """The parsed `riskrated.toml` at a git ref; None when the ref has no such file or it is not
    valid TOML."""
    try:
        done = subprocess.run(["git", "-C", str(config_dir), "show", f"{ref}:./{name}"],
                              capture_output=True, text=True, check=False)
    except OSError:
        return None
    if done.returncode != 0:
        return None
    try:
        return tomllib.loads(done.stdout)
    except tomllib.TOMLDecodeError:
        return None


def head_raw(config_path: Path) -> dict[str, Any]:
    with config_path.open("rb") as fh:
        return tomllib.load(fh)


def baseline_changes(
    config_path: Path, ref: str
) -> tuple[list[Change], dict[str, Any]]:
    """For `rr baseline update/diff --base-ref`: the loosenings of the pull-request policy against
    `ref`, as baseline changes of component `ci`, and the live component to record. Empty when
    the ref has no readable config (an adoption change)."""
    live = {"sha256": "", "value": None}
    base_raw = read_raw_at(config_path.parent, config_path.name, ref)
    if base_raw is None:
        return [], live
    try:
        base = policy_value(base_raw)
        head = policy_value(head_raw(config_path))
    except ConfigError:
        return [], live
    value = {"sha256": sha256_of(head), "value": head}
    changes = [Change(CI_COMPONENT, LOOSENING, "pull-request policy loosened", item.line())
               for item in loosened(base, head)]
    return changes, value
