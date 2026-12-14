"""Baseline-and-ratchet adoption for legacy code (plan 01, 5.8, task 1b-T11).

`rr ratchet init` accepts the findings that exist today and records them in
`riskrated.ratchet.json`. From then on `rr check all` (or `rr check ratchet`):

  * a finding that is NOT in the accepted list fails (no new findings);
  * an accepted finding that is no longer present fails until the file is tightened with
    `rr ratchet update` (the ratchet only turns one way: a gain cannot be given back later
    without it showing up as a new finding);
  * accepted findings that still exist do not fail, and every report lists them.

A finding's identity is `"<gate>: <problem text>"` -- the same line the gate prints. Changing a
row's text or id therefore re-opens its finding, which is the safe direction.

The accepted list is also a control-baseline component: adding to it is a LOOSENING and needs a
change record; shrinking it is a tightening.
"""

from __future__ import annotations

import json
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from pathlib import Path

from ..errors import ConfigError

RATCHET_SCHEMA_VERSION = 1
_KEYS = {"schema_version", "schema_status", "reason", "accepted_by", "accepted"}


@dataclass(frozen=True)
class RatchetFile:
    reason: str
    accepted_by: str
    accepted: tuple[str, ...]


def finding_key(gate: str, problem: str) -> str:
    return f"{gate}: {problem}"


def load_ratchet(path: Path) -> RatchetFile | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"{path}: unreadable ratchet file: {exc}") from exc
    if not isinstance(data, dict) or set(data) != _KEYS:
        raise ConfigError(f"{path}: ratchet file must have exactly the keys {sorted(_KEYS)}")
    if data["schema_version"] != RATCHET_SCHEMA_VERSION or isinstance(data["schema_version"], bool):
        raise ConfigError(
            f"{path}: unsupported ratchet schema_version {data['schema_version']!r} (fail closed)"
        )
    accepted = data["accepted"]
    if not isinstance(accepted, list) or not all(isinstance(a, str) and a for a in accepted):
        raise ConfigError(f"{path}: `accepted` must be a list of non-empty strings")
    if len(set(accepted)) != len(accepted):
        raise ConfigError(f"{path}: `accepted` has duplicates")
    for key in ("reason", "accepted_by"):
        if not isinstance(data[key], str) or not data[key].strip():
            raise ConfigError(f"{path}: `{key}` must be a non-empty string")
    return RatchetFile(data["reason"], data["accepted_by"], tuple(accepted))


def write_ratchet(path: Path, reason: str, accepted_by: str, accepted: Iterable[str]) -> None:
    payload = {
        "schema_version": RATCHET_SCHEMA_VERSION,
        "schema_status": "provisional",
        "reason": reason,
        "accepted_by": accepted_by,
        "accepted": sorted(set(accepted)),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


@dataclass(frozen=True)
class RatchetVerdict:
    new: tuple[str, ...]
    stale: tuple[str, ...]
    still_accepted: tuple[str, ...]

    @property
    def problems(self) -> tuple[str, ...]:
        return (
            *(f"new finding (not in the ratchet): {k}" for k in self.new),
            *(
                f"ratchet is stale: accepted finding no longer present, run `rr ratchet "
                f"update` to lock in the gain: {k}"
                for k in self.stale
            ),
        )


def apply_ratchet(current: Collection[str], accepted: Collection[str]) -> RatchetVerdict:
    cur, acc = set(current), set(accepted)
    return RatchetVerdict(
        new=tuple(sorted(cur - acc)),
        stale=tuple(sorted(acc - cur)),
        still_accepted=tuple(sorted(cur & acc)),
    )
