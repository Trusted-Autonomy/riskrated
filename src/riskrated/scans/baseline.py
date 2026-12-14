"""The scans baseline: findings a human accepted, so only NEW findings are gaps.

`riskrated.scans.baseline.json` (path: `[scans].baseline`), schema `rr-scans-baseline` v1:

    {"schema": "rr-scans-baseline", "schema_version": 1,
     "accepted": [{"scan": "bandit", "id": "B602:server/x.py:1a2b3c4d5e6f",
                   "reason": "shell=True on a fixed command, tracked as FIN-12",
                   "accepted_by": "A. Auditor", "accepted_on": "2026-11-10",
                   "expires": "2027-02-10"}]}          # `expires` is optional

An accepted id stops being accepted after its `expires` date (it becomes a gap again). A missing
file means nothing is accepted. A malformed file is an error (exit 2): a baseline that silently
read as empty would hide that the gate was stricter than intended, and one that silently read
as "accept everything" would hide findings.

Acceptance is a human decision recorded as data; riskrated does not judge whether it was right.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from .model import ScanError, parse_date, show

BASELINE_SCHEMA = "rr-scans-baseline"
_ENTRY_KEYS = {"scan", "id", "reason", "accepted_by", "accepted_on", "expires"}


@dataclass(frozen=True)
class Accepted:
    scan: str
    id: str
    reason: str
    accepted_by: str
    accepted_on: str
    expires: str | None = None

    def to_dict(self) -> dict[str, str]:
        out = {
            "scan": self.scan, "id": self.id, "reason": self.reason,
            "accepted_by": self.accepted_by, "accepted_on": self.accepted_on,
        }
        if self.expires:
            out["expires"] = self.expires
        return out

    def active(self, as_of: date) -> bool:
        return self.expires is None or date.fromisoformat(self.expires) >= as_of


@dataclass(frozen=True)
class Baseline:
    accepted: tuple[Accepted, ...] = ()

    def active_ids(self, scan: str, as_of: date) -> set[str]:
        return {a.id for a in self.accepted if a.scan == scan and a.active(as_of)}

    def expired(self, as_of: date) -> tuple[Accepted, ...]:
        return tuple(a for a in self.accepted if not a.active(as_of))


def load_baseline(path: Path) -> Baseline:
    if not path.is_file():
        return Baseline()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ScanError(f"{path}: cannot read scans baseline: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != BASELINE_SCHEMA:
        raise ScanError(f"{path}: not a {BASELINE_SCHEMA!r} file (top-level `schema` is wrong)")
    if data.get("schema_version") != 1 or isinstance(data.get("schema_version"), bool):
        raise ScanError(f"{path}: `schema_version` must be 1")
    unknown = sorted(set(data) - {"schema", "schema_version", "accepted"})
    if unknown:
        raise ScanError(f"{path}: unknown key(s): {', '.join(unknown)}")
    raw = data.get("accepted")
    if not isinstance(raw, list):
        raise ScanError(f"{path}: `accepted` must be a list")
    entries: list[Accepted] = []
    seen: set[tuple[str, str]] = set()
    for i, item in enumerate(raw):
        place = f"{path}: accepted[{i}]"
        if not isinstance(item, dict):
            raise ScanError(f"{place} is not an object")
        bad = sorted(set(item) - _ENTRY_KEYS)
        if bad:
            raise ScanError(f"{place} has unknown key(s): {', '.join(bad)}")
        values: dict[str, Any] = {}
        for key in ("scan", "id", "reason", "accepted_by", "accepted_on"):
            value = item.get(key)
            if not isinstance(value, str) or not value.strip():
                raise ScanError(f'{place}: missing or empty "{key}" (got {show(value)})')
            values[key] = value
        parse_date(values["accepted_on"], f"{place}: accepted_on")
        expires = item.get("expires")
        if expires is not None:
            parse_date(expires, f"{place}: expires")
        key2 = (values["scan"], values["id"])
        if key2 in seen:
            raise ScanError(
                f"{place}: {values['id']!r} is accepted twice for scan {values['scan']!r}"
            )
        seen.add(key2)
        entries.append(Accepted(expires=expires, **values))
    return Baseline(tuple(entries))


def write_baseline(path: Path, baseline: Baseline) -> None:
    ordered = sorted(baseline.accepted, key=lambda a: (a.scan, a.id))
    document = {
        "schema": BASELINE_SCHEMA,
        "schema_version": 1,
        "accepted": [a.to_dict() for a in ordered],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
