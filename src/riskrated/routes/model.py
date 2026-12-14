"""The routes sidecar file (`[routes].baseline`, default `.riskrated/routes.json`).

Schema `rr-routes-baseline` version 1 (provisional):

    {"schema": "rr-routes-baseline", "schema_version": 1,
     "accepted": [{"path": "server/src/app/routes/health.py",
                   "reason": "liveness probe, no data, no auth",
                   "accepted_by": "A. Auditor", "accepted_on": "2026-11-10"}],
     "low_score_reasons": [{"path": "server/src/app/routes/docs.py",
                            "reason": "static docs; its only row scores 6 on purpose",
                            "recorded_by": "A. Auditor", "recorded_on": "2026-11-10"}]}

- `accepted`: route files that may exist without a security row (existing routes at adoption,
  or routes a human decided carry no security risk). It never turns a missing row into a row.
- `low_score_reasons`: route files whose mapped security rows all score below `[gate]
  min_score`, with the reason a human gave. Without an entry that combination is a gap.

Both are decisions recorded as data. riskrated checks that the entry exists, not that the
reason is a good one. Malformed files are errors (exit 2), never silently empty.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..errors import RiskratedError
from ..pathglob import normalize
from ..scans.model import parse_date, show

BASELINE_SCHEMA = "rr-routes-baseline"


class RoutesError(RiskratedError):
    """A routes input could not be read or git could not answer. Maps to exit code 2."""


@dataclass(frozen=True)
class Entry:
    path: str
    reason: str
    by: str
    on: str


@dataclass(frozen=True)
class RoutesBaseline:
    accepted: tuple[Entry, ...] = ()
    low_score_reasons: tuple[Entry, ...] = ()

    def accepted_paths(self) -> dict[str, Entry]:
        return {e.path: e for e in self.accepted}

    def reason_paths(self) -> dict[str, Entry]:
        return {e.path: e for e in self.low_score_reasons}


def _entries(
    path: Path, data: dict[str, Any], key: str, by_key: str, on_key: str
) -> tuple[Entry, ...]:
    raw = data.get(key, [])
    if not isinstance(raw, list):
        raise RoutesError(f"{path}: `{key}` must be a list")
    out: list[Entry] = []
    seen: set[str] = set()
    for i, item in enumerate(raw):
        place = f"{path}: {key}[{i}]"
        if not isinstance(item, dict):
            raise RoutesError(f"{place} is not an object")
        bad = sorted(set(item) - {"path", "reason", by_key, on_key})
        if bad:
            raise RoutesError(f"{place} has unknown key(s): {', '.join(bad)}")
        values: dict[str, str] = {}
        for field_name in ("path", "reason", by_key, on_key):
            value = item.get(field_name)
            if not isinstance(value, str) or not value.strip():
                raise RoutesError(f'{place}: missing or empty "{field_name}" (got {show(value)})')
            values[field_name] = value
        try:
            parse_date(values[on_key], f"{place}: {on_key}")
        except RiskratedError as exc:
            raise RoutesError(str(exc)) from exc
        norm = normalize(values["path"])
        if norm in seen:
            raise RoutesError(f"{place}: {norm!r} is listed twice")
        seen.add(norm)
        out.append(Entry(norm, values["reason"], values[by_key], values[on_key]))
    return tuple(out)


def load_baseline(path: Path) -> RoutesBaseline:
    """The sidecar, or an empty one when the file does not exist."""
    if not path.is_file():
        return RoutesBaseline()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RoutesError(f"{path}: cannot read routes baseline: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != BASELINE_SCHEMA:
        raise RoutesError(f"{path}: not a {BASELINE_SCHEMA!r} file (top-level `schema` is wrong)")
    if data.get("schema_version") != 1 or isinstance(data.get("schema_version"), bool):
        raise RoutesError(f"{path}: `schema_version` must be 1")
    unknown = sorted(set(data) - {"schema", "schema_version", "accepted", "low_score_reasons"})
    if unknown:
        raise RoutesError(f"{path}: unknown key(s): {', '.join(unknown)}")
    return RoutesBaseline(
        accepted=_entries(path, data, "accepted", "accepted_by", "accepted_on"),
        low_score_reasons=_entries(path, data, "low_score_reasons", "recorded_by", "recorded_on"),
    )


def write_baseline(path: Path, baseline: RoutesBaseline) -> None:
    def dump(entries: tuple[Entry, ...], by_key: str, on_key: str) -> list[dict[str, str]]:
        return [
            {"path": e.path, "reason": e.reason, by_key: e.by, on_key: e.on}
            for e in sorted(entries, key=lambda e: e.path)
        ]

    document = {
        "schema": BASELINE_SCHEMA,
        "schema_version": 1,
        "accepted": dump(baseline.accepted, "accepted_by", "accepted_on"),
        "low_score_reasons": dump(baseline.low_score_reasons, "recorded_by", "recorded_on"),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
