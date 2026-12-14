"""Per-row ratings, read from the register file next to what `load_register` already parsed.

The 1a loader (`legacy-v0`) deliberately knows only the legacy fields. The scoring fields of
plan 01 5.3 are an additive, optional block on the same rows (provisional v1):

    impact_class   I1..I4          likelihood     1..5 (the legacy field)
    detectability  1..3            impact         1..5 (the legacy field)
    rater          who rated       rated_on       YYYY-MM-DD
    rationale      why             tier, band     optional; DERIVED values are never trusted:
                                                  a declared value that disagrees is a finding

Phase 7 schema hooks (plan 09 4.3), parsed and shape-checked here, enforced nowhere yet:

    classification  open object keyed by a pack's input names; legacy likelihood and impact
                    are one instance of it
    clauses         list of clause ids the row is linked to
    evidence        list of {kind, ref, layer, period: {start, end}}; `period` dates are ISO

This module re-parses the register file the loader already accepted (the content hash must be
the one the loader saw) rather than widening the shared `Row` dataclass, so that the 1a code
path stays untouched.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from ..errors import RegisterError
from ..register import PROVISIONAL, Register, _compose, _row_lines


@dataclass(frozen=True)
class Rating:
    id: str
    line: int
    score: int
    likelihood: int | None
    impact: int | None
    impact_class: str | None
    detectability: int | None
    rater: str | None
    rated_on: str | None
    rationale: str | None
    declared_tier: str | None
    declared_band: str | None
    classification: dict[str, Any] | None
    clauses: tuple[str, ...]
    evidence_periods: tuple[tuple[str, str, str | None], ...]


def _iso(value: object) -> str | None:
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, str):
        try:
            return date.fromisoformat(value).isoformat()
        except ValueError:
            return None
    return None


class _RowReader:
    def __init__(self, path: Path, row: dict[str, Any], line: int, key_lines: dict[str, int]):
        self.path = path
        self.row = row
        self.line = line
        self.key_lines = key_lines
        self.rid: str = row["id"]

    def fail(self, key: str, message: str) -> RegisterError:
        line = self.key_lines.get(key, self.line)
        return RegisterError(self.path, line, f"{self.rid}: {message}")

    def string(self, key: str) -> str | None:
        value = self.row.get(key)
        if value is None:
            return None
        if isinstance(value, date):
            return value.isoformat()
        if not isinstance(value, str):
            raise self.fail(key, f"`{key}` must be a string, got {type(value).__name__}")
        return value

    def integer(self, key: str) -> int | None:
        value = self.row.get(key)
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise self.fail(key, f"`{key}` must be an integer, got {value!r}")
        return value

    def classification(self) -> dict[str, Any] | None:
        value = self.row.get("classification")
        if value is None:
            return None
        if not isinstance(value, dict) or not all(
            isinstance(k, str) and isinstance(v, str | int | float | bool) for k, v in value.items()
        ):
            raise self.fail("classification", "`classification` must map input names to scalars")
        return dict(value)

    def clauses(self) -> tuple[str, ...]:
        value = self.row.get("clauses")
        if value is None:
            return ()
        if not isinstance(value, list) or not all(isinstance(c, str) and c.strip() for c in value):
            raise self.fail("clauses", "`clauses` must be a list of non-empty strings")
        return tuple(value)

    def periods(self) -> tuple[tuple[str, str, str | None], ...]:
        value = self.row.get("evidence")
        if value is None:
            return ()
        if not isinstance(value, list) or not all(isinstance(e, dict) for e in value):
            raise self.fail("evidence", "`evidence` must be a list of mappings")
        out: list[tuple[str, str, str | None]] = []
        for entry in value:
            period = entry.get("period")
            if period is None:
                continue
            start = _iso(period.get("start")) if isinstance(period, dict) else None
            end = _iso(period.get("end")) if isinstance(period, dict) else None
            bad_end = isinstance(period, dict) and period.get("end") is not None and end is None
            if (
                start is None
                or bad_end
                or set(period) - {"start", "end"}
                or (end is not None and end < start)
            ):
                raise self.fail(
                    "evidence",
                    "evidence `period` must be {start: YYYY-MM-DD, end: YYYY-MM-DD (optional, "
                    "not before start)}",
                )
            out.append((str(entry.get("ref", "")), start, end))
        return tuple(out)


def read_ratings(register: Register) -> dict[str, Rating]:
    """Ratings by row id, in the register's order. Wrong *types* are register errors (exit 2);
    wrong *values* (a class that does not exist, a missing rater) are gate findings."""
    raw = register.path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != register.sha256:
        raise RegisterError(register.path, None, "register changed on disk while it was read")
    node, data = _compose(register.path, raw.decode("utf-8"))
    out: dict[str, Rating] = {}
    for row, (line, key_lines) in zip(data, _row_lines(node), strict=True):
        if isinstance(row, dict) and row.get("status") == PROVISIONAL:
            continue  # model drafted, not rated: never a rating
        r = _RowReader(register.path, row, line, key_lines)
        out[r.rid] = Rating(
            id=r.rid,
            line=line,
            score=row["score"],
            likelihood=r.integer("likelihood"),
            impact=r.integer("impact"),
            impact_class=r.string("impact_class"),
            detectability=r.integer("detectability"),
            rater=r.string("rater"),
            rated_on=r.string("rated_on"),
            rationale=r.string("rationale"),
            declared_tier=r.string("tier"),
            declared_band=r.string("band"),
            classification=r.classification(),
            clauses=r.clauses(),
            evidence_periods=r.periods(),
        )
    return out
