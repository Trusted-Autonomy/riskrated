"""Gap dispositions linked to the register (plan 02 task T15).

A *static gap* is something the lock says cannot be closed by writing one more vector test:

* ``uncovered-condition``      a condition has no required independence pair;
* ``unknown-feasibility-pair`` a required pair rests on a vector whose feasibility is unknown;
* ``infeasible-vector``        a selected vector is infeasible by coupling;
* ``unanalyzable-decision``    an in-scope decision the engine could not analyze.

Each gap needs a disposition record with exactly one kind:

* ``requirement-test-added``  a real test was written (names it in ``test``);
* ``dead-or-deactivated-code`` the code or branch cannot run (``reachability_argument``);
* ``derived-requirement``     the behaviour is real but no requirement states it yet
                              (``requirement_id`` of the new/derived requirement);
* ``waived``                  a recorded decision not to close the gap (``expires`` is required, an
                              expired waiver fails again).

The trace gate (`rr trace`) reads the same file and the same record shape for one more key,
``<decision id>#trace:database-evaluated`` (kind ``waived`` only, plus ``expires`` and
``source_hash``); see `riskrated.tracing.gate`.

Every record carries ``register_row`` (the register row it is linked to), ``reviewer``, ``date``,
``independence`` (what the reviewer says about their independence from the code and tests) and
``justification``. File: ``riskrated.dispositions.json``, schema provisional v1:

    {"schema_version": 1, "schema_status": "provisional", "dispositions": [{...}]}

`rr scan --check --dispositions FILE` fails on a gap with no record, an invalid or duplicate
record, a record for a gap that no longer exists, and an expired waiver. The register link is
verified only when a register is supplied. riskrated does not judge whether a justification is
*good*; it only refuses a missing, malformed, stale or expired one. Reviewer and independence
statements are self-declared and not authenticated.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from riskrated.decisions.drift import rows_for
from riskrated.decisions.lockfile import Lock
from riskrated.decisions.scan import Finding
from riskrated.register import Row

DISPOSITIONS_FILENAME = "riskrated.dispositions.json"
SCHEMA_VERSION = 1
KINDS = (
    "requirement-test-added",
    "dead-or-deactivated-code",
    "derived-requirement",
    "waived",
)
_COMMON = ("gap", "kind", "register_row", "reviewer", "date", "independence", "justification")
_KIND_FIELD = {
    "requirement-test-added": "test",
    "dead-or-deactivated-code": "reachability_argument",
    "derived-requirement": "requirement_id",
    "waived": "expires",
}
# Kinds of the mutation gate (`rr check mutation`): a surviving mutant is either shown to be
# behaviour-preserving (`equivalent-mutant`, with the argument and the decision hash reviewed)
# or waived with an expiry. `rr scan` never accepts `equivalent-mutant` on a lock gap.
MUTANT_KINDS = ("equivalent-mutant", "waived")
MUTANT_FIELDS: dict[str, tuple[str, ...]] = {
    "equivalent-mutant": ("equivalence_argument", "source_hash"),
    "waived": ("expires",),
}
SCAN_FIELDS: dict[str, tuple[str, ...]] = {kind: (name,) for kind, name in _KIND_FIELD.items()}
# Gap-key fragments owned by the gates that are not `rr scan`: records carrying them are
# answered by `rr check authz` / `rr check mutation` / `rr trace` and are not orphans for `rr scan`.
AUTHZ_KEY_FRAGMENT = "#authz:"
MUTANT_KEY_FRAGMENT = "#mutant:"
TRACE_KEY_FRAGMENT = "#trace:"
# Kinds of the trace gate (`rr trace`): the one waivable class is a decision the Python tracer
# cannot observe because the database evaluates it (`database-evaluated`). The record's key is
# `<decision id>#trace:database-evaluated`; `source_hash` pins it to the decision's current text.
TRACE_KINDS = ("waived",)
TRACE_FIELDS: dict[str, tuple[str, ...]] = {"waived": ("expires", "source_hash")}
# A waiver may not run further than this many days past the day it is checked, so no waiver can
# be written once and forgotten; renewing one is a reviewed edit of the dispositions file.
MAX_WAIVER_DAYS = 180
# `source_hash` pins are accepted as a prefix of at least this many hex digits.
MIN_HASH_PIN = 8


class DispositionError(ValueError):
    """The disposition file is unreadable or has the wrong shape."""


@dataclass(frozen=True, slots=True)
class Gap:
    key: str
    decision_id: str
    kind: str
    detail: str
    path: str
    function: str


def gaps_from_lock(lock: Lock) -> list[Gap]:
    gaps: list[Gap] = []
    for e in lock.decisions:
        did, path, func = str(e["id"]), str(e["path"]), str(e["function"])
        if not e.get("analyzable", True):
            gaps.append(
                Gap(
                    f"{did}#decision",
                    did,
                    "unanalyzable-decision",
                    str(e.get("unanalyzable_reason", "")),
                    path,
                    func,
                )
            )
            continue
        for u in e.get("uncovered_conditions", ()):
            gaps.append(
                Gap(
                    f"{did}#{u['condition']}",
                    did,
                    "uncovered-condition",
                    f"{u['condition']}: {u['reason']}",
                    path,
                    func,
                )
            )
        for p in e.get("required_pairs", ()):
            if p.get("uses_unknown_feasibility"):
                gaps.append(
                    Gap(
                        f"{did}#pair:{p['condition']}",
                        did,
                        "unknown-feasibility-pair",
                        f"pair for {p['condition']} ({p['true_vector']}/{p['false_vector']}) "
                        "depends on a vector of unknown feasibility",
                        path,
                        func,
                    )
                )
        for v in e.get("vectors", ()):
            if v.get("feasibility") == "infeasible-by-coupling":
                gaps.append(
                    Gap(
                        f"{did}#{v['id']}",
                        did,
                        "infeasible-vector",
                        f"{v['id']} is infeasible by coupling: {v.get('note', '')}",
                        path,
                        func,
                    )
                )
    return sorted(gaps, key=lambda g: g.key)


def load_dispositions(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise DispositionError(f"{path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise DispositionError(f"{path}: expected an object with schema_version {SCHEMA_VERSION}")
    records = data.get("dispositions")
    if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
        raise DispositionError(f"{path}: `dispositions` must be a list of objects")
    return records


def template_record(gap: Gap) -> dict[str, Any]:
    """A fill-in record for a gap. Deliberately invalid until a human completes it."""
    return {
        "gap": gap.key,
        "kind": "",
        "register_row": "",
        "reviewer": "",
        "date": "",
        "independence": "",
        "justification": "",
    }


def _parse_date(text: object) -> date | None:
    try:
        return date.fromisoformat(str(text))
    except ValueError:
        return None


def check_dispositions(
    lock: Lock,
    records: Sequence[Mapping[str, Any]],
    rows: Sequence[Row] | None = None,
    path_prefix: str = "",
    today: date | None = None,
) -> list[Finding]:
    return evaluate_dispositions(lock, records, rows, path_prefix, today)[0]


def evaluate_dispositions(
    lock: Lock,
    records: Sequence[Mapping[str, Any]],
    rows: Sequence[Row] | None = None,
    path_prefix: str = "",
    today: date | None = None,
) -> tuple[list[Finding], set[str]]:
    """Findings plus the gap keys that carry a complete, in-date disposition."""
    gaps = {g.key: g for g in gaps_from_lock(lock)}
    scan_records = [r for r in records if not is_foreign_key(str(r.get("gap", "")))]
    findings, accepted, seen = evaluate_records(
        scan_records,
        gaps,
        KINDS,
        SCAN_FIELDS,
        rows,
        path_prefix,
        today,
        orphan_hint="no such gap in the lock (decision removed, changed, or the gap closed)",
    )
    for key, gap in gaps.items():
        if key not in seen:
            findings.append(
                Finding(
                    "gap-without-disposition",
                    gap.decision_id,
                    f"gap `{key}` ({gap.kind}: {gap.detail}) has no disposition record; give it "
                    f"exactly one of: {', '.join(KINDS)}",
                )
            )
    return findings, accepted


def is_foreign_key(key: str) -> bool:
    """A gap key owned by the authz, mutation or trace gate (not a `rr scan` lock gap)."""
    return TRACE_KEY_FRAGMENT in key or AUTHZ_KEY_FRAGMENT in key or MUTANT_KEY_FRAGMENT in key


def evaluate_records(
    records: Sequence[Mapping[str, Any]],
    gaps: Mapping[str, Gap],
    kinds: Sequence[str],
    kind_fields: Mapping[str, tuple[str, ...]],
    rows: Sequence[Row] | None = None,
    path_prefix: str = "",
    today: date | None = None,
    *,
    orphan_hint: str,
) -> tuple[list[Finding], set[str], set[str]]:
    """Validate `records` against the live `gaps`.

    Returns (findings, keys with a complete in-date record, keys that had any record). A record
    whose key is not a live gap is an orphan; a missing gap-without-record finding is the
    caller's business (each gate words it differently). Messages are unchanged from the original
    `rr scan` evaluator so its output stays byte-identical.
    """
    today = today or date.today()
    by_row = {r.id: r for r in rows} if rows is not None else {}
    findings: list[Finding] = []
    accepted: set[str] = set()
    seen: set[str] = set()
    for i, rec in enumerate(records, start=1):
        key = str(rec.get("gap", ""))
        label = f"disposition #{i} for gap `{key}`"
        problems: list[str] = []
        for field in _COMMON:
            if not str(rec.get(field, "")).strip():
                problems.append(f"missing `{field}`")
        kind = str(rec.get("kind", ""))
        if kind and kind not in kinds:
            problems.append(f"unknown kind `{kind}` (one of {', '.join(kinds)})")
        for extra in kind_fields.get(kind, ()):
            if not str(rec.get(extra, "")).strip():
                problems.append(f"kind `{kind}` needs `{extra}`")
        if rec.get("date") and _parse_date(rec["date"]) is None:
            problems.append("`date` is not an ISO date (YYYY-MM-DD)")
        if key in seen:
            problems.append("a second record for the same gap; a gap has exactly one disposition")
        seen.add(key)
        gap = gaps.get(key)
        if gap is None:
            findings.append(
                Finding(
                    "orphaned-disposition",
                    key.split("#")[0] or "-",
                    f"{label}: {orphan_hint}; remove or re-issue the record",
                )
            )
            continue
        if rows is not None and str(rec.get("register_row", "")).strip():
            row = by_row.get(str(rec["register_row"]))
            if row is None:
                problems.append(f"register row `{rec['register_row']}` is not in the register")
            elif row not in rows_for(rows, gap.path, gap.function, path_prefix):
                problems.append(
                    f"register row `{row.id}` does not list this decision's file or function in "
                    "implementation[]"
                )
        if problems:
            findings.append(
                Finding("invalid-disposition", gap.decision_id, f"{label}: {'; '.join(problems)}")
            )
            continue
        if kind == "waived":
            expires = _parse_date(rec["expires"])
            if expires is None:
                findings.append(
                    Finding(
                        "invalid-disposition",
                        gap.decision_id,
                        f"{label}: `expires` is not an ISO date",
                    )
                )
                continue
            if expires < today:
                findings.append(
                    Finding(
                        "expired-waiver",
                        gap.decision_id,
                        f"{label}: waiver expired {expires.isoformat()}; close or renew it",
                    )
                )
                continue
        accepted.add(key)
    return findings, accepted, seen
