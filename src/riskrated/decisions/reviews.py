"""Review records for lock changes (plan 02 task T14).

``rr scan --update`` recomputes the lock and the vectors, but a lock change only means something if
a human looked at it. So an update that changes the lock bytes must name its reviewer, and writes a
record next to the lock:

    <lock directory>/riskrated.decisions.reviews/<UTC time>-<lock sha256[:12]>.json

The record carries the reviewer, the time, the scope the lock was built with, the lock's SHA-256
(and the previous lock's), and the list of findings the reviewer was shown ("re-review list").
``rr scan --check`` fails (``lock-unreviewed``) when no record names the current lock's SHA-256, so
a hand-edited or unreviewed lock cannot pass CI.

Limits, stated plainly: the reviewer name is whatever the invoking user typed, and a record is a
JSON file anyone with write access can create. This is bookkeeping that makes an unreviewed
change visible, not an authenticated signature. ``--update`` never edits tests, waivers or
dispositions. Schema: provisional v1.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from riskrated.decisions.scan import Finding

REVIEWS_DIRNAME = "riskrated.decisions.reviews"
SCHEMA_VERSION = 1
ATTESTATION = (
    "Reviewer identity is self-declared by the user who ran `rr scan --update`; it is not "
    "authenticated. `--update` changes only the lock and this record, never tests, waivers or "
    "dispositions."
)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def reviews_dir(lock_path: Path) -> Path:
    return lock_path.parent / REVIEWS_DIRNAME


def build_record(
    *,
    reviewer: str,
    reviewed_at: datetime,
    lock_text: str,
    previous_lock_text: str | None,
    scope: Sequence[Mapping[str, Any]],
    findings: Sequence[Finding],
    in_scope: int,
    excluded: int,
    lock_name: str,
) -> dict[str, Any]:
    review_list = [
        {
            "kind": f.kind,
            "id": f.decision_id,
            "message": f.message,
            "downstream": list(f.downstream),
        }
        for f in findings
    ]
    if previous_lock_text is None:
        review_list.insert(
            0,
            {
                "kind": "initial-lock",
                "id": "-",
                "message": f"first lock: all {in_scope} in-scope decision(s) need a first review",
                "downstream": [],
            },
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "schema_status": "provisional",
        "reviewer": reviewer,
        "reviewed_at": reviewed_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "lock": lock_name,
        "lock_sha256": sha256_text(lock_text),
        "previous_lock_sha256": sha256_text(previous_lock_text) if previous_lock_text else None,
        "scope": {
            "entries": [dict(s) for s in scope],
            "in_scope_decisions": in_scope,
            "excluded_decisions": excluded,
        },
        "re_review": review_list,
        "attestation": ATTESTATION,
    }


def write_record(lock_path: Path, record: Mapping[str, Any]) -> Path:
    directory = reviews_dir(lock_path)
    directory.mkdir(parents=True, exist_ok=True)
    stamp = str(record["reviewed_at"]).replace("-", "").replace(":", "")
    path = directory / f"{stamp}-{str(record['lock_sha256'])[:12]}.json"
    path.write_text(json.dumps(record, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return path


def find_record(lock_path: Path, lock_text: str) -> tuple[dict[str, Any] | None, list[str]]:
    """The valid review record naming this lock's SHA-256, plus problems found while looking
    (unreadable files, records with an empty reviewer)."""
    want = sha256_text(lock_text)
    problems: list[str] = []
    directory = reviews_dir(lock_path)
    if not directory.is_dir():
        return None, problems
    for file in sorted(directory.glob("*.json")):
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            problems.append(f"{file.name}: unreadable ({exc})")
            continue
        if not isinstance(data, dict) or data.get("lock_sha256") != want:
            continue
        if not str(data.get("reviewer", "")).strip() or not data.get("reviewed_at"):
            problems.append(f"{file.name}: names this lock but has no reviewer or time")
            continue
        return data, problems
    return None, problems
