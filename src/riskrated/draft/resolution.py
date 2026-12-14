"""A person settles the domain of a draft: `rr draft resolve`.

The model's `domain` and `secondary_domain` are never edited. A resolution is written next to
them as `domain_resolution` (who, when, why), the status becomes `resolved`, and what a register
row would use changes with it: `draft_row.domain`, `draft_row.id` and `suggested_id` follow the
resolved primary. `signals.effective_domains` is how anything that writes a register row reads
the domain. Both domains must come from the file's own closed vocabulary.

The suggested id is recomputed for the one draft that changes: the register's highest number for
that domain, or the highest suggested id of any other proposal in the file for it, plus one. A
draft already holding an id with the right prefix keeps it, so resolving twice changes nothing.
"""

from __future__ import annotations

import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .domains import ID_RE
from .model import DraftError
from .signals import RESOLVED, apply_signals, vocabulary_ids_of

UNKNOWN_PERSON = "unknown"


@dataclass(frozen=True)
class Decision:
    """One person's choice for one draft. `secondary_domain=None` means no secondary;
    `keep_secondary` means: keep the model's secondary unless it equals the new primary."""

    draft_id: str
    domain: str
    secondary_domain: str | None = None
    keep_secondary: bool = False
    note: str = ""


def git_user_name() -> str:
    """`git config user.name`, or `unknown` when git or the setting is missing."""
    try:
        out = subprocess.run(  # noqa: S603
            ["git", "config", "user.name"], capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return UNKNOWN_PERSON
    return out.stdout.strip() or UNKNOWN_PERSON


def _next_id(doc: Mapping[str, Any], proposal: Mapping[str, Any], domain: str) -> str | None:
    vocab = doc["domains"]
    if vocab.get("id_scheme") != "prefix-is-domain":
        return None
    by_code = {d["id"]: d for d in vocab["domains"]}
    if domain not in by_code:
        return None
    current = proposal.get("suggested_id")
    match = ID_RE.match(current) if isinstance(current, str) else None
    if match is not None and match["prefix"] == domain:
        return str(current)
    highest = int(by_code[domain].get("highest", 0))
    for other in doc["proposals"]:
        if other is proposal:
            continue
        m = ID_RE.match(other.get("suggested_id") or "")
        if m is not None and m["prefix"] == domain:
            highest = max(highest, int(m["num"]))
    return f"{domain}-{highest + 1:0{int(vocab.get('id_width', 2))}d}"


def _check(doc: Mapping[str, Any], decision: Decision, proposal: Mapping[str, Any]) -> str | None:
    """The secondary the decision ends with, after checking it against the vocabulary."""
    allowed = vocabulary_ids_of(doc)
    where = f"{decision.draft_id}"
    if decision.domain not in allowed:
        raise DraftError(
            f"{where}: domain {decision.domain!r} is not in this file's domain vocabulary "
            f"({', '.join(allowed)})"
        )
    secondary = decision.secondary_domain
    if decision.keep_secondary:
        kept = proposal.get("secondary_domain")
        secondary = kept if kept != decision.domain else None
    if secondary is not None:
        if secondary not in allowed:
            raise DraftError(
                f"{where}: secondary domain {secondary!r} is not in this file's domain "
                f"vocabulary ({', '.join(allowed)})"
            )
        if secondary == decision.domain:
            raise DraftError(f"{where}: the secondary domain must differ from the primary")
    return secondary


def resolve(
    doc: dict[str, Any], decisions: Sequence[Decision], *, by: str, now: datetime | None = None,
) -> list[str]:
    """Record the decisions on `doc` (in place) and return the ids that changed. All decisions are
    checked first: one bad code or unknown draft id changes nothing. A decision equal to the one
    already recorded is left alone, so the time of the first decision is kept."""
    if not doc.get("domains"):
        raise DraftError(
            "this drafts file has no `domains` (it was written by an older riskrated); "
            "there is no domain vocabulary to resolve against"
        )
    by_id = {p["id"]: p for p in doc["proposals"]}
    seen: set[str] = set()
    plan: list[tuple[Decision, dict[str, Any], str | None]] = []
    for d in decisions:
        if d.draft_id not in by_id:
            raise DraftError(
                f"no draft {d.draft_id!r} in this file (ids: {', '.join(by_id) or 'none'})"
            )
        if d.draft_id in seen:
            raise DraftError(f"{d.draft_id}: more than one decision for the same draft")
        seen.add(d.draft_id)
        plan.append((d, by_id[d.draft_id], _check(doc, d, by_id[d.draft_id])))

    stamp = (now or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ")
    changed: list[str] = []
    ids = vocabulary_ids_of(doc)
    for d, p, secondary in plan:
        note = d.note.strip()
        old = p.get("domain_resolution")
        if old and (old["domain"], old.get("secondary_domain"), old.get("note", ""),
                    old["resolved_by"]) == (d.domain, secondary, note, by):
            continue
        p["domain_resolution"] = {
            "domain": d.domain, "secondary_domain": secondary, "resolved_by": by, "at": stamp,
            "note": note,
        }
        p["domain_status"] = RESOLVED
        new_id = _next_id(doc, p, d.domain)
        p["suggested_id"] = new_id
        p["draft_row"]["id"] = new_id
        p["draft_row"]["domain"] = d.domain
        sources = {x["id"]: x.get("source") for x in doc["domains"]["domains"]}
        p["domain_source"] = sources.get(d.domain)
        apply_signals(p, ids)
        changed.append(d.draft_id)
    return changed
