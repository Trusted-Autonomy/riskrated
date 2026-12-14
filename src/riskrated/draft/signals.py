"""Independent signals on a draft's domain, and the status code computes from them.

A draft carries the model's PRIMARY domain and an optional SECONDARY one. Two more signals can
say whether that pair looks right:

* a hint: a small fixed table from the outcome class to the domain it normally implies. It is a
  hint, not a verdict, and it speaks only when the outcome maps to exactly one domain and that
  domain is in the run's vocabulary (a project's own domains get no hint);
* the optional TypedAsk domain check (`domaincheck.py`).

`domain_status` is computed here, never by a model:

    agreed       every extra signal (hint, check) is the primary or the secondary
    needs-human  some extra signal is neither: a person decides (`rr draft resolve`)
    model-only   no extra signal exists, so only the model has spoken
    resolved     a person has decided (set by `resolution.py`, never by this module)

Nothing here changes the model's primary or secondary. The signals and the reason are recorded in
a `domain_signals` block so a reviewer sees why. A status is bookkeeping for review. It is not
evidence that the domain is right.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import Any

AGREED = "agreed"
NEEDS_HUMAN = "needs-human"
MODEL_ONLY = "model-only"
RESOLVED = "resolved"
STATUSES = (AGREED, NEEDS_HUMAN, MODEL_ONLY, RESOLVED)

# Outcome class id -> the domain(s) it normally implies, for the outcomes the shipped profiles
# (`generic-software`, `web-service`) define. A hint fires only for a ONE-domain entry. An entry
# with two domains records a real tie between neighbours, so it gives no hint: a person or the
# model decides. An outcome missing here (wrong-result, data-loss-or-corruption, safety-harm, or
# any outcome a project adds) gives no hint. The codes are the eight shipped domains and are used
# only when a run's vocabulary has that code.
OUTCOME_DOMAIN_HINTS: Mapping[str, tuple[str, ...]] = {
    "financial-loss": ("FIN",),
    "unauthorized-access": ("SEC",),
    "cross-tenant-access": ("SEC",),
    "account-takeover": ("SEC",),
    "audit-trail-loss": ("AUD",),
    "legal-or-regulatory-breach": ("COMP",),
    "unavailability": ("AVAIL",),
    "data-exposure": ("SEC", "COMP"),
    "personal-data-exposure": ("SEC", "COMP"),
    "data-subject-rights-failure": ("COMP",),
    "abuse-of-resources": ("SEC", "AVAIL"),
    "third-party-compromise": ("SEC", "PROC"),
}
HINT_NOTE = "a hint from a fixed outcome table, not a verdict"

# Why each two-domain outcome gives no hint. One line each, plain words. This is the single source
# for the explained file (`no_hint_note`) and for the table in docs/domains.md, which a test keeps
# in step. Every two-domain entry of OUTCOME_DOMAIN_HINTS needs one, and only those.
TIE_REASONS: Mapping[str, str] = {
    "data-exposure": (
        "A leak can be an access-control failure or a breach of a privacy rule, "
        "and the outcome name does not say which."
    ),
    "personal-data-exposure": (
        "Personal data seen by the wrong person can be an access-control failure or a breach of "
        "a privacy rule, and the outcome name does not say which."
    ),
    "abuse-of-resources": (
        "Abuse can be someone misusing access or plain exhaustion of capacity, "
        "and the outcome name does not say which."
    ),
    "third-party-compromise": (
        "A compromised supplier can be a security failure or a gap in how suppliers and "
        "dependencies are chosen and reviewed, and the outcome name does not say which."
    ),
}
# Outcomes that are not in the table at all give no hint for a different reason: no domain owns
# them (wrong-result, data-loss-or-corruption, safety-harm), or the project added them.
NOT_IN_TABLE_REASON = "this outcome has no fixed owner domain, so no table decides it."


def no_hint_note(outcome: str | None) -> str | None:
    """One line for a draft whose outcome gives no domain hint, else None: no outcome stated, or
    an outcome with a one-domain hint. For a two-domain tie it names both domains and says why."""
    if not outcome:
        return None
    codes = OUTCOME_DOMAIN_HINTS.get(outcome)
    if codes is None:
        return f"No domain hint: {NOT_IN_TABLE_REASON} A person should check the domain."
    if len(codes) == 1:
        return None
    return (
        f"No domain hint: this outcome sits between {' and '.join(codes)}, so no fixed table "
        f"decides it. {TIE_REASONS[outcome]} A person should check the domain."
    )

PRIMARY = "primary"
SECONDARY = "secondary"
NEITHER = "neither"


def hint_domain(outcome: str | None, vocabulary_ids: Collection[str]) -> str | None:
    """The one domain the outcome normally implies, or None (no entry, a tie between two
    domains, or a code this run does not allow)."""
    if outcome is None:
        return None
    codes = OUTCOME_DOMAIN_HINTS.get(outcome, ())
    if len(codes) == 1 and codes[0] in vocabulary_ids:
        return codes[0]
    return None


def _match(code: str | None, domain: str, secondary: str | None) -> str | None:
    if code is None:
        return None
    if code == domain:
        return PRIMARY
    if secondary is not None and code == secondary:
        return SECONDARY
    return NEITHER


def check_match(check: Mapping[str, Any] | None, domain: str, secondary: str | None) -> str | None:
    """Which of the model's picks a domain check answered with: `primary`, `secondary` or
    `neither`; None when there is no answer. For the yes/no form a yes to the primary is a
    primary match and, when the primary got a no, a yes to the secondary is a secondary match."""
    if not check or check.get("status") != "answered":
        return None
    if check.get("form") == "choice":
        answer = check.get("answer")
        return _match(answer if isinstance(answer, str) else "", domain, secondary)
    if check.get("answer") is True:
        return PRIMARY
    if secondary is not None and check.get("secondary_answer") is True:
        return SECONDARY
    return NEITHER


def _check_said(check: Mapping[str, Any], matched: str, secondary: str | None) -> str:
    if check.get("form") == "choice":
        return f"answered {check.get('answer')}"
    if matched == SECONDARY:
        return f"said no to the primary and yes to {secondary}"
    return "said yes" if matched == PRIMARY else "said no"


def domain_signals(
    proposal: Mapping[str, Any], vocabulary_ids: Collection[str]
) -> dict[str, Any] | None:
    """The `domain_signals` block for one proposal; None when it carries no domain."""
    domain = proposal.get("domain")
    if not domain:
        return None
    secondary = proposal.get("secondary_domain")
    hint_code = hint_domain(proposal.get("outcome"), vocabulary_ids)
    hint_matched = _match(hint_code, domain, secondary)
    check = proposal.get("domain_check")
    check_matched = check_match(check, domain, secondary)

    off: list[str] = []
    ok: list[str] = []
    if hint_code is not None and hint_matched is not None:
        (off if hint_matched == NEITHER else ok).append(f"hint {hint_code}")
    if check_matched is not None and check is not None:
        said = _check_said(check, check_matched, secondary)
        (off if check_matched == NEITHER else ok).append(f"check {said}")
    picks = domain + (f" or {secondary}" if secondary else "")
    if off:
        status = NEEDS_HUMAN
        reason = f"outside the model's picks ({picks}): " + "; ".join(off)
        if ok:
            reason += ". Inside: " + "; ".join(ok)
    elif ok:
        status = AGREED
        reason = f"every extra signal is {picks}: " + "; ".join(ok)
    else:
        status = MODEL_ONLY
        reason = "no extra signal: no one-domain outcome hint and no domain check answered"
    return {
        "model": {"domain": domain, "secondary_domain": secondary},
        "hint": None if hint_code is None else {
            "outcome": proposal.get("outcome"), "domain": hint_code, "matches": hint_matched,
            "note": HINT_NOTE,
        },
        "check": None if check is None or check_matched is None else {
            "form": check.get("form"), "answer": check.get("answer"), "matches": check_matched,
        },
        "status": status,
        "reason": reason,
    }


def apply_signals(proposal: dict[str, Any], vocabulary_ids: Collection[str]) -> None:
    """Set `domain_signals` and `domain_status` on a proposal, in place. A resolved proposal keeps
    the status `resolved`; its signals are still refreshed, so the reviewer sees what they were."""
    signals = domain_signals(proposal, vocabulary_ids)
    if signals is None:
        return
    proposal["domain_signals"] = signals
    if proposal.get("domain_status") != RESOLVED:
        proposal["domain_status"] = signals["status"]


def vocabulary_ids_of(doc: Mapping[str, Any]) -> list[str]:
    """The domain codes a drafts file was written under; empty for a file from before domains."""
    vocab = doc.get("domains") or {}
    return [d["id"] for d in vocab.get("domains", ())]


def effective_domains(proposal: Mapping[str, Any]) -> tuple[str | None, str | None]:
    """The (primary, secondary) a register row should use: a person's resolution when there is
    one, else the model's pick."""
    resolution = proposal.get("domain_resolution")
    if resolution:
        return resolution["domain"], resolution.get("secondary_domain")
    return proposal.get("domain"), proposal.get("secondary_domain")
