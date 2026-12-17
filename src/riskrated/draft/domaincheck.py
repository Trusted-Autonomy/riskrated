"""An optional second opinion on a draft's domain, from a TypedAsk Decider on this machine.

The model that drafts a risk also files it under a domain. This step asks a local Decider server
a closed question about each draft and records whether its answer agrees:

    choice  "Which domain does this risk belong to?"         allowed answers: the domain codes
    yesno   "Is <DOMAIN> the correct domain for this risk?"  a typed boolean on the model's pick

It reuses `riskrated.review.backend.DeciderBackend` and the wire format `rr review` already
speaks (choice and bool schemas, strict reply validation, loopback only, plain http, no proxy, no
redirect, no retry). One choice question and one yes/no question were answered correctly by a real
local Decider server (one model, one run); the tests use a local test double.

What it never does: change the model's `domain` or `secondary_domain`, change a register id, or
reach the gate. The check AGREES when its answer is the model's primary or its secondary (and
`matches` records which); anything else is a disagreement. It is recorded on the proposal
(`domain_check.agrees`), feeds the `domain_status` (`signals.py`) and is shown by `rr draft show`;
a person decides. Egress: only the draft's own text (title, harm, mechanism, outcome) and the
domain definitions go to the loopback server, after the same secret scrub as a model request. No
project file is sent, so `[llm].allow_paths` is not involved and stays default deny for
everything else.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from riskrated.errors import ConfigError
from riskrated.llm.egress import scrub
from riskrated.review.backend import (
    Answer,
    Backend,
    BackendProtocolError,
    BackendUnavailable,
    DeciderBackend,
    build_backend,
)
from riskrated.review.questions import Schema
from riskrated.review.settings import DEFAULT_TIMEOUT_SECONDS, DEFAULT_URL, validate_loopback_url

from .model import DraftError
from .signals import PRIMARY, SECONDARY, apply_signals, check_match

VIA = "typedask"
FORMS = ("choice", "yesno")
QUESTION_CHOICE = "Which domain does this risk belong to?"
UNVERIFIED = (
    "The Decider wire format was checked against one real TypedAsk server (one model, one run, "
    "one choice and one yes/no question); this check ran against whatever answered on the "
    "loopback address. Advisory only: it never changes the model's domain."
)


def question_yesno(code: str) -> str:
    return f"Is {code} the correct domain for this risk?"


def _question(form: str, domain: str) -> str:
    return QUESTION_CHOICE if form == "choice" else question_yesno(domain)


@dataclass(frozen=True)
class CheckSettings:
    url: str = DEFAULT_URL
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    model_label: str = ""
    form: str = "choice"
    backend: str = "decider"  # "decider" or "typedask", from [review].backend
    serve_script: str | None = None
    startup_timeout_seconds: float = 60.0


@dataclass
class CheckSummary:
    asked: int = 0
    agreed: int = 0
    agreed_secondary: int = 0  # of `agreed`, those that answered the model's secondary domain
    disagreed: int = 0
    errors: int = 0  # the server answered, but not in a valid form
    unavailable: int = 0  # the server could not be reached; every later draft is unchecked too
    skipped: int = 0  # already checked (and not redone), or carrying no domain
    aborted: str | None = None
    disagreements: list[tuple[str, str, str]] = field(default_factory=list)  # id, model, answer

    def describe(self) -> str:
        agreed = f"{self.agreed} agree" + (
            f" ({self.agreed_secondary} with the secondary)" if self.agreed_secondary else "")
        parts = [agreed, f"{self.disagreed} disagree"]
        if self.errors:
            parts.append(f"{self.errors} answer(s) rejected as invalid")
        if self.unavailable:
            parts.append(f"{self.unavailable} not checked (server unavailable)")
        if self.skipped:
            parts.append(f"{self.skipped} skipped")
        return (
            f"domain check via TypedAsk ({', '.join(parts)}); advisory, the model's domain is "
            "unchanged"
        )


def make_backend(settings: CheckSettings) -> Backend:
    """A Decider client for `settings`. The URL must be loopback plain http; refused otherwise."""
    try:
        validate_loopback_url(settings.url)
    except ConfigError as exc:
        raise DraftError(
            f"domain check: the Decider URL {settings.url!r} is refused. It must be plain http "
            "to this machine (127.0.0.1, ::1 or localhost), so that nothing leaves it. "
            "Set --typedask-url (or [review].url) to such an address."
        ) from exc
    if settings.backend == "typedask":
        return _LazyTypedAsk(settings)
    return DeciderBackend(settings.url, settings.timeout_seconds, settings.model_label)


class _LazyTypedAsk:
    """The typed-ask backend, built on the first question. A `--dry-run` never asks, so it never
    starts a model server; a configured `serve_script` is started only when something is asked.
    A server it started is stopped when rr exits."""

    kind = "typedask"

    def __init__(self, settings: CheckSettings) -> None:
        self._settings = settings
        self._inner: Backend | None = None

    def _get(self) -> Backend:
        if self._inner is None:
            s = self._settings
            # BackendUnavailable propagates: the check loop records it and stops asking
            self._inner = build_backend(
                "typedask", s.url, s.timeout_seconds, s.model_label,
                serve_script=s.serve_script, startup_timeout_seconds=s.startup_timeout_seconds,
            )
        return self._inner

    def ask(self, question: str, context: str, schema: Schema) -> Answer:
        return self._get().ask(question, context, schema)

    def ask_many(
        self, context: str, items: Sequence[tuple[str, Schema]]
    ) -> list[Answer | BackendProtocolError]:
        return self._get().ask_many(context, items)


def build_context(proposal: dict[str, Any], domains: Sequence[dict[str, Any]]) -> str:
    """The text the Decider sees: the draft's own words and the domain definitions."""
    row = proposal["draft_row"]
    lines = [
        f"Risk: {row['description']}",
        f"How it happens: {proposal['mechanism']}",
        f"Outcome: {proposal['outcome']}",
        "",
        "Domains (each code with its definition):",
    ]
    lines += [f"- {d['id']}: {d['definition']}" for d in domains]
    text, _ = scrub("\n".join(lines))
    return text


def _record(
    proposal: dict[str, Any], form: str, question: str, *, answer: bool | str | None,
    agrees: bool | None, status: str, model_id: str = "", confidence: float | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    return {
        "via": VIA, "form": form, "question": question, "status": status,
        "model_domain": proposal["domain"],
        "model_secondary_domain": proposal.get("secondary_domain"),
        "answer": answer, "agrees": agrees, "matches": None,
        "confidence": confidence, "confidence_note": "the backend's own number, uncalibrated",
        "backend_model": model_id, "error": error,
    }


def _ask(
    backend: Backend, proposal: dict[str, Any], domains: Sequence[dict[str, Any]], form: str
) -> dict[str, Any]:
    ids = tuple(d["id"] for d in domains)
    context = build_context(proposal, domains)
    domain, secondary = proposal["domain"], proposal.get("secondary_domain")
    extra: dict[str, Any] = {}
    if form == "choice":
        question = QUESTION_CHOICE
        answer = backend.ask(question, context, Schema("domain", "choice", ids))
    else:
        question = question_yesno(domain)
        answer = backend.ask(question, context, Schema("domain_is_correct", "bool"))
        if answer.result is not True and secondary:  # a no to the primary: is it the secondary?
            extra["secondary_question"] = question_yesno(secondary)
            second = backend.ask(
                extra["secondary_question"], context, Schema("domain_is_correct", "bool"))
            extra["secondary_answer"] = second.result
    record = _record(
        proposal, form, question, answer=answer.result, agrees=None, status="answered",
        model_id=answer.model_id, confidence=answer.confidence,
    )
    record.update(extra)
    record["matches"] = check_match(record, domain, secondary)
    record["agrees"] = record["matches"] in (PRIMARY, SECONDARY)
    return record


def check_proposals(
    doc: dict[str, Any], backend: Backend, settings: CheckSettings, *, redo: bool = False
) -> CheckSummary:
    """Add `domain_check` to each proposal in `doc` (in place) and a run-level `domain_check`
    block. A draft that already has a check is left alone unless `redo`. After the first
    unreachable-server error the rest are recorded as unchecked without more attempts."""
    if settings.form not in FORMS:
        raise DraftError(f"domain check form must be one of {', '.join(FORMS)}")
    vocab = doc.get("domains")
    if not vocab or not vocab.get("domains"):
        raise DraftError(
            "this drafts file has no `domains` (it was written by an older riskrated); "
            "there are no allowed answers to ask about"
        )
    domains = vocab["domains"]
    summary = CheckSummary()
    for p in doc["proposals"]:
        if not p.get("domain") or (p.get("domain_check") and not redo):
            summary.skipped += 1
            continue
        if summary.aborted is not None:
            p["domain_check"] = _record(
                p, settings.form, _question(settings.form, p["domain"]), answer=None,
                agrees=None, status="unavailable", error=f"not asked: {summary.aborted}",
            )
            summary.unavailable += 1
            continue
        try:
            check = _ask(backend, p, domains, settings.form)
        except BackendUnavailable as exc:
            summary.aborted = str(exc)
            p["domain_check"] = _record(
                p, settings.form, _question(settings.form, p["domain"]), answer=None,
                agrees=None, status="unavailable", error=str(exc),
            )
            summary.unavailable += 1
            continue
        except BackendProtocolError as exc:
            p["domain_check"] = _record(
                p, settings.form, _question(settings.form, p["domain"]), answer=None,
                agrees=None, status="protocol_error",
                error=f"answer rejected, not coerced: {exc}",
            )
            summary.errors += 1
            continue
        p["domain_check"] = check
        summary.asked += 1
        if check["agrees"]:
            summary.agreed += 1
            summary.agreed_secondary += check["matches"] == SECONDARY
        else:
            summary.disagreed += 1
            summary.disagreements.append((p["id"], p["domain"], str(check["answer"])))
    ids = [d["id"] for d in domains]
    for p in doc["proposals"]:
        apply_signals(p, ids)
    doc["domain_check"] = {
        "via": VIA, "form": settings.form, "url": settings.url,
        "model_label": settings.model_label,
        "ran": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "advisory": True, "wire_format_verified_against_real_server": True,
        "note": UNVERIFIED,
    }
    return summary


def settings_from(
    config: Any, *, url: str | None, timeout: float | None, label: str | None, form: str
) -> CheckSettings:
    """Flags win; else the project's `[review]` table (url, timeout, label); else the defaults.
    Nothing is asked unless the caller turned the check on."""
    review = getattr(config, "review", None)
    return CheckSettings(
        url=url or (review.url if review else DEFAULT_URL),
        timeout_seconds=timeout if timeout is not None
        else (review.timeout_seconds if review else DEFAULT_TIMEOUT_SECONDS),
        model_label=label if label is not None else (review.model_label if review else ""),
        form=form,
        backend="typedask" if review and review.backend == "typedask" else "decider",
        serve_script=review.serve_script if review else None,
        startup_timeout_seconds=review.startup_timeout_seconds if review else 60.0,
    )
