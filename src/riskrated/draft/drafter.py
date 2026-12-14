"""`RiskDrafter`: the job-shaped API for cataloguing risks with a model.

    identify_risks(IdentifyRequest) -> DraftOutcome
    enrich_unrated(EnrichRequest)   -> DraftOutcome

A `DraftOutcome` always comes back, even when the model host failed or answered badly: the
failure is data (it is logged and shown), and one failed component never stops the others.
Everything a model returns passes the deterministic validators before it can become a proposal.

What one request shows is decided before the drafter runs: `runplan.plan_run` cuts the code into
slices and packs them, and each `IdentifyRequest` carries its slices. The drafter only renders them.
It is safe to call from several threads (the provider is stateless, the audit log and the set of
known ids are locked); the slices must already be cut, because the parsers are not thread-safe.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from riskrated.llm.audit import AuditLog
from riskrated.llm.provider import Completion, Provider, ProviderError

from .model import (
    DraftBatch,
    DraftError,
    EnrichRequest,
    Facts,
    IdentifyRequest,
    parse_batch,
)
from .prompts import (
    PROMPT_SET_SHA256,
    SCHEMA_NAME,
    BuiltRequest,
    build_enrich,
    build_identify,
)
from .segments import SegmentedFile
from .validate import ValidationResult, validate_batch

Allowed = Callable[[str], tuple[bool, str]]


@dataclass(frozen=True)
class DraftOutcome:
    request: BuiltRequest
    kind: str  # "identify" | "enrich"
    enrich_proposal_id: str | None
    completion: Completion | None
    batch: DraftBatch | None
    result: ValidationResult | None
    error: str | None  # why there is no batch: host failure or malformed answer
    seconds: float = 0.0  # wall time of the model call (0 for a replayed answer)

    @property
    def ok(self) -> bool:
        return self.error is None


class RiskDrafter:
    def __init__(
        self, provider: Provider, facts: Facts, root: Path, *, allowed: Allowed,
        segmented: Mapping[str, SegmentedFile], max_input_chars: int,
        audit: AuditLog | None = None, existing_ids: frozenset[str] = frozenset(),
        unread: Mapping[str, tuple[str, str]] | None = None,
    ) -> None:
        self._provider = provider
        self._facts = facts
        self._root = root
        self._allowed = allowed
        self._segmented = segmented
        self._unread = unread or {}  # path -> (reason, detail) of files the plan did not read
        self._budget = max_input_chars
        self._audit = audit
        self._existing_ids = set(existing_ids)
        self._lock = threading.Lock()

    def preview_identify(self, request: IdentifyRequest) -> BuiltRequest:
        return build_identify(self._facts, request, self._segmented)

    def preview_enrich(self, request: EnrichRequest) -> BuiltRequest:
        skipped: list[tuple[str, str]] = []
        for path in sorted({i.split("::", 1)[0] for i in request.implementation}):
            if path in self._segmented:
                continue
            if self._facts.file(path) is None:
                skipped.append((path, "not in the facts"))
            elif path in self._unread:
                reason, detail = self._unread[path]
                skipped.append((path, f"not sent ({reason}): {detail}"))
            else:
                skipped.append((path, f"not sent: {self._allowed(path)[1]}"))
        return build_enrich(
            self._facts, request, self._segmented, budget=self._budget, skipped=skipped
        )

    def identify_risks(self, request: IdentifyRequest) -> DraftOutcome:
        return self._run(self.preview_identify(request), "identify", None, None)

    def enrich_unrated(self, request: EnrichRequest) -> DraftOutcome:
        built = self.preview_enrich(request)
        return self._run(built, "enrich", request.proposal_id, request)

    def replay(
        self, built: BuiltRequest, kind: str, completion: Completion,
        enrich: EnrichRequest | None = None,
    ) -> DraftOutcome:
        """Validate an answer a model gave in an earlier run (`--resume`). No model call and no
        audit entry: the earlier run's log holds the request and the answer."""
        proposal_id = enrich.proposal_id if enrich is not None else None
        return self._validate(built, kind, proposal_id, enrich, completion, 0.0, log=False)

    def _run(
        self, built: BuiltRequest, kind: str, proposal_id: str | None,
        enrich: EnrichRequest | None,
    ) -> DraftOutcome:
        started = time.monotonic()
        try:
            completion = self._provider.complete(
                built.messages, built.schema, schema_name=SCHEMA_NAME,
                request_sha256=built.request_sha256,
            )
        except (ProviderError, DraftError) as exc:
            outcome = DraftOutcome(
                built, kind, proposal_id, None, None, None, str(exc), time.monotonic() - started
            )
            self._log(outcome)
            return outcome
        return self._validate(
            built, kind, proposal_id, enrich, completion, time.monotonic() - started, log=True
        )

    def _validate(
        self, built: BuiltRequest, kind: str, proposal_id: str | None,
        enrich: EnrichRequest | None, completion: Completion, seconds: float, *, log: bool,
    ) -> DraftOutcome:
        batch: DraftBatch | None = None
        result: ValidationResult | None = None
        error: str | None = None
        try:
            batch = parse_batch(completion.data)
            with self._lock:
                result = validate_batch(
                    batch, self._facts, self._root, allowed=lambda p: self._allowed(p)[0],
                    existing_ids=self._existing_ids, enrich=enrich,
                )
                self._existing_ids.update(a.id for a in result.accepted)
        except DraftError as exc:
            error = str(exc)
        outcome = DraftOutcome(
            built, kind, proposal_id, completion, batch, result, error, seconds
        )
        if log:
            self._log(outcome)
        return outcome

    def _log(self, outcome: DraftOutcome) -> None:
        if self._audit is not None:
            self._audit.record(_audit_entry(outcome))


def _audit_entry(o: DraftOutcome) -> dict[str, Any]:
    c = o.completion
    return {
        "label": o.request.label,
        "kind": o.kind,
        "request_sha256": o.request.request_sha256,
        "prompt_set_sha256": PROMPT_SET_SHA256,
        "provider": c.provider if c else None,
        "model_id": c.model_id if c else None,
        "usage": c.usage if c else None,
        "files_sent": [
            {"path": f.path, "sha256": f.sha256, "chars": f.chars,
             "ranges": [list(r) for r in f.ranges], "partial": f.partial,
             "redactions": f.redactions}
            for f in o.request.files
        ],
        "files_not_sent": [{"path": p, "reason": r} for p, r in o.request.skipped],
        "input_chars": o.request.input_chars,
        "seconds": round(o.seconds, 3),
        "response_text": c.raw_text if c else None,
        "error": o.error,
        "accepted": [a.id for a in o.result.accepted] if o.result else [],
        "rejected": [
            {"index": r.index, "title": r.title, "reasons": list(r.reasons)}
            for r in (o.result.rejected if o.result else ())
        ],
    }
