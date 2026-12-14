"""Run a planned drafting job: durable, resumable, optionally parallel.

A long run (hundreds of requests, hours) must not lose its answers when it stops. So:

* Every answered request is appended to `run-state.jsonl` in the run folder the moment it comes
  back, and flushed to disk. That file is the run's memory.
* `register-proposals.yaml` is a view built from what has been answered so far. It is rewritten
  after requests (at most every few seconds) through a temporary file and a rename, so a reader
  never sees half a file, and once more at the end. While a run is going `run.status` is
  `in-progress`; at the end it is `complete`, or `interrupted` if the run was stopped.
* `--resume RUN_ID` reads `run-state.jsonl`, checks each stored answer again with the validators
  (no model call, no cost) and asks the model only for requests with no stored answer. A failed
  request is not stored, so a resume retries it.

`--jobs N` runs N components at once. It is safe because the provider keeps no state, the audit log
and the set of known ids are locked, and the code was already cut into slices before any thread
starts (the parsers are shared and not thread-safe, so segmenting stays in the main thread). The
unit of parallel work is one component: its requests run in order, because each one is told which
risks the earlier ones proposed. One very large component therefore limits the speedup.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from riskrated.llm.provider import Completion

from .drafter import DraftOutcome, RiskDrafter
from .ledger import REQUEST_FAILED, REQUEST_OK, build_coverage
from .model import DraftError, EnrichRequest, Facts, IdentifyRequest
from .prompts import PROMPT_SET_SHA256
from .proposals import Item, Rejected, RunInfo, build_document, write_atomic
from .runplan import ResolvedLimits, RunPlan

STATE_NAME = "run-state.jsonl"
STATUS_RUNNING = "in-progress"
STATUS_COMPLETE = "complete"
STATUS_INTERRUPTED = "interrupted"
TEMPORARY_ROOTS = (
    "/tmp", "/private/tmp", "/var/tmp", "/var/folders", "/private/var/folders",
)


def temporary_warnings(paths: dict[str, Path]) -> list[str]:
    """Warnings for work or log folders under a temporary location, which the system may purge:
    a long run's answers must outlive a reboot or a cleaner."""
    out = []
    for what, path in paths.items():
        resolved = str(path.resolve())
        if any(resolved == t or resolved.startswith(t + "/") for t in TEMPORARY_ROOTS):
            out.append(
                f"warning: the {what} ({resolved}) is under a temporary folder that may be "
                "emptied by the system; a long run's answers could be lost. Use a folder you keep."
            )
    return out


def enrich_key(request: EnrichRequest, facts_sha256: str) -> str:
    text = "\x1f".join([request.proposal_id, *request.implementation, facts_sha256])
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:20]


@dataclass(frozen=True)
class Step:
    """One model request in a job: an identify request from the plan or an enrich request."""

    key: str
    kind: str  # "identify" | "enrich"
    identify: IdentifyRequest | None = None
    enrich: EnrichRequest | None = None


def identify_jobs(plan: RunPlan, clause_keys: Sequence[str]) -> list[list[Step]]:
    """One job per component: its requests, in order."""
    jobs = []
    for name in plan.components:
        steps = [
            Step(
                r.key, "identify",
                identify=IdentifyRequest(name, tuple(clause_keys), slices=r.slices, chunk=r.index),
            )
            for r in plan.requests_of(name)
        ]
        if steps:
            jobs.append(steps)
    return jobs


def enrich_jobs(requests: Sequence[EnrichRequest], facts_sha256: str) -> list[list[Step]]:
    return [[Step(enrich_key(r, facts_sha256), "enrich", enrich=r)] for r in requests]


class RunState:
    """The append-only record of answered requests (`run-state.jsonl`)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def load(self) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
        """The header and the stored answers by request key. A torn last line (the process was
        killed mid-write) is ignored: that request is simply asked again."""
        header: dict[str, Any] = {}
        answers: dict[str, dict[str, Any]] = {}
        if not self.path.is_file():
            return header, answers
        for line in self.path.read_text(encoding="utf-8").splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            if rec.get("type") == "header":
                header = rec
            elif rec.get("type") == "answer" and isinstance(rec.get("key"), str):
                answers[rec["key"]] = rec
        return header, answers

    def append(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n"
        with self._lock, self.path.open("a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())


def _tokens(usage: dict[str, Any]) -> tuple[int, int]:
    """Input and output tokens from whatever a host reported (the Messages API shape, or the
    command-line host's nested `usage`). Zero when it reported none."""
    nested = usage.get("usage")
    inner: dict[str, Any] = nested if isinstance(nested, dict) else usage

    def count(name: str) -> int:
        v = inner.get(name)
        return v if isinstance(v, int) and not isinstance(v, bool) else 0

    return count("input_tokens"), count("output_tokens")


def _reported_cost(usage: dict[str, Any]) -> float | None:
    v = usage.get("total_cost_usd")
    return float(v) if isinstance(v, int | float) and not isinstance(v, bool) else None


class DraftRun:
    def __init__(
        self, *, facts: Facts, plan: RunPlan | None, drafter: RiskDrafter, jobs: list[list[Step]],
        provider: str, run_id: str, run_dir: Path, limits: ResolvedLimits, workers: int = 1,
        resume: bool = False, write_interval: float = 5.0,
        progress: Callable[[str], None] | None = None,
    ) -> None:
        self.facts = facts
        self.plan = plan
        self._drafter = drafter
        self._jobs = jobs
        self._provider = provider
        self.run_id = run_id
        self.run_dir = run_dir
        self._limits = limits
        self._workers = max(1, workers)
        self._interval = write_interval
        self._progress = progress or (lambda _m: None)
        self._state = RunState(run_dir / STATE_NAME)
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._dirty = False
        self._last_write = 0.0
        self._outcomes: dict[str, DraftOutcome] = {}
        self._states: dict[str, str] = {}
        self._replayed: set[str] = set()
        self._order = [s.key for job in jobs for s in job]
        self._started = time.monotonic()
        self._header, self._stored = self._state.load() if resume else ({}, {})
        self.resumed = resume
        self.proposals_path = run_dir / "register-proposals.yaml"

    # -- the run --------------------------------------------------------------------------

    def execute(self) -> list[DraftOutcome]:
        """Make every request (or replay its stored answer). Returns the outcomes in plan order."""
        self.run_dir.mkdir(parents=True, exist_ok=True)
        if not self._header:
            self._state.append({
                "type": "header", "run_id": self.run_id, "facts_sha256": self.facts.sha256,
                "prompt_set_sha256": PROMPT_SET_SHA256, "provider": self._provider,
                "settings": self._limits.to_dict(),
            })
        elif self._header.get("prompt_set_sha256") != PROMPT_SET_SHA256:
            self._progress(
                "warning: the prompts changed since this run began; stored answers were made "
                "with the earlier prompts"
            )
        status = STATUS_COMPLETE
        self._persist(STATUS_RUNNING, force=True)
        try:
            if self._workers == 1 or len(self._jobs) < 2:
                for job in self._jobs:
                    self._run_job(job)
            else:
                with ThreadPoolExecutor(max_workers=self._workers) as pool:
                    futures = [pool.submit(self._run_job, job) for job in self._jobs]
                    try:
                        for f in futures:
                            f.result()
                    except BaseException:
                        pool.shutdown(wait=False, cancel_futures=True)
                        raise
        except BaseException:
            status = STATUS_INTERRUPTED
            raise
        finally:
            self._persist(status, force=True)
        return self.outcomes()

    def outcomes(self) -> list[DraftOutcome]:
        with self._lock:
            return [self._outcomes[k] for k in self._order if k in self._outcomes]

    def _run_job(self, job: list[Step]) -> None:
        titles: list[str] = []
        for step in job:
            outcome, replayed = self._answer(step, tuple(titles))
            if outcome.result is not None:
                titles += [a.draft.title for a in outcome.result.accepted]
            with self._lock:
                self._outcomes[step.key] = outcome
                self._states[step.key] = REQUEST_OK if outcome.ok else REQUEST_FAILED
                if replayed:
                    self._replayed.add(step.key)
                done = len(self._outcomes)
            if outcome.ok and not replayed:
                self._store(step, outcome)
            self._progress(
                f"[{done}/{len(self._order)}] {outcome.request.label}: "
                + (
                    "answered earlier" if replayed
                    else "ok" if outcome.ok else f"FAILED {outcome.error}"
                )
            )
            self._persist(STATUS_RUNNING)

    def _answer(self, step: Step, already: tuple[str, ...]) -> tuple[DraftOutcome, bool]:
        stored = self._stored.get(step.key)
        request = step.identify
        if request is not None:
            request = replace(request, already=request.already + already)
        if stored is not None:
            completion = Completion(
                data=stored["data"], model_id=str(stored.get("model_id", "unknown")),
                provider=str(stored.get("provider", self._provider)),
                usage=stored.get("usage") or {},
            )
            built = (
                self._drafter.preview_identify(request) if request is not None
                else self._drafter.preview_enrich(step.enrich)  # type: ignore[arg-type]
            )
            outcome = self._drafter.replay(built, step.kind, completion, step.enrich)
            if outcome.ok:
                return outcome, True
        if request is not None:
            return self._drafter.identify_risks(request), False
        assert step.enrich is not None
        return self._drafter.enrich_unrated(step.enrich), False

    def _store(self, step: Step, outcome: DraftOutcome) -> None:
        c = outcome.completion
        assert c is not None
        self._state.append({
            "type": "answer", "key": step.key, "label": outcome.request.label, "kind": step.kind,
            "model_id": c.model_id, "provider": c.provider, "usage": c.usage, "data": c.data,
            "slices": [s.key for s in step.identify.slices] if step.identify else [],
            "seconds": round(outcome.seconds, 3),
        })

    # -- the proposals file -----------------------------------------------------------------

    def _persist(self, status: str, *, force: bool = False) -> None:
        """Write the proposals file. Frequent calls are cheap: only one thread writes at a time,
        and a write is skipped if the last was recent (unless `force`)."""
        if not force and time.monotonic() - self._last_write < self._interval:
            return
        self._dirty = True
        while True:
            if not self._write_lock.acquire(blocking=force):
                return  # another thread is writing; it will see `_dirty` and write again
            try:
                while self._dirty:
                    self._dirty = False
                    write_atomic(self.proposals_path, self.document(status))
                    self._last_write = time.monotonic()
            finally:
                self._write_lock.release()
            if not self._dirty:
                return

    def document(self, status: str) -> dict[str, Any]:
        outcomes = self.outcomes()
        items: list[Item] = []
        rejected: list[Rejected] = []
        failures: list[tuple[str, str]] = []
        questions: list[str] = []
        models: set[str] = set()
        for o in outcomes:
            if not o.ok:
                failures.append((o.request.label, o.error or "failed"))
                continue
            assert o.result is not None and o.batch is not None and o.completion is not None
            models.add(o.completion.model_id)
            questions += list(o.batch.open_questions)
            items += [Item(a, o.request.label, o.enrich_proposal_id) for a in o.result.accepted]
            rejected += [Rejected(o.request.label, r) for r in o.result.rejected]
        with self._lock:
            states = dict(self._states)
        coverage = build_coverage(self.facts, self.plan, states) if self.plan is not None else {}
        run = RunInfo(self.run_id, self._provider, tuple(sorted(models)), self.facts.sha256)
        return build_document(
            run, items, rejected, questions, failures, coverage,
            vocabulary=self.facts.domains, status=status, metrics=self.metrics(outcomes),
        )

    def metrics(self, outcomes: Sequence[DraftOutcome]) -> dict[str, Any]:
        tokens_in = tokens_out = 0
        reported: list[float] = []
        for o in outcomes:
            if o.completion is not None:
                t_in, t_out = _tokens(o.completion.usage)
                tokens_in += t_in
                tokens_out += t_out
                cost = _reported_cost(o.completion.usage)
                if cost is not None:
                    reported.append(cost)
        done = [o for o in outcomes if o.ok]
        out: dict[str, Any] = {
            "requests_planned": len(self._order),
            "requests_answered": len(done),
            "requests_failed": len(outcomes) - len(done),
            "requests_replayed": len(self._replayed),
            "input_chars": sum(o.request.input_chars for o in outcomes),
            "request_chars": [o.request.input_chars for o in outcomes],
            "wall_seconds": round(time.monotonic() - self._started, 1),
            "resumed": self.resumed,
            "jobs": self._workers,
            "settings": self._limits.to_dict(),
        }
        if tokens_in or tokens_out:
            out["tokens_in"], out["tokens_out"] = tokens_in, tokens_out
            lim = self._limits
            if lim.usd_per_mtok_in is not None and lim.usd_per_mtok_out is not None:
                out["cost_usd"] = round(
                    tokens_in * lim.usd_per_mtok_in / 1e6 + tokens_out * lim.usd_per_mtok_out / 1e6,
                    4,
                )
        if reported:
            out["cost_usd_reported_by_host"] = round(sum(reported), 4)
        return out


def resume_dir(out_dir: Path, run_id: str) -> Path:
    """The folder of an earlier run, or an error saying what is missing."""
    path = out_dir / run_id
    if not (path / STATE_NAME).is_file():
        raise DraftError(
            f"cannot resume {run_id}: {path / STATE_NAME} not found (is --out the folder the "
            "earlier run used?)"
        )
    return path


def warn(message: str) -> None:
    print(message, file=sys.stderr)
