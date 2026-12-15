"""`rr draft groom`: validate and de-duplicate model-drafted risk candidates. Advisory only.

After a model drafts risk candidates and an agent reviews them, groom checks the set with plain
code (callers, test code, docs that say "by design", duplicate clusters) and a per-category bank
of closed questions answered by a TypedAsk Decider on this machine. A deterministic combiner
(`groom_combine.py`) turns that into `keep`, `duplicate-of:<id>`, `likely-by-design`,
`likely-mitigated`, `likely-dead-code` or `needs-human`.

It never edits a register, never deletes or changes a draft, and no gate reads its output. What
goes to the server: the candidate's own text, a scrubbed code snippet, the caller search result and
the doc hits, capped at `max_context_chars`. Loopback only (`review.backend`). One request per
candidate carries every question that applies; a duplicate check is one more request per neighbour.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from riskrated import __version__
from riskrated.llm.egress import scrub
from riskrated.review.backend import (
    Answer,
    Backend,
    BackendProtocolError,
    BackendUnavailable,
)

from . import groom_combine as gc
from . import groom_features as gf
from .groom_bank import SIGNALS, Bank, BankQuestion, answer_key
from .groom_features import Candidate, Neighbour
from .model import DraftError

STATE_NAME = "groom-state.jsonl"
GROOMED_JSON = "groomed.json"
GROOMED_TSV = "groomed.tsv"
SUMMARY_MD = "summary.md"
SCHEMA = "rr-draft-groomed"
SCHEMA_VERSION = 1
MAX_CONSECUTIVE_FAILURES = 3

CLAIM_CAPS = {"title": 300, "mechanism": 700, "damage": 400}
PAIR_CLAIM_CAPS = {"title": 200, "mechanism": 400, "damage": 200}
CALLERS_CAP = 500
DOCS_CAP = 700
MIN_SNIPPET_CHARS = 400
CLIP = " [truncated]"
SECTION_OVERHEAD = 300  # headings, blank lines and the test-location note


@dataclass(frozen=True)
class GroomSettings:
    min_confidence: float = 0.85
    context_lines: int = 6
    max_context_chars: int = 4500
    max_pairs: int = 2
    model_label: str = ""
    save_context: bool = False


@dataclass
class Features:
    defs: list[gf.DefInfo]
    callers: gf.CallerResult
    test_only: bool
    test_places: list[str]
    intent: list[gf.IntentHit]
    snippet: gf.Snippet
    claim_truncated: bool = False


@dataclass
class Request:
    """One /decide request: a context and the questions asked about it."""

    kind: str  # "batch" or "pair"
    context: str
    questions: list[BankQuestion]
    partner: str | None = None
    truncated_sections: list[str] = field(default_factory=list)

    @property
    def sha256(self) -> str:
        key = json.dumps([self.kind, self.partner, [q.id for q in self.questions], self.context])
        return hashlib.sha256(key.encode()).hexdigest()


# --- loading -----------------------------------------------------------------------------------

def load_candidates(paths: Sequence[Path]) -> tuple[list[Candidate], list[str]]:
    """Every proposal in the drafts files or run folders named, in order. A repeated id is kept
    once (the first) and noted."""
    from .proposals import PROPOSALS_NAME, latest_run, read_drafts

    out: list[Candidate] = []
    seen: set[str] = set()
    notes: list[str] = []
    for path in paths:
        target = path
        if path.is_dir() and not (path / PROPOSALS_NAME).is_file():
            latest = latest_run(path)
            if latest is None:
                raise DraftError(f"no drafts under {path}")
            target = latest
        for c in gf.candidates_from(read_drafts(target), str(target)):
            if c.id in seen:
                notes.append(f"{c.id} appears again in {target}; the first copy is used")
                continue
            seen.add(c.id)
            out.append(c)
    if not out:
        raise DraftError("no candidates in the drafts given")
    return out, notes


def read_review(path: Path) -> dict[str, dict[str, str]]:
    """The reviewer's TSV by id (header row required; needs an `id` and a `verdict` column)."""
    import csv

    try:
        with path.open(encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh, delimiter="\t"))
    except OSError as exc:
        raise DraftError(f"cannot read the review file {path}: {exc}") from exc
    if not rows or "id" not in rows[0] or "verdict" not in rows[0]:
        raise DraftError(f"{path}: expected a tab-separated file with `id` and `verdict` columns")
    return {r["id"]: r for r in rows}


def select(
    cands: Sequence[Candidate], *, only: Collection[str] | None, limit: int | None
) -> list[Candidate]:
    chosen = [c for c in cands if only is None or c.id in only]
    if only is not None:
        missing = sorted(set(only) - {c.id for c in cands})
        if missing:
            raise DraftError(f"--only names ids not in the drafts: {', '.join(missing[:5])}")
    return chosen[:limit] if limit is not None else chosen


# --- evidence ----------------------------------------------------------------------------------

def _clip(text: str, cap: int) -> tuple[str, bool]:
    text = " ".join(text.split())
    if len(text) <= cap:
        return text, False
    return text[: cap - len(CLIP)] + CLIP, True


def claim_text(c: Candidate, caps: Mapping[str, int], label: str = "RISK") -> tuple[str, bool]:
    title, t1 = _clip(c.title, caps["title"])
    how, t2 = _clip(c.mechanism, caps["mechanism"])
    harm, t3 = _clip(c.damage, caps["damage"])
    head = f"{label} (drafted by a model; it can be wrong)"
    return (
        f"{head}\nDomain: {c.domain or 'unknown'}\nTitle: {title}\nHow it happens: {how}\n"
        f"Harm: {harm}", t1 or t2 or t3,
    )


def callers_text(res: gf.CallerResult) -> str:
    head = "CALLER SEARCH (a text search of the source outside tests, not a call graph)"
    if res.unresolved:
        return f"{head}\nNot checked: {'; '.join(res.unresolved)[:300]}"
    lines = [head]
    for name, places in res.names_checked.items():
        n = res.counts.get(name, 0)
        if n == 0:
            lines.append(f"- `{name}`: named nowhere else outside tests")
        else:
            lines.append(f"- `{name}`: named on {n} other line(s), for example {', '.join(places)}")
    text = "\n".join(lines)
    return text if len(text) <= CALLERS_CAP else text[: CALLERS_CAP - len(CLIP)] + CLIP


def docs_text(hits: Sequence[gf.IntentHit]) -> str:
    lines = ["COMMENTS AND DOCUMENTATION HITS"]
    for h in hits:
        lines.append(f"- {h.kind} {h.where()} (\"{h.phrase}\"): {' '.join(h.text.split())}")
    text = "\n".join(lines)
    return text if len(text) <= DOCS_CAP else text[: DOCS_CAP - len(CLIP)] + CLIP


def test_location_text(f: Features) -> str:
    where = "all cited lines are in test code" if f.test_only else (
        "some cited lines are in test code" if f.test_places else "no cited line is in test code"
    )
    return f"TEST LOCATION\n{where}"


def compute_features(
    c: Candidate, tree: gf.SourceTree, callers: gf.CallerIndex, docs: gf.DocIntentIndex,
    settings: GroomSettings,
) -> Features:
    defs, unresolved = gf.cited_definitions(tree, c.quotes)
    cres = gf.callers_for(defs, unresolved, callers)
    test_only, places = gf.test_only_for(tree, c.quotes)
    intent = gf.intent_for(tree, docs, c.quotes, defs, c.symbols)
    claim, claim_cut = claim_text(c, CLAIM_CAPS)
    fixed = (
        len(claim) + len(callers_text(cres)) + (len(docs_text(intent)) if intent else 0)
        + SECTION_OVERHEAD
    )
    budget = max(settings.max_context_chars - fixed, MIN_SNIPPET_CHARS)
    snippet = gf.build_snippet(
        tree, c.quotes, context_lines=settings.context_lines, max_chars=budget
    )
    return Features(defs, cres, test_only, places, intent, snippet, claim_cut)


def pair_snippet(
    tree: gf.SourceTree, c: Candidate, other: Candidate, settings: GroomSettings
) -> gf.Snippet:
    """The pair shares the cap: what is left after both claims, split evenly."""
    claims = len(claim_text(c, PAIR_CLAIM_CAPS)[0]) + len(claim_text(other, PAIR_CLAIM_CAPS)[0])
    budget = max((settings.max_context_chars - claims - SECTION_OVERHEAD) // 2, MIN_SNIPPET_CHARS)
    return gf.build_snippet(
        tree, c.quotes, context_lines=min(settings.context_lines, 3), max_chars=budget,
    )


def _final(text: str, limit: int) -> tuple[str, bool]:
    text, _ = scrub(text, keep_lines=True)
    if len(text) <= limit:
        return text, False
    return text[: limit - 60].rsplit("\n", 1)[0] + "\n[context cut by riskrated at the cap]", True


def batch_request(
    c: Candidate, f: Features, questions: Sequence[BankQuestion], settings: GroomSettings
) -> Request | None:
    """One context for every non-pair question that applies and has its evidence."""
    askable: list[BankQuestion] = []
    for q in questions:
        if "docs_intent" in q.evidence and not f.intent:
            continue
        askable.append(q)
    if not askable:
        return None
    sections = {s for q in askable for s in q.evidence}
    parts = [claim_text(c, CLAIM_CAPS)[0]]
    if "snippet" in sections:
        parts.append("CODE (the cited lines are marked with >)\n" + f.snippet.text)
    if "callers" in sections:
        parts.append(callers_text(f.callers))
    if "docs_intent" in sections:
        parts.append(docs_text(f.intent))
    if "test_location" in sections:
        parts.append(test_location_text(f))
    context, cut = _final("\n\n".join(parts), settings.max_context_chars)
    return Request("batch", context, askable, truncated_sections=["context"] if cut else [])


def pair_request(
    a: Candidate, snip_a: gf.Snippet, b: Candidate, snip_b: gf.Snippet,
    questions: Sequence[BankQuestion], settings: GroomSettings,
) -> Request | None:
    if not questions:
        return None
    parts = [
        claim_text(a, PAIR_CLAIM_CAPS, "RISK A")[0],
        claim_text(b, PAIR_CLAIM_CAPS, "RISK B")[0],
        "CODE A (cited lines marked with >)\n" + snip_a.text,
        "CODE B (cited lines marked with >)\n" + snip_b.text,
    ]
    context, cut = _final("\n\n".join(parts), settings.max_context_chars)
    truncated = [n for n, s in (("snippet", snip_a), ("other_snippet", snip_b)) if s.truncated]
    if cut:
        truncated.append("context")
    return Request("pair", context, list(questions), partner=b.id, truncated_sections=truncated)


# --- asking ------------------------------------------------------------------------------------

def chosen_probability(answer: Answer) -> float:
    key = answer_key(answer.result)
    return answer.probabilities.get(key, answer.confidence)


def _ask(backend: Backend, req: Request) -> list[Answer | BackendProtocolError]:
    items = [(q.text, q.schema) for q in req.questions]
    ask_many = getattr(backend, "ask_many", None)
    if ask_many is None:
        raise DraftError("the backend cannot answer several questions in one request")
    result: list[Answer | BackendProtocolError] = ask_many(req.context, items)
    return result


@dataclass
class Asked:
    """The outcome of one request, per question."""

    request: Request
    latency_ms: int = 0
    status: str = "answered"  # answered | unavailable | protocol_error
    error: str | None = None
    results: list[tuple[BankQuestion, Answer | BackendProtocolError | None]] = field(
        default_factory=list
    )


def run_request(backend: Backend, req: Request) -> Asked:
    out = Asked(req)
    started = time.monotonic()
    try:
        answers = _ask(backend, req)
    except BackendUnavailable as exc:
        out.status, out.error = "unavailable", str(exc)
        out.results = [(q, None) for q in req.questions]
        out.latency_ms = int((time.monotonic() - started) * 1000)
        return out
    except BackendProtocolError as exc:
        out.status, out.error = "protocol_error", f"answer rejected, not coerced: {exc}"
        out.results = [(q, exc) for q in req.questions]
        out.latency_ms = int((time.monotonic() - started) * 1000)
        return out
    out.latency_ms = int((time.monotonic() - started) * 1000)
    out.results = list(zip(req.questions, answers, strict=True))
    return out


# --- one candidate -----------------------------------------------------------------------------

def _det_hits(
    c: Candidate, f: Features, edges: Sequence[Neighbour], rank: Mapping[str, tuple[int, str]],
) -> tuple[list[gc.Hit], list[str]]:
    hits: list[gc.Hit] = []
    flags: list[str] = []
    if f.callers.flag:
        flags.append(gc.NO_CALLERS)
        if f.callers.unwired_public:
            # public, exported or unknown visibility: unwired, not dead; no demotion signal
            flags.append(gc.UNWIRED_PUBLIC)
        else:
            names = ", ".join(f"`{n}`" for n in f.callers.names_checked)
            hits.append(gc.Hit(
                "no_callers", "flag:no_callers", SIGNALS["no_callers"].strength, True,
                frozenset({"callers"}), f"private {names} not named elsewhere outside tests"))
    if f.test_only:
        hits.append(gc.Hit(
            "test_only", "flag:test_only", SIGNALS["test_only"].strength, True,
            frozenset({"test_location"}), "every cited line is test code"))
        flags.append(gc.TEST_ONLY)
    # Informational: such phrases turn up near confirmed risks as often as near by-design ones,
    # so the flag alone argues for nothing. The `documented_intent` question reads the hits.
    if any(h.phrase != "TODO" for h in f.intent):
        flags.append(gc.DOCS_INTENT_SEEN)
    for n in edges:
        if n.edge and rank[n.id] < rank[c.id]:
            hits.append(gc.Hit(
                "near_duplicate", "flag:near_duplicate", SIGNALS["near_duplicate"].strength, True,
                frozenset({"cluster"}),
                f"word overlap {n.jaccard:.2f} with {n.id}"
                + (f", same lines {', '.join(n.shared_ranges[:2])}" if n.shared_ranges else ""),
                target=n.id))
            if gc.NEAR_DUPLICATE not in flags:
                flags.append(gc.NEAR_DUPLICATE)
    return hits, flags


def _question_record(
    q: BankQuestion, asked: Asked, outcome: Answer | BackendProtocolError | None,
    min_conf: float,
) -> tuple[dict[str, Any], gc.Hit | None]:
    rec: dict[str, Any] = {
        "id": q.id, "text": q.text, "pair_with": asked.request.partner,
        "request": asked.request.kind, "latency_ms": asked.latency_ms,
        "context_chars": len(asked.request.context),
        "context_truncated": bool(asked.request.truncated_sections),
        "status": asked.status, "answer": None, "probability": None, "probabilities": None,
        "signal": None, "confident": False, "error": None,
    }
    if outcome is None:
        rec["error"] = asked.error
        return rec, None
    if isinstance(outcome, BackendProtocolError):
        rec["status"] = "protocol_error"
        rec["error"] = f"answer rejected, not coerced: {outcome}"
        return rec, None
    key = answer_key(outcome.result)
    p = chosen_probability(outcome)
    rec.update({
        "answer": outcome.result, "probability": round(p, 4),
        "probabilities": {k: round(v, 4) for k, v in outcome.probabilities.items()} or None,
        "backend_model": outcome.model_id,
    })
    signal = q.signal.get(key)
    rec["signal"] = signal
    if signal is None:
        return rec, None
    rec["confident"] = p >= min_conf
    hit = gc.Hit(
        signal, f"question:{q.id}", round(p, 4), p >= min_conf, q.independent_evidence,
        f"{q.id}={key}", asked.request.partner,
    )
    return rec, hit


@dataclass
class GroomRecord:
    data: dict[str, Any]

    @property
    def complete(self) -> bool:
        """False when the server was unreachable: a resumed run asks again."""
        return gc.SERVER_UNAVAILABLE not in self.data["flags"]


@dataclass
class Plan:
    """What would be asked about one candidate, and what is already known without asking."""

    requests: list[Request]
    det_hits: list[gc.Hit]
    det_flags: list[str]
    problems: list[str]
    notes: list[str]
    input_sha: str
    edges: list[Neighbour]
    asked_neighbours: list[Neighbour]
    batch: Request | None


def plan_candidate(
    c: Candidate, *, features: Features, clusters: gf.Clusters, by_id: Mapping[str, Candidate],
    rank: Mapping[str, tuple[int, str]], tree: gf.SourceTree, bank: Bank, settings: GroomSettings,
    snippets: dict[tuple[str, str], gf.Snippet],
) -> Plan:
    f = features
    edges_all = clusters.neighbours.get(c.id, [])
    higher = [n for n in edges_all if n.id in by_id and rank[n.id] < rank[c.id]]
    higher = higher[: settings.max_pairs]
    det_hits, det_flags = _det_hits(c, f, edges_all, rank)

    requests: list[Request] = []
    batch = batch_request(c, f, bank.for_domain(c.domain, pairwise=False), settings)
    if batch:
        requests.append(batch)
    pair_qs = bank.for_domain(c.domain, pairwise=True)
    for n in higher:
        other = by_id[n.id]
        for a, b in ((c, other), (other, c)):
            if (a.id, b.id) not in snippets:
                snippets[(a.id, b.id)] = pair_snippet(tree, a, b, settings)
        req = pair_request(
            c, snippets[(c.id, other.id)], other, snippets[(other.id, c.id)], pair_qs, settings)
        if req:
            requests.append(req)

    input_sha = hashlib.sha256(
        json.dumps([c.id, [r.sha256 for r in requests]]).encode()
    ).hexdigest()

    problems: list[str] = []
    notes: list[str] = []
    if not c.quotes:
        problems.append(gc.EVIDENCE_MISSING)
        notes.append("the candidate cites no code")
    if f.snippet.missing:
        problems.append(gc.EVIDENCE_MISSING)
        notes.append(f"cited code not readable: {', '.join(f.snippet.missing[:3])}")
    if f.claim_truncated:
        problems.append(gc.CLAIM_TRUNCATED)
        notes.append("the candidate's own text was cut to fit")
    uses_snippet = any("snippet" in q.evidence for r in requests for q in r.questions)
    if uses_snippet and f.snippet.truncated:
        problems.append(gc.SNIPPET_TRUNCATED)
        notes.append("a cited line did not fit in the context")
    for r in requests:
        if r.kind == "pair" and "snippet" in r.truncated_sections:
            problems.append(gc.SNIPPET_TRUNCATED)
            notes.append(f"the code shown for the pair with {r.partner} was cut")
        if "context" in r.truncated_sections:
            problems.append(gc.SNIPPET_TRUNCATED)
            notes.append("the whole context was cut at the cap")

    return Plan(requests, det_hits, det_flags, problems, notes, input_sha, edges_all, higher,
                batch)


def groom_one(
    c: Candidate, *, features: Features, plan: Plan, clusters: gf.Clusters, bank: Bank,
    backend: Backend | None, settings: GroomSettings, skip_asking: bool = False,
) -> GroomRecord:
    f = features
    requests, det_hits, det_flags = plan.requests, plan.det_hits, plan.det_flags
    problems, notes, input_sha = list(plan.problems), list(plan.notes), plan.input_sha
    edges_all, higher, batch = plan.edges, plan.asked_neighbours, plan.batch
    qrecs: list[dict[str, Any]] = []
    reqrecs: list[dict[str, Any]] = []
    hits = list(det_hits)
    for req in requests:
        if skip_asking or backend is None:
            asked = Asked(req, 0, "unavailable", "not asked: the server stopped answering",
                          [(q, None) for q in req.questions])
        else:
            asked = run_request(backend, req)
        if asked.status == "unavailable":
            problems.append(gc.SERVER_UNAVAILABLE)
            notes.append(asked.error or "server unavailable")
        for q, outcome in asked.results:
            rec, hit = _question_record(q, asked, outcome, settings.min_confidence)
            qrecs.append(rec)
            if hit is not None:
                hits.append(hit)
            if rec["status"] == "protocol_error":
                problems.append(gc.QUESTION_ERROR)
                notes.append(f"{q.id}: {rec['error']}")
        reqrecs.append({
            "kind": req.kind, "partner": req.partner, "questions": [q.id for q in req.questions],
            "context_chars": len(req.context), "latency_ms": asked.latency_ms,
            "status": asked.status, "context_sha256": hashlib.sha256(
                req.context.encode()).hexdigest(),
            **({"context": req.context} if settings.save_context else {}),
        })
    skipped = [
        q.id for q in bank.for_domain(c.domain, pairwise=False)
        if batch is None or q not in batch.questions
    ]
    problems = list(dict.fromkeys(problems))
    outcome_ = gc.combine(hits, problems, flags=det_flags, problem_notes=list(dict.fromkeys(notes)))
    data = {
        "id": c.id, "domain": c.domain, "title": c.title, "impact": c.impact,
        "groom": outcome_.groom, "confidence": outcome_.confidence,
        "flags": list(outcome_.flags), "reason": outcome_.reason,
        "decided_by": list(outcome_.signals),
        "cluster": clusters.cluster_of.get(c.id, c.id),
        "cluster_size": clusters.size(c.id),
        "neighbours": [
            {"id": n.id, "jaccard": n.jaccard, "shared_lines": list(n.shared_ranges),
             "edge": n.edge, "asked": n in higher}
            for n in edges_all[:5]
        ],
        "features": {
            "no_callers": {
                "flag": f.callers.flag,
                "unwired_public": f.callers.unwired_public,
                "definitions": [
                    {"name": d.name, "path": d.path, "line": d.line, "test": d.in_test,
                     "public": d.public}
                    for d in f.callers.defs
                ],
                "other_occurrences": f.callers.counts,
                "examples": f.callers.names_checked, "not_checked": f.callers.unresolved,
            },
            "test_only": {"flag": f.test_only, "test_places": f.test_places},
            "docs_intent": [
                {"kind": h.kind, "where": h.where(), "phrase": h.phrase, "anchor": h.anchor,
                 "text": h.text} for h in f.intent
            ],
            "snippet": {
                "cited": f.snippet.cited, "missing": f.snippet.missing,
                "window_lines": f.snippet.window, "chars": len(f.snippet.text),
                "truncated": f.snippet.truncated, "redactions": f.snippet.redactions,
            },
        },
        "questions": qrecs, "requests": reqrecs, "not_asked": skipped,
        "input_sha256": input_sha,
    }
    return GroomRecord(data)


# --- the run, with a checkpoint ----------------------------------------------------------------

def run_key(bank: Bank, settings: GroomSettings, source: Path) -> str:
    doc = {
        "version": __version__, "bank": bank.sha256, "source": str(source.resolve()),
        "dead_code_rule": 2,  # 2: no callers for public code is `unwired_public`, not a demotion
        "min_confidence": settings.min_confidence, "context_lines": settings.context_lines,
        "max_context_chars": settings.max_context_chars, "max_pairs": settings.max_pairs,
        "model_label": settings.model_label,
    }
    return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()


def read_state(path: Path, key: str) -> dict[str, dict[str, Any]]:
    """Records already finished by an earlier run with the same settings. A state file from
    different settings is an error, not something to mix in."""
    if not path.is_file():
        return {}
    done: dict[str, dict[str, Any]] = {}
    with path.open(encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    if not lines:
        return {}
    try:
        head = json.loads(lines[0])
    except ValueError as exc:
        raise DraftError(f"{path}: not a groom checkpoint ({exc}); use another --out") from exc
    if head.get("run_key") != key:
        raise DraftError(
            f"{path} was written with different settings, bank or source; use another --out, or "
            "delete the folder's groom-state.jsonl to start again"
        )
    for line in lines[1:]:
        try:
            rec = json.loads(line)
        except ValueError:
            continue  # a half-written last line from an interrupted run
        done[rec["id"]] = rec
    return done


def append_state(fh: Any, rec: Mapping[str, Any]) -> None:
    fh.write(json.dumps(rec, sort_keys=True) + "\n")
    fh.flush()
    os.fsync(fh.fileno())


@dataclass
class RunResult:
    records: list[dict[str, Any]]
    notes: list[str]
    reused: int
    asked_requests: int
    aborted: str | None
    started: float
    finished: float
    all_ids: list[str]


@dataclass
class Prepared:
    """Everything computed once for a run: clusters over ALL drafts, caller and docs indexes."""

    tree: gf.SourceTree
    by_id: dict[str, Candidate]
    rank: dict[str, tuple[int, str]]
    clusters: gf.Clusters
    callers: gf.CallerIndex
    docs: gf.DocIntentIndex
    snippets: dict[tuple[str, str], gf.Snippet] = field(default_factory=dict)

    def features(self, c: Candidate, settings: GroomSettings) -> Features:
        return compute_features(c, self.tree, self.callers, self.docs, settings)

    def plan(self, c: Candidate, f: Features, bank: Bank, settings: GroomSettings) -> Plan:
        return plan_candidate(
            c, features=f, clusters=self.clusters, by_id=self.by_id, rank=self.rank,
            tree=self.tree, bank=bank, settings=settings, snippets=self.snippets,
        )


def prepare(
    selected: Sequence[Candidate], all_cands: Sequence[Candidate], tree: gf.SourceTree
) -> Prepared:
    names: set[str] = set()
    for c in selected:
        defs, _ = gf.cited_definitions(tree, c.quotes)
        names.update(d.name for d in defs if gf.checkable_name(d.name))
    return Prepared(
        tree, {c.id: c for c in all_cands}, {c.id: c.rank_key for c in all_cands},
        gf.build_clusters(all_cands), gf.CallerIndex(tree, names), gf.DocIntentIndex(tree),
    )


def dry_run(
    selected: Sequence[Candidate], all_cands: Sequence[Candidate], *, tree: gf.SourceTree,
    bank: Bank, settings: GroomSettings,
) -> list[dict[str, Any]]:
    """What a run would ask, without contacting any server or writing any file."""
    prep = prepare(selected, all_cands, tree)
    out: list[dict[str, Any]] = []
    for c in selected:
        f = prep.features(c, settings)
        pl = prep.plan(c, f, bank, settings)
        out.append({
            "id": c.id, "domain": c.domain,
            "flags": list(pl.det_flags), "problems": list(dict.fromkeys(pl.problems)),
            "requests": [
                {"kind": r.kind, "partner": r.partner, "questions": [q.id for q in r.questions],
                 "context_chars": len(r.context)} for r in pl.requests
            ],
            "cluster": prep.clusters.cluster_of.get(c.id, c.id),
        })
    return out


def run(
    selected: Sequence[Candidate], all_cands: Sequence[Candidate], *, tree: gf.SourceTree,
    bank: Bank, backend: Backend | None, settings: GroomSettings, out: Path | None,
    source: Path, progress: Callable[[str], None] | None = None, notes: Sequence[str] = (),
) -> RunResult:
    say = progress or (lambda _m: None)
    prep = prepare(selected, all_cands, tree)
    key = run_key(bank, settings, source)
    state_path = out / STATE_NAME if out else None
    prior: dict[str, dict[str, Any]] = {}
    fh = None
    if state_path is not None and out is not None:
        out.mkdir(parents=True, exist_ok=True)
        prior = read_state(state_path, key)
        fresh = not state_path.is_file() or state_path.stat().st_size == 0
        fh = state_path.open("a", encoding="utf-8")
        if fresh:
            append_state(fh, {"run_key": key, "tool_version": __version__})
    started = time.time()
    records: list[dict[str, Any]] = []
    reused = 0
    failures = 0
    aborted: str | None = None
    asked_requests = 0
    try:
        for i, c in enumerate(selected, 1):
            feats = prep.features(c, settings)
            plan = prep.plan(c, feats, bank, settings)
            old = prior.get(c.id)
            if old is not None and old.get("input_sha256") == plan.input_sha \
                    and gc.SERVER_UNAVAILABLE not in old["flags"]:
                records.append(old)
                reused += 1
                say(f"[{i}/{len(selected)}] {c.id} {old['groom']} (from checkpoint)")
                continue
            skip = aborted is not None
            rec = groom_one(
                c, features=feats, plan=plan, clusters=prep.clusters, bank=bank,
                backend=None if skip else backend, settings=settings, skip_asking=skip,
            )
            asked_requests += 0 if skip else len(rec.data["requests"])
            if gc.SERVER_UNAVAILABLE in rec.data["flags"]:
                if not skip:
                    failures += 1
                    if failures >= MAX_CONSECUTIVE_FAILURES:
                        aborted = (
                            f"the server did not answer {failures} candidates in a row; "
                            "the rest were not asked"
                        )
            else:
                failures = 0
            records.append(rec.data)
            if fh is not None:
                append_state(fh, rec.data)
            lat = sum(r["latency_ms"] for r in rec.data["requests"])
            say(f"[{i}/{len(selected)}] {c.id} {rec.data['groom']} "
                f"({len(rec.data['requests'])} request(s), {lat} ms)")
    finally:
        if fh is not None:
            fh.close()
    return RunResult(
        records, list(notes), reused, asked_requests, aborted, started, time.time(),
        [c.id for c in all_cands],
    )


def stderr_progress(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def iter_ids(records: Iterable[Mapping[str, Any]]) -> list[str]:
    return [r["id"] for r in records]
