"""Write, read and describe a drafts folder.

The output is `register-proposals.yaml` (schema `rr-draft-proposals`, provisional v1), a superset
of the proposal items `rr plan apply` writes: `kind: add_row`, `status: proposed`,
`evidence_status: not-evidence`, and a `draft_row` whose ratings are left null for the person.
No gate reads this folder. `rr draft apply` writes chosen proposals into the register as
provisional rows (see `apply.py`); a person promotes each one.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from riskrated import __version__
from riskrated.standards.yamlio import dump_yaml, load_strict_yaml

from .domains import suggest_ids
from .ledger import render_coverage
from .model import PROPOSALS_SCHEMA, SCHEMA_VERSION, DomainVocabulary, DraftError, plain
from .prompts import PROMPT_SET_SHA256
from .signals import NEEDS_HUMAN, RESOLVED, apply_signals
from .validate import Accepted, Rejection

PROPOSALS_NAME = "register-proposals.yaml"
NOTICE = (
    "These are PROPOSED risk rows drafted by a model and checked only for internal consistency "
    "with the source (paths, quoted lines, clause ids). They are not evidence, not ratings and "
    "not a compliance claim. A person must review each one. `rr draft apply` adds them to the "
    "register as provisional rows that no gate counts."
)


@dataclass(frozen=True)
class RunInfo:
    run_id: str
    provider: str
    model_ids: tuple[str, ...]
    facts_sha256: str
    model_claimed: bool = False  # True for the skill route: the host agent's own claim


@dataclass(frozen=True)
class Item:
    """One validated draft plus where it came from."""

    accepted: Accepted
    label: str  # request label, e.g. "identify:src" or "enrich:P-1234"
    enriches: str | None = None  # the `rr plan apply` proposal id, for enrichment drafts


@dataclass(frozen=True)
class Rejected:
    label: str
    rejection: Rejection


def new_run_id(now: datetime | None = None) -> str:
    stamp = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{hashlib.sha256(stamp.encode()).hexdigest()[:4]}"


def _item_doc(
    item: Item, suggested_id: str | None, domain_sources: dict[str, str]
) -> dict[str, Any]:
    a = item.accepted
    d = a.draft
    doc: dict[str, Any] = {
        "id": a.id,
        "kind": "add_row",
        "status": "proposed",
        "evidence_status": "not-evidence",
        "request": item.label,
        "clause_ids": sorted(d.clause_keys),
        "draft_row": {
            "id": suggested_id,
            "domain": d.domain,
            "description": f"{d.title.strip()}. Harm: {d.damage.strip()}",
            "implementation": [
                f"{r.path}::{r.symbol}" if r.symbol else r.path for r in d.implementation
            ],
            "impact_class": None,
            "likelihood": None,
            "covering_tests": list(d.covering_tests),
        },
        "outcome": d.outcome,
        "domain": d.domain,
        "domain_source": domain_sources.get(d.domain),
        "domain_reason": d.domain_reason.strip(),
        "secondary_domain": d.secondary_domain,
        "secondary_reason": d.secondary_reason.strip() if d.secondary_reason else None,
        "suggested_id": suggested_id,
        "mechanism": d.mechanism.strip(),
        "damage": d.damage.strip(),
        "quotes": [{"path": q.path, "line": q.line, "text": q.text} for q in a.quotes],
        "assumptions": list(d.assumptions),
        "open_questions": list(d.open_questions),
        "confidence": d.confidence,
        "warnings": list(a.warnings),
        "suggested_rating": {
            "impact_class": d.suggested.impact_class,
            "likelihood": d.suggested.likelihood,
            "rationale": d.suggested.rationale.strip(),
        },
    }
    if item.enriches:
        doc["enriches"] = item.enriches
    return doc


def build_document(
    run: RunInfo, items: Sequence[Item], rejected: Sequence[Rejected],
    open_questions: Sequence[str], failures: Sequence[tuple[str, str]],
    coverage: Mapping[str, Any] | None = None, *, vocabulary: DomainVocabulary,
    status: str | None = None, metrics: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The proposals document. Suggested register ids are made here, by the tool: one per
    proposal in its domain (the register's highest plus one, then counting up), so no two
    proposals of one run share an id. `coverage` is the ledger (`ledger.build_coverage`),
    `status` and `metrics` describe the run (see `runner.py`)."""
    ordered = sorted(items, key=lambda i: i.accepted.id)
    ids = suggest_ids(vocabulary, [i.accepted.draft.domain for i in ordered])
    sources = {d.id: d.source for d in vocabulary.domains}
    proposals_doc = [_item_doc(i, sid, sources) for i, sid in zip(ordered, ids, strict=True)]
    for p in proposals_doc:
        apply_signals(p, vocabulary.ids())
    run_doc: dict[str, Any] = {
        "id": run.run_id,
        "created": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool_version": __version__,
        "provider": run.provider,
        "model_ids": list(run.model_ids),
        "model_claimed_by_host": run.model_claimed,
        "prompt_set_sha256": PROMPT_SET_SHA256,
        "facts_sha256": run.facts_sha256,
    }
    if status:
        run_doc["status"] = status
    if metrics:
        run_doc["metrics"] = dict(metrics)
    return {
        "schema": PROPOSALS_SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "notice": NOTICE,
        "evidence_status": "not-evidence",
        "run": run_doc,
        "domains": plain(vocabulary),
        "proposals": proposals_doc,
        "rejected": [
            {"request": r.label, "index": r.rejection.index, "title": r.rejection.title,
             "reasons": list(r.rejection.reasons)}
            for r in rejected
        ],
        "failures": [{"request": label, "error": err} for label, err in failures],
        "coverage": dict(coverage) if coverage else {},
        "open_questions": list(dict.fromkeys(open_questions)),
    }


def write_drafts(out_dir: Path, doc: dict[str, Any]) -> Path:
    run_id = doc["run"]["id"]
    if not re.fullmatch(r"[0-9A-Za-z-]+", run_id):
        raise DraftError(f"unsafe run id {run_id!r}")
    target = out_dir / run_id / PROPOSALS_NAME
    if target.exists():
        raise DraftError(f"{target} already exists; refusing to overwrite a drafts file")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(dump_yaml(doc), encoding="utf-8")
    return Path(target)


def rewrite_drafts(path: Path, doc: dict[str, Any]) -> Path:
    """Replace an existing drafts file (used only to add a `domain_check`). Written to a temporary
    file first, so a failure leaves the original intact."""
    if path.is_dir():
        path = path / PROPOSALS_NAME
    if not path.is_file():
        raise DraftError(f"{path}: no drafts file to update")
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(dump_yaml(doc), encoding="utf-8")
    tmp.replace(path)
    return path


def write_atomic(path: Path, doc: dict[str, Any]) -> Path:
    """Write (or replace) the drafts file of a run in progress: to a temporary file in the same
    folder, flushed, then renamed over the target, so a reader or a crash never sees half a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        fh.write(dump_yaml(doc))
        fh.flush()
        os.fsync(fh.fileno())
    tmp.replace(path)
    return path


def read_drafts(path: Path) -> dict[str, Any]:
    if path.is_dir():
        path = path / PROPOSALS_NAME
    doc = load_strict_yaml(path)
    if not isinstance(doc, dict) or doc.get("schema") != PROPOSALS_SCHEMA:
        raise DraftError(f"{path}: not an {PROPOSALS_SCHEMA} file")
    return doc


def latest_run(out_dir: Path) -> Path | None:
    runs = sorted(p for p in out_dir.glob(f"*/{PROPOSALS_NAME}") if p.is_file())
    return runs[-1] if runs else None


def stale_reasons(doc: dict[str, Any], *, current_model: str | None) -> list[str]:
    """Why an older drafts file should no longer be trusted as current."""
    run = doc.get("run", {})
    if run.get("origin") == "scan-findings":
        return []  # no prompts and no model: written from scan records by fixed rules
    reasons = []
    if run.get("prompt_set_sha256") != PROMPT_SET_SHA256:
        reasons.append("the prompts changed since this run (prompt_set_sha256 differs)")
    if current_model and current_model not in run.get("model_ids", []):
        reasons.append(
            f"the configured model {current_model!r} is not the one that wrote it "
            f"({', '.join(run.get('model_ids', [])) or 'unknown'})"
        )
    return reasons


def _domain_check_lines(check: dict[str, Any] | None) -> list[str]:
    """How the optional TypedAsk domain check came out for one draft. Never changes the domain."""
    if not check:
        return []
    head = f"  domain check ({check['via']}, {check['form']}, advisory): "
    if check["status"] != "answered":
        return [head + f"{check['status']}: {check.get('error') or 'no answer'}"]
    if check["form"] == "choice":
        said = f"answered {check['answer']}"
    else:
        said = f"{check['question']} answered {'yes' if check['answer'] else 'no'}"
        if check.get("secondary_question"):
            said += (
                f"; {check['secondary_question']} answered "
                f"{'yes' if check.get('secondary_answer') else 'no'}"
            )
    if check["agrees"]:
        which = "the secondary" if check.get("matches") == "secondary" else "the primary"
        return [head + f"agrees with {which} ({said})"]
    return [head + f"DISAGREES ({said}); the model's domain {check['model_domain']} is unchanged, "
            "you decide"]


def _domain_lines(p: dict[str, Any]) -> list[str]:
    """The domain, the secondary, why a person is or is not needed, and any resolution."""
    suggested_id = p.get("suggested_id") or "no id suggested"
    res = p.get("domain_resolution")
    status = p.get("domain_status")
    signals = p.get("domain_signals") or {}
    model = p["domain"] + (f" (also {p['secondary_domain']})" if p.get("secondary_domain") else "")
    if res:
        picked = res["domain"] + (
            f" (also {res['secondary_domain']})" if res.get("secondary_domain") else "")
        lines = [
            f"  domain: {picked} ({suggested_id}) RESOLVED by {res['resolved_by']} at {res['at']}",
            f"  the model said: {model}: {p['domain_reason']}",
        ]
        if res.get("note"):
            lines.append(f"  resolution note: {res['note']}")
    else:
        lines = [f"  domain: {p['domain']} ({suggested_id}): {p['domain_reason']}"]
        if p.get("secondary_domain"):
            lines.append(f"  also: {p['secondary_domain']}: {p.get('secondary_reason')}")
    if status == RESOLVED:
        lines.append(f"  domain status: resolved (code had said {signals.get('status')}: "
                     f"{signals.get('reason')})")
    elif status:
        lines.append(f"  domain status: {status}: {signals.get('reason')}")
    return lines + _domain_check_lines(p.get("domain_check"))


def _metrics_line(m: dict[str, Any]) -> str:
    text = (
        f"Run: {m.get('requests_answered', 0)} of {m.get('requests_planned', 0)} requests "
        f"answered, {m.get('requests_failed', 0)} failed, {m.get('input_chars', 0):,} characters "
        f"of source and prompt sent, {m.get('wall_seconds', 0)} s."
    )
    if "cost_usd" in m:
        text += f" Cost about ${m['cost_usd']} at the prices in [draft]."
    elif "tokens_in" in m:
        text += " Cost is not worked out: set usd_per_mtok_in and usd_per_mtok_out in [draft]."
    return text


def render_show(doc: dict[str, Any], *, reveal: bool, stale: Sequence[str]) -> str:
    run = doc["run"]
    vocab = doc.get("domains")  # absent in a file written before domains existed
    origin = run.get("origin") == "scan-findings"
    lines = [
        f"Drafts run {run['id']} ("
        + ("written by `rr scans propose` from scan findings; no model)" if origin else
           f"provider {run['provider']}, model {', '.join(run['model_ids']) or 'unknown'}"
           f"{' as claimed by the host agent' if run.get('model_claimed_by_host') else ''})"),
        "PROPOSED, not evidence, not ratings. A person reviews each one.",
    ]
    status = run.get("status")
    if status and status != "complete":
        lines.append(
            f"RUN STATUS: {status}. This file holds what had been answered so far; resume with "
            f"`rr draft run --resume {run['id']}`."
        )
    if not origin:
        lines += render_coverage(doc.get("coverage"))
    metrics = run.get("metrics")
    if metrics:
        lines.append(_metrics_line(metrics))
    if vocab:
        lines.append(
            f"Domains ({vocab['source']}): "
            + ", ".join(
                f"{d['id']} [{d['source']}]" if d.get("source") else d["id"]
                for d in vocab["domains"]
            )
        )
    for reason in stale:
        lines.append(f"STALE: {reason}")
    ordered = sorted(doc["proposals"], key=lambda p: p.get("domain_status") != NEEDS_HUMAN)
    waiting = [p["id"] for p in ordered if p.get("domain_status") == NEEDS_HUMAN]
    if waiting:
        lines += [
            f"{len(waiting)} draft(s) need a person to settle the domain (listed first): "
            f"{', '.join(waiting)}",
            "  decide with: rr draft resolve DRAFT_ID --domain CODE [--secondary CODE]",
        ]
    for p in ordered:
        if p.get("kind", "add_row") != "add_row":
            lines += ["", f"{p['id']}  [{p['kind']}]  {p['row']}: add `{p['entry']}`  (by hand)",
                      f"  {p['note']}"]
            continue
        row = p["draft_row"]
        flag = "  NEEDS A PERSON: domain" if p.get("domain_status") == NEEDS_HUMAN else ""
        confidence = (f"confidence {p['confidence']}" if p.get("confidence")
                      else "from scan findings")
        lines += ["", f"{p['id']}  [{p['outcome']}]  {confidence}{flag}"]
        if p.get("domain"):
            lines += _domain_lines(p)
        lines += [
            f"  {row['description']}",
            f"  how: {p['mechanism']}",
            f"  where: {', '.join(row['implementation'])}",
        ]
        for q in p["quotes"]:
            first = q["text"].strip().splitlines()[0] if q["text"].strip() else ""
            lines.append(f"  quote {q['path']}:{q['line']}: {first[:100]}")
        if p["clause_ids"]:
            lines.append(f"  clauses: {', '.join(p['clause_ids'])}")
        for a in p["assumptions"]:
            lines.append(f"  assumes: {a}")
        for a in p["open_questions"]:
            lines.append(f"  question: {a}")
        for w in p["warnings"]:
            lines.append(f"  warning: {w}")
        test = p.get("recommended_test")
        if test:
            lines.append(f"  test to write: {test['name']}: {test['asserts']}")
        if p.get("enriches"):
            lines.append(f"  fills in plan proposal {p['enriches']}")
        if reveal and p.get("suggested_rating"):
            s = p["suggested_rating"]
            lines.append(
                f"  suggested: impact {s['impact_class']}, likelihood {s['likelihood']} "
                f"({s['rationale']})"
            )
    if not reveal and doc["proposals"] and not origin:
        lines += ["", "Suggested ratings are hidden so you rate first; use --reveal after rating."]
    if doc["rejected"]:
        lines += ["", f"{len(doc['rejected'])} draft(s) rejected by the checks:"]
        for r in doc["rejected"]:
            why = "; ".join(r["reasons"])
            lines.append(f"  {r['request']} #{r['index']} {r['title']!r}: {why}")
    for f in doc["failures"]:
        lines.append(f"FAILED {f['request']}: {f['error']}")
    if doc["open_questions"]:
        lines += ["", "Notes:" if origin else "Open questions from the model:"]
        lines += [f"  - {q}" for q in doc["open_questions"]]
    return "\n".join(lines)
