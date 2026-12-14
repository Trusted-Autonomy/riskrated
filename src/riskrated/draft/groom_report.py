"""Writes what `rr draft groom` found: groomed.tsv, groomed.json, summary.md. Plain code."""

from __future__ import annotations

import json
import statistics
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from riskrated import __version__

from .groom import GROOMED_JSON, GROOMED_TSV, SCHEMA, SCHEMA_VERSION, SUMMARY_MD, RunResult
from .groom_bank import Bank

NOTICE = (
    "Advisory only. groom never edits a register, never deletes or changes a draft, and no gate "
    "reads this file. A person decides. `keep` means nothing argued against the candidate; it "
    "does not mean the candidate is true."
)
TSV_COLUMNS = ("id", "groom", "confidence", "flags", "reason", "cluster")


def _cell(value: object) -> str:
    return " ".join(str(value).replace("\t", " ").split())


def tsv_text(records: Sequence[Mapping[str, Any]], review: Mapping[str, Mapping[str, str]] | None
             ) -> str:
    header = list(TSV_COLUMNS) + (["review"] if review is not None else [])
    lines = ["\t".join(header)]
    for r in records:
        row = [
            r["id"], r["groom"], f"{r['confidence']:.2f}", ",".join(r["flags"]),
            _cell(r["reason"]), r["cluster"],
        ]
        if review is not None:
            row.append(_cell(review.get(r["id"], {}).get("verdict", "")))
        lines.append("\t".join(_cell(x) for x in row))
    return "\n".join(lines) + "\n"


def _outcome_class(groom: str) -> str:
    return "duplicate-of" if groom.startswith("duplicate-of:") else groom


def counts(records: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    return dict(Counter(_outcome_class(r["groom"]) for r in records))


def request_stats(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    reqs = [q for r in records for q in r["requests"] if q["status"] == "answered"]
    out: dict[str, Any] = {"requests": len(reqs), "questions": sum(
        1 for r in records for q in r["questions"] if q["status"] == "answered")}
    if reqs:
        lat = sorted(q["latency_ms"] for q in reqs)
        out.update({
            "latency_ms_median": int(statistics.median(lat)),
            "latency_ms_p90": lat[min(len(lat) - 1, int(len(lat) * 0.9))],
            "latency_ms_max": lat[-1],
            "context_chars_median": int(statistics.median(q["context_chars"] for q in reqs)),
            "context_chars_max": max(q["context_chars"] for q in reqs),
        })
    return out


def json_doc(
    result: RunResult, *, bank: Bank, settings: Mapping[str, Any], source: str, url: str | None,
    review: Mapping[str, Mapping[str, str]] | None, total_candidates: int,
) -> dict[str, Any]:
    recs = result.records
    return {
        "schema": SCHEMA, "schema_version": SCHEMA_VERSION, "notice": NOTICE,
        "tool_version": __version__,
        "run": {
            "source": source, "server": url, "bank": bank.source, "bank_sha256": bank.sha256,
            "settings": dict(settings), "started": result.started, "finished": result.finished,
            "candidates_in_drafts": total_candidates, "candidates_groomed": len(recs),
            "reused_from_checkpoint": result.reused, "aborted": result.aborted,
            "notes": result.notes,
        },
        "counts": counts(recs), "requests": request_stats(recs),
        "reviewed": sorted(review) if review is not None else None,
        "candidates": list(recs),
    }


def summary_text(
    result: RunResult, *, bank: Bank, total_candidates: int, out: Path, url: str | None,
) -> str:
    recs = result.records
    by_class = counts(recs)
    domains = sorted({r["domain"] or "?" for r in recs})
    order = ("keep", "duplicate-of", "likely-by-design", "likely-mitigated", "likely-dead-code",
             "needs-human")
    lines = ["# groom summary", "", NOTICE, ""]
    lines += [f"Grooming {len(recs)} of {total_candidates} candidates in the drafts.", ""]
    lines += ["| outcome | " + " | ".join(domains) + " | total |",
              "|---|" + "---|" * (len(domains) + 1)]
    for o in order:
        row = [sum(1 for r in recs if _outcome_class(r["groom"]) == o and (r["domain"] or "?") == d)
               for d in domains]
        lines.append(f"| {o} | " + " | ".join(map(str, row)) + f" | {by_class.get(o, 0)} |")
    flags = Counter(f for r in recs for f in r["flags"])
    lines += ["", "## Flags", ""]
    lines += [f"- {k}: {v}" for k, v in sorted(flags.items())] or ["- none"]
    clusters: dict[str, list[str]] = {}
    for r in recs:
        if r["cluster_size"] > 1:
            clusters.setdefault(r["cluster"], []).append(r["id"])
    lines += ["", "## Duplicate clusters", ""]
    if clusters:
        for rep, members in sorted(clusters.items()):
            lines.append(f"- {rep}: {', '.join(sorted(members))}")
    else:
        lines.append("- none among the candidates groomed")
    st = request_stats(recs)
    lines += ["", "## Server use", ""]
    if st["requests"]:
        lines += [
            f"- server: {url}", f"- requests answered: {st['requests']} "
            f"({st['questions']} questions)",
            f"- latency per request (ms): median {st['latency_ms_median']}, "
            f"p90 {st['latency_ms_p90']}, max {st['latency_ms_max']}",
            f"- context size (chars): median {st['context_chars_median']}, "
            f"max {st['context_chars_max']}",
        ]
    else:
        lines.append("- no request was answered")
    not_asked = Counter(q for r in recs for q in r["not_asked"])
    lines += ["", "## Not groomed, and why", ""]
    if result.aborted:
        lines.append(f"- aborted: {result.aborted}")
    unavailable = [r["id"] for r in recs if "server_unavailable" in r["flags"]]
    if unavailable:
        lines.append(f"- {len(unavailable)} candidate(s) got `needs-human` because the server "
                     "was unreachable; rerun with the same --out to ask again")
    for q, n in sorted(not_asked.items()):
        lines.append(f"- question `{q}` was skipped for {n} candidate(s): its evidence was empty")
    if total_candidates > len(recs):
        lines.append(f"- {total_candidates - len(recs)} candidate(s) in the drafts were not "
                     "selected (--only, --only-reviewed or --limit)")
    lines += [f"- {n}" for n in result.notes]
    lines += ["", f"Question bank: {bank.source} (sha256 {bank.sha256[:12]}).",
              f"Files: {out / GROOMED_TSV}, {out / GROOMED_JSON}, {out / SUMMARY_MD}.", ""]
    return "\n".join(lines)


def write_outputs(
    out: Path, result: RunResult, *, bank: Bank, settings: Mapping[str, Any], source: str,
    url: str | None, review: Mapping[str, Mapping[str, str]] | None, total_candidates: int,
) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    tsv = out / GROOMED_TSV
    tsv.write_text(tsv_text(result.records, review), encoding="utf-8")
    js = out / GROOMED_JSON
    js.write_text(json.dumps(json_doc(
        result, bank=bank, settings=settings, source=source, url=url, review=review,
        total_candidates=total_candidates), indent=2, sort_keys=False) + "\n", encoding="utf-8")
    md = out / SUMMARY_MD
    md.write_text(summary_text(
        result, bank=bank, total_candidates=total_candidates, out=out, url=url), encoding="utf-8")
    return [tsv, js, md]
