"""Say what a run would do, before it does anything: `rr draft plan` and `rr draft run --dry-run`.

Both print `render_plan` for the same `RunPlan` the run itself would use, so the numbers agree.
Nothing here calls a model or writes a file (the caller may write `plan_json` to a path it was
given).
"""

from __future__ import annotations

import shlex
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from .ledger import REQUEST_OK, build_coverage
from .model import Facts
from .prompts import redaction_counts
from .runplan import REASON_NOT_ALLOWED, REASON_SECRET_CONTENT, RunPlan, estimate_tokens
from .segments import render_slice

LISTED_COMPONENTS = 40


def planned_coverage(facts: Facts, plan: RunPlan) -> dict[str, Any]:
    """The ledger as it would stand if every selected request were answered."""
    return build_coverage(facts, plan, {r.key: REQUEST_OK for r in plan.selected})


def cost_estimate(plan: RunPlan, max_output_tokens: int) -> dict[str, Any]:
    """Tokens (always, from characters) and dollars (only when prices are configured)."""
    tokens_in = estimate_tokens(plan.planned_chars)
    out: dict[str, Any] = {"tokens_in_estimate": tokens_in}
    lim = plan.limits
    if lim.usd_per_mtok_in is None or lim.usd_per_mtok_out is None:
        out["usd"] = None
        out["note"] = (
            "cost is not worked out: set usd_per_mtok_in and usd_per_mtok_out in [draft] "
            "(there is no built-in price, they change)"
        )
        return out
    cost_in = tokens_in * lim.usd_per_mtok_in / 1e6
    cost_out = len(plan.selected) * max_output_tokens * lim.usd_per_mtok_out / 1e6
    out["usd_input"] = round(cost_in, 2)
    out["usd_output_upper_bound"] = round(cost_out, 2)
    out["usd"] = round(cost_in + cost_out, 2)
    out["note"] = (
        f"input from the token estimate; output taken as the most each request may return "
        f"({max_output_tokens} tokens), so an upper bound"
    )
    return out


def _unread_by_reason(entries: Sequence[dict[str, Any]]) -> Counter[str]:
    """Lines of code not read, by reason, for a set of file entries from the ledger."""
    out: Counter[str] = Counter()
    for e in entries:
        if e["status"] == "read":
            continue
        if e.get("not_read"):
            for n in e["not_read"]:
                a, _, b = n["lines"].partition("-")
                out[n["reason"]] += int(b or a) - int(a) + 1
        else:
            left = e["lines_total"] - e["lines_test"]
            if left > 0:
                out[e.get("reason") or "unknown"] += left
    return out


def _by_component(
    facts: Facts, plan: RunPlan, coverage: dict[str, Any]
) -> list[dict[str, Any]]:
    files_of: dict[str, list[dict[str, Any]]] = {}
    component_of_path = {p: c.name for c in facts.components for p in c.files}
    for e in coverage["files"]:
        files_of.setdefault(component_of_path.get(e["path"], ""), []).append(e)
    rows = []
    for c in coverage["components"]:
        name = c["name"]
        requests = plan.requests_of(name)
        candidates = [r for r in plan.candidates if r.component == name]
        chars = sum(r.chars for r in requests)
        entries = files_of.get(name, [])
        slices = sum(e.get("slices_total", 0) for e in entries)
        rows.append({
            "name": name, "status": c["status"], "files": c["files"],
            "lines_total": c["lines_total"], "lines_read": c["lines_read"], "slices": slices,
            "requests": len(requests), "requests_candidate": len(candidates),
            "chars": chars, "tokens": estimate_tokens(chars),
            "not_read": dict(sorted(_unread_by_reason(entries).items())),
            "request_chars": [r.chars for r in requests],
        })
    return rows


def plan_json(
    plan: RunPlan, facts: Facts, *, max_output_tokens: int, command: str
) -> dict[str, Any]:
    coverage = planned_coverage(facts, plan)
    slices = [s for sf in plan.segmented.values() for s in sf.slices]
    big = max(slices, key=lambda s: s.chars) if slices else None
    small = min(slices, key=lambda s: s.chars) if slices else None
    return {
        "schema": "rr-draft-plan",
        "settings": plan.limits.to_dict(),
        "totals": {
            **coverage["totals"],
            "slices": len(slices),
            "requests": len(plan.selected),
            "requests_candidate": len(plan.candidates),
            "chars": plan.planned_chars,
            "tokens_estimate": estimate_tokens(plan.planned_chars),
            "seconds_to_plan": round(plan.seconds, 2),
            "largest_slice": {"key": big.key, "chars": big.chars} if big else None,
            "smallest_slice": {"key": small.key, "chars": small.chars} if small else None,
        },
        "cost": cost_estimate(plan, max_output_tokens),
        "components": _by_component(facts, plan, coverage),
        "requests": [
            {"component": r.component, "index": r.index, "chars": r.chars, "rank": r.rank,
             "key": r.key, "slices": [s.key for s in r.slices]}
            for r in plan.selected
        ],
        "cut": [
            {"component": r.component, "index": r.index, "chars": r.chars,
             "reason": plan.cut[r.key]}
            for r in plan.candidates if r.key in plan.cut
        ],
        "not_allowed": _unread_by(plan, REASON_NOT_ALLOWED),
        "secret_content": _unread_by(plan, REASON_SECRET_CONTENT),
        "redactions": dict(_redactions_by_file(plan)),
        "command": command,
    }


def _unread_by(plan: RunPlan, reason: str) -> dict[str, str]:
    return {p: why for p, (r, why) in sorted(plan.unread_files.items()) if r == reason}


def render_plan(
    plan: RunPlan, facts: Facts, *, max_output_tokens: int, command: str, provider: str | None,
) -> str:
    data = plan_json(plan, facts, max_output_tokens=max_output_tokens, command=command)
    t, lim = data["totals"], plan.limits
    rows = data["components"]
    lines = [
        f"Plan: {t['components_total']} component(s), {t['files_total']} file(s), "
        f"{t['lines_total']:,} lines of code (test code not counted). Nothing is sent.",
        "Limits: " + ", ".join([
            f"{lim.max_input_chars:,} chars per request",
            "no total limit" if lim.max_total_chars is None
            else f"{lim.max_total_chars:,} chars in total",
            "no per-component request limit" if lim.max_chunks is None
            else f"{lim.max_chunks} request(s) per component",
            f"stop above {lim.max_requests} requests",
        ]) + (" (--all)" if lim.take_all else ""),
        "",
        f"{'component':<34}{'files':>6}{'lines':>10}{'slices':>8}{'req':>5}{'chars':>11}"
        f"{'~tokens':>10}  read",
    ]
    shown = sorted(rows, key=lambda r: (-r["lines_total"], r["name"]))[:LISTED_COMPONENTS]
    for r in shown:
        pct = f"{100 * r['lines_read'] // r['lines_total']}%" if r["lines_total"] else "-"
        why = ", ".join(f"{n:,} {reason}" for reason, n in r["not_read"].items())
        lines.append(
            f"{r['name'][:33]:<34}{r['files']:>6}{r['lines_total']:>10,}{r['slices']:>8}"
            f"{r['requests']:>5}{r['chars']:>11,}{r['tokens']:>10,}  {pct}"
            + (f"  (not read: {why})" if why else "")
        )
    if len(rows) > len(shown):
        lines.append(f"... and {len(rows) - len(shown)} smaller component(s); see --json")
    pct_all = f"{100 * t['lines_read'] // t['lines_total']}%" if t["lines_total"] else "n/a"
    lines += [
        "",
        f"Total: {t['requests']} request(s) ({t['requests_candidate']} before limits), "
        f"{t['chars']:,} chars, about {t['tokens_estimate']:,} input tokens "
        "(estimate: characters / 4; earlier titles repeated to later requests are not counted).",
        f"Reads {t['lines_read']:,} of {t['lines_total']:,} lines ({pct_all}); "
        f"{t['components_read']} component(s) in full, {t['components_partial']} in part, "
        f"{t['components_not_read']} not at all.",
        f"Slices: {t['slices']:,}; largest {_slice(t['largest_slice'])}, "
        f"smallest {_slice(t['smallest_slice'])}. Planned in {t['seconds_to_plan']} s.",
    ]
    cost = data["cost"]
    lines.append(
        f"Cost: about ${cost['usd']} ({cost['note']})." if cost["usd"] is not None
        else f"Cost: {cost['note']}."
    )
    not_read: Counter[str] = Counter()
    for r in rows:
        not_read.update(r["not_read"])
    for reason, n in sorted(not_read.items()):
        lines.append(f"Not read, {reason}: {n:,} line(s). {_REASON_TEXT.get(reason, '')}".rstrip())
    for p, why in list(data["not_allowed"].items())[:10]:
        lines.append(f"  not allowed to send: {p}: {why}")
    if len(data["not_allowed"]) > 10:
        lines.append(f"  and {len(data['not_allowed']) - 10} more not-allowed files")
    lines += redaction_lines(plan)
    for p, why in list(data["secret_content"].items())[:10]:
        lines.append(f"  withheld, secret content: {p}: {why}")
    if len(data["secret_content"]) > 10:
        lines.append(f"  and {len(data['secret_content']) - 10} more secret-content files")
    if plan.over_request_cap:
        lines.append(
            f"WARNING: {len(plan.selected)} requests is above the cap of {lim.max_requests}. "
            "`rr draft run` will refuse until you raise --max-requests or narrow the run."
        )
    prov = f" (provider {provider})" if provider else ""
    lines += ["", f"To run this plan{prov}: {command}"]
    return "\n".join(lines)


_REASON_TEXT = {
    "budget": "Raise --max-total-chars, or use --all.",
    "max-chunks": "Raise --max-chunks, or use --all.",
    "not-allowed": "The [llm] allow and deny lists, or the built-in deny list, exclude them.",
    "secret-content": "Withheld whole: a private key block, or mostly secret patterns.",
    "too-large": "One line or file is bigger than a whole request, or over the 1 MB file limit.",
    "not-selected": "--component named other components.",
    "binary": "Not text.",
    "not-utf8": "Not UTF-8 text.",
}


def _slice(s: dict[str, Any] | None) -> str:
    return f"{s['key']} ({s['chars']:,} chars)" if s else "none"


def run_command(argv_tail: Sequence[str]) -> str:
    return "rr draft run " + " ".join(shlex.quote(a) for a in argv_tail)


def format_redactions(counts: Mapping[str, int]) -> str:
    """`  (redacted: email 2, dob 1)`, or nothing when no value was replaced."""
    if not counts:
        return ""
    return "  (redacted: " + ", ".join(f"{k} {n}" for k, n in sorted(counts.items())) + ")"


def _redactions_by_file(plan: RunPlan) -> list[tuple[str, dict[str, int]]]:
    paths = sorted({s.path for r in plan.selected for s in r.slices})
    return [(p, dict(plan.segmented[p].redactions)) for p in paths if plan.segmented[p].redactions]


def redaction_lines(plan: RunPlan, limit: int = 10) -> list[str]:
    """Per file the scrubber changed, what it replaced (by kind), for the files the plan would
    send. The scrubber matches patterns only; see docs/how-it-drafts.md for what it cannot find."""
    rows = _redactions_by_file(plan)
    if not rows:
        return ["Redacted before sending: nothing matched a scrubber pattern (this is not proof "
                "the files hold no personal data)."]
    total = sum(sum(c.values()) for _, c in rows)
    out = [f"Redacted before sending: {total} value(s) in {len(rows)} file(s):"]
    out += [f"  {p}: " + ", ".join(f"{k} {n}" for k, n in sorted(c.items()))
            for p, c in rows[:limit]]
    if len(rows) > limit:
        out.append(f"  and {len(rows) - limit} more file(s)")
    return out


def request_lines(plan: RunPlan) -> list[str]:
    """What each selected request would send: its files and the line ranges of each."""
    out = []
    for r in plan.selected:
        out.append(f"request {r.label}  {r.chars:,} chars, {len(r.slices)} slice(s)")
        spans: dict[str, list[str]] = {}
        shown: dict[str, list[str]] = {}
        for s in r.slices:
            spans.setdefault(s.path, []).append(f"{s.start}-{s.end}")
            shown.setdefault(s.path, []).append(render_slice(plan.segmented[s.path], s))
        for path, ranges in spans.items():
            note = format_redactions(redaction_counts("\n".join(shown[path])))
            out.append(f"  send {path} lines {','.join(ranges)}{note}")
    return out
