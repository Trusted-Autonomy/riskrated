"""The coverage ledger: for every component and file, how much of it a model was shown.

A drafts file lists the risks a model found in the code it was shown. It says nothing about code it
was not shown. The ledger is the other half of that statement: it lists, per component and per
file, which lines were read and which were not, and why. A reader can tell "no risk found here"
from "nobody looked here".

Status of a file or a component:

    read       every line of non-test code was shown to the model and the request answered
    partial    some lines were read and some were not
    not-read   no line was read

Why lines were not read (`reason`):

    budget                the run's character budget (`max_total_chars`) was used up first
    max-chunks            the per-component request cap (`max_chunks`) was reached
    not-allowed           the egress path rules do not allow the file to be sent: the built-in
                          denylist (a secret-store name), `[llm].deny_paths`, or no `allow_paths`
    secret-content        the file's content was withheld whole: it holds a private key block, or
                          is mostly secret patterns (checked after the name rules; the file name
                          was allowed). Secrets and personal-data patterns (email, phone, card,
                          iban, ssn, ip) in an ordinary code file are scrubbed in place and do
                          not make it unread
    request-failed        the request that held the lines failed (no answer, or a malformed one)
    pending               the run stopped before that request was made (interrupted)
    binary, not-utf8      the file is not text and was never read from disk
    too-large             one line or slice, or a whole file (over 1 MB), is bigger than a request
    not-selected          `--component` named other components
    test-code             the whole file is test code (compiled for tests only)

How a file was cut (`segmentation`): `symbols` (by the items a parser found), `lines` (no parser for
the language), `parse-failed-fallback` (the parser could not read it), `no-grammar-fallback` (the
grammar is not installed). A fallback cuts at blank lines, so the pieces are less meaningful but
nothing is left out.

Test files named as tests by path (`tests/`, `*_test.go`) are not part of any component; they are
counted once under `test_code`.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from .facts import component_of
from .languages import is_test_path
from .model import Facts
from .runplan import REASON_NOT_ALLOWED, REASON_SECRET_CONTENT, REASON_TOO_LARGE, RunPlan
from .segments import SegmentedFile, Slice

STATUS_READ = "read"
STATUS_PARTIAL = "partial"
STATUS_NOT_READ = "not-read"

REQUEST_OK = "ok"
REQUEST_FAILED = "failed"

_SEGMENTATION = {
    "symbols": "symbols",
    "lines": "lines",
    "lines-parse-failed": "parse-failed-fallback",
    "lines-no-grammar": "no-grammar-fallback",
}

NOTE = (
    "`read` means the lines were shown to a model whose answer came back. It does not mean they "
    "were found safe: a model's silence about code is not evidence about it. Lines not read are "
    "listed with the reason."
)


def _ranges(spans: Sequence[tuple[int, int]]) -> list[str]:
    out: list[tuple[int, int]] = []
    for a, b in sorted(spans):
        if out and out[-1][1] + 1 >= a:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return [f"{a}-{b}" if a != b else str(a) for a, b in out]


def _file_entry(
    path: str, lines_total: int, *, status: str, reason: str | None = None,
    segmentation: str | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {"path": path, "status": status}
    if reason:
        entry["reason"] = reason
    if segmentation:
        entry["segmentation"] = segmentation
    entry.update({"lines_total": lines_total, "lines_read": 0, "lines_test": 0})
    return entry


def _segmented_entry(
    sf: SegmentedFile, state_of: Mapping[str, str]
) -> dict[str, Any]:
    reads: list[Slice] = []
    unread: list[tuple[Slice, str]] = []
    for s in sf.slices:
        state = state_of.get(s.key, "pending")
        if state == "read":
            reads.append(s)
        else:
            unread.append((s, state))
    if not sf.slices and sf.lines_test:
        status, reason = STATUS_NOT_READ, "test-code"
    elif not unread:
        status, reason = STATUS_READ, None
    else:
        weight: Counter[str] = Counter()
        for s, why in unread:
            weight[why] += s.lines
        reason = sorted(weight, key=lambda w: (-weight[w], w))[0]
        status = STATUS_PARTIAL if reads else STATUS_NOT_READ
    entry = _file_entry(
        sf.path, sf.lines_total, status=status, reason=reason,
        segmentation=_SEGMENTATION[sf.segmentation],
    )
    entry["lines_read"] = sum(s.lines for s in reads)
    entry["lines_test"] = sf.lines_test
    entry["slices_total"] = len(sf.slices)
    entry["slices_read"] = len(reads)
    if reads:
        entry["read"] = _ranges([(s.start, s.end) for s in reads])
    if unread:
        by_reason: dict[str, list[tuple[int, int]]] = {}
        for s, why in unread:
            by_reason.setdefault(why, []).append((s.start, s.end))
        entry["not_read"] = [
            {"lines": rng, "reason": why}
            for why, spans in sorted(by_reason.items())
            for rng in _ranges(spans)
        ]
    return entry


def _component_status(entries: Sequence[Mapping[str, Any]]) -> str:
    if all(e["status"] == STATUS_READ for e in entries):
        return STATUS_READ
    if any(e["lines_read"] for e in entries):
        return STATUS_PARTIAL
    return STATUS_NOT_READ


def build_coverage(
    facts: Facts, plan: RunPlan, states: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """The ledger for `plan`. `states` maps a request key to `ok` or `failed`; a selected request
    with no state is `pending` (not yet made)."""
    states = states or {}
    state_of: dict[str, str] = {}
    for r in plan.selected:
        request_state = states.get(r.key)
        why = (
            "read" if request_state == REQUEST_OK
            else "request-failed" if request_state == REQUEST_FAILED
            else "pending"
        )
        for s in r.slices:
            state_of[s.key] = why
    state_of.update({k: v for k, v in plan.reasons.items() if k not in state_of})

    skipped_by_component: dict[str, list[Any]] = {}
    for sk in facts.skipped_files:
        if not is_test_path(sk.path, None):
            skipped_by_component.setdefault(component_of(sk.path), []).append(sk)

    planned = set(plan.components)
    files_out: list[dict[str, Any]] = []
    components_out: list[dict[str, Any]] = []
    for component in facts.components:
        entries: list[dict[str, Any]] = []
        for path in component.files:
            fact = facts.file(path)
            total = fact.lines if fact else 0
            if component.name not in planned:
                entries.append(
                    _file_entry(path, total, status=STATUS_NOT_READ, reason="not-selected")
                )
            elif path in plan.segmented:
                entries.append(_segmented_entry(plan.segmented[path], state_of))
            else:
                reason = plan.unread_files.get(path, ("not-read", ""))[0]
                entries.append(_file_entry(path, total, status=STATUS_NOT_READ, reason=reason))
        for sk in skipped_by_component.get(component.name, ()):
            entries.append(
                _file_entry(
                    sk.path, sk.lines, status=STATUS_NOT_READ, reason=sk.reason
                )
            )
        entries.sort(key=lambda e: e["path"])
        requests = [r for r in plan.selected if r.component == component.name]
        done = sum(1 for r in requests if states.get(r.key) == REQUEST_OK)
        failed = sum(1 for r in requests if states.get(r.key) == REQUEST_FAILED)
        cut = sum(1 for r in plan.candidates if r.component == component.name and r.key in plan.cut)
        components_out.append({
            "name": component.name,
            "status": _component_status(entries),
            "files": len(entries),
            "lines_total": sum(e["lines_total"] - e["lines_test"] for e in entries),
            "lines_read": sum(e["lines_read"] for e in entries),
            "requests": {
                "planned": len(requests), "done": done, "failed": failed,
                "pending": len(requests) - done - failed, "cut": cut,
            },
        })
        files_out.extend(entries)

    test_files = [f for f in facts.files if f.is_test]
    status_count = Counter(c["status"] for c in components_out)
    file_count = Counter(f["status"] for f in files_out)
    selected = plan.selected
    done_total = sum(1 for r in selected if states.get(r.key) == REQUEST_OK)
    failed_total = sum(1 for r in selected if states.get(r.key) == REQUEST_FAILED)
    return {
        "note": NOTE,
        "totals": {
            "lines_total": sum(c["lines_total"] for c in components_out),
            "lines_read": sum(c["lines_read"] for c in components_out),
            "lines_test": sum(f["lines_test"] for f in files_out),
            "components_total": len(components_out),
            "components_read": status_count[STATUS_READ],
            "components_partial": status_count[STATUS_PARTIAL],
            "components_not_read": status_count[STATUS_NOT_READ],
            "files_total": len(files_out),
            "files_read": file_count[STATUS_READ],
            "files_partial": file_count[STATUS_PARTIAL],
            "files_not_read": file_count[STATUS_NOT_READ],
            "slices_total": sum(f.get("slices_total", 0) for f in files_out),
            "slices_read": sum(f.get("slices_read", 0) for f in files_out),
            "requests_planned": len(selected),
            "requests_done": done_total,
            "requests_failed": failed_total,
            "requests_pending": len(selected) - done_total - failed_total,
            "requests_cut": len(plan.cut),
            "slices_too_large": sum(1 for r in plan.reasons.values() if r == REASON_TOO_LARGE),
        },
        "components": components_out,
        "files": files_out,
        "test_code": {"files": len(test_files), "lines": sum(f.lines for f in test_files)},
    }


def render_coverage(coverage: Any, *, listed: int = 15) -> list[str]:
    """The coverage summary `rr draft show` prints first. Tolerates a file written before the
    ledger existed (an empty value or the old per-component list)."""
    if not isinstance(coverage, dict) or "totals" not in coverage:
        if coverage:
            return ["COVERAGE: recorded in an older format; run `rr draft plan` to see current."]
        return ["COVERAGE: not recorded in this file; treat every component as not fully read."]
    t = coverage["totals"]
    pct = f"{100 * t['lines_read'] / t['lines_total']:.0f}%" if t["lines_total"] else "n/a"
    lines = [
        f"COVERAGE: {t['lines_read']} of {t['lines_total']} lines of code read ({pct}); "
        f"{t['components_read']} of {t['components_total']} components read in full, "
        f"{t['components_partial']} in part, {t['components_not_read']} not at all.",
        "Risks in code that was not read are not in this list. A risk missing here is not a "
        "finding of safety.",
    ]
    if t["requests_failed"] or t["requests_pending"]:
        lines.append(
            f"  requests: {t['requests_done']} answered, {t['requests_failed']} failed, "
            f"{t['requests_pending']} not made."
        )
    # Files never sent, by cause: the path rules (`not-allowed`) are a setting you can change, the
    # content gate (`secret-content`) is a finding about the file.
    by_cause = {
        why: sorted(
            f["path"] for f in coverage.get("files", ())
            if f.get("status") == STATUS_NOT_READ and f.get("reason") == why
        )
        for why in (REASON_NOT_ALLOWED, REASON_SECRET_CONTENT)
    }
    if by_cause[REASON_NOT_ALLOWED]:
        lines.append(
            f"  {len(by_cause[REASON_NOT_ALLOWED])} file(s) not allowed by the path rules "
            f"({REASON_NOT_ALLOWED})."
        )
    if by_cause[REASON_SECRET_CONTENT]:
        shown = by_cause[REASON_SECRET_CONTENT]
        lines.append(
            f"  {len(shown)} file(s) withheld for secret content ({REASON_SECRET_CONTENT}), not "
            f"sent: {', '.join(shown[:listed])}" + (f" and {len(shown) - listed} more"
                                                      if len(shown) > listed else "")
        )
    left = [c for c in coverage["components"] if c["status"] != STATUS_READ]
    for c in left[:listed]:
        lines.append(
            f"  {c['status']:<8} {c['name']}: {c['lines_read']} of {c['lines_total']} lines"
        )
    if len(left) > listed:
        lines.append(f"  and {len(left) - listed} more components not fully read (see `coverage`)")
    return lines
