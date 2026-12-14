"""Text and JSON output of `rr check findings` and `rr findings status`."""

from __future__ import annotations

import json

from .analysis import Analysis, Gap, RowFinding
from .model import FindingsData, bound
from .settings import FindingsSettings


def _gap_lines(gap: Gap) -> list[str]:
    sev = f" ({gap.severity})" if gap.severity else ""
    title = f" {gap.title}" if gap.title else ""
    row = f" [row {gap.row_id}]" if gap.row_id else ""
    return [
        f"  - {gap.kind}: {gap.finding_id}{sev}{title}{row}",
        f"      {bound(gap.detail, 400)}",
        f"      next: {bound(gap.next_step, 400)}",
    ]


def _evidence_lines(rf: RowFinding) -> list[str]:
    out: list[str] = []
    for ev in rf.evidence:
        if ev.counts:
            reason = f' reason: "{bound(ev.reason, 120)}"' if ev.reason else ""
            probe = ""
            if ev.probe:
                probe = f"; probed: {ev.probe}"
            out.append(
                f"      KNOWN-OPEN evidence (strict xfail; the finding is open, this is NOT a "
                f"fix): {ev.entry}{reason}{probe}"
            )
        else:
            out.append(f"      not known-open evidence: {ev.entry} ({ev.note or ev.status})")
    return out


def render_check(
    analysis: Analysis, data: FindingsData, settings: FindingsSettings, register_name: str
) -> str:
    failing = analysis.failing(settings)
    lines: list[str] = []
    if failing:
        lines.append(f"Findings gate: FAIL -- {len(failing)} gap(s)")
    else:
        lines.append(
            f"Findings gate: PASS -- {len(data.findings)} imported finding(s) and "
            f"{len(analysis.rows)} register citation(s) are consistent"
        )
    for gap in failing:
        lines.extend(_gap_lines(gap))
    informational = [g for g in analysis.gaps if g not in failing]
    if informational:
        lines.append(f"Informational gaps (not in [findings] fail_on): {len(informational)}")
        for gap in informational:
            lines.extend(_gap_lines(gap))
    known = [rf for rf in analysis.rows if any(e.counts for e in rf.evidence)]
    if known:
        lines.append("")
        lines.append("Known-open findings (accepted as known and open, not as fixed):")
        for rf in known:
            lines.append(f"  {rf.ref.id} <- row {rf.row.id}")
            lines.extend(_evidence_lines(rf))
    edits = [rf for rf in analysis.rows if rf.register_edit]
    if edits:
        lines.append("")
        lines.append("Verified, register still says fixed-unverified (edit by hand):")
        lines.extend(f"  {rf.register_edit}" for rf in edits)
    if analysis.skipped_below_threshold:
        lines.append("")
        lines.append(
            f"Findings below [findings] min_severity/include_suspected, no row required: "
            f"{', '.join(analysis.skipped_below_threshold)}"
        )
    lines.append("")
    lines.append(
        f"Read: {len(data.findings)} finding(s) from {len(data.sources)} report(s); register "
        f"{register_name}; known-open tests "
        f"{'run (probe)' if analysis.probed else 'not run'}."
    )
    lines.append(
        "This checks that reports, register rows and tests agree. It does not show that a "
        "finding is real, that a test demonstrates it, or that a fix is correct."
    )
    return "\n".join(lines)


def render_status(analysis: Analysis, data: FindingsData) -> str:
    cited: dict[tuple[str, str], list[RowFinding]] = {}
    unknown: list[RowFinding] = []
    for rf in analysis.rows:
        if rf.finding is None:
            unknown.append(rf)
        else:
            cited.setdefault(rf.finding.key(), []).append(rf)
    lines = [f"Findings: {len(data.findings)} imported from {len(data.sources)} report(s)"]
    for f in data.findings:
        rows = cited.get(f.key(), [])
        sev = f.severity or "-"
        lines.append(f"{f.id}  {sev:<8} {f.kind:<9} {f.title}")
        if not rows:
            lines.append("    no register row")
        for rf in rows:
            shown = rf.ref.state if rf.computed_state == rf.ref.state else (
                f"{rf.ref.state} -> {rf.computed_state}"
            )
            lines.append(f"    row {rf.row.id}: {shown}")
            lines.extend(_evidence_lines(rf)[:3])
            if rf.register_edit:
                lines.append(f"      edit: {rf.register_edit}")
    for rf in unknown:
        lines.append(
            f"{rf.ref.id}  (cited by row {rf.row.id}, not in any imported report): "
            f"{rf.ref.state}"
        )
    for warning in analysis.warnings:
        lines.append(f"warning: {warning}")
    return "\n".join(lines)


def check_json(analysis: Analysis, settings: FindingsSettings) -> str:
    failing = analysis.failing(settings)
    payload = {
        "schema": "riskrated.findings-check/1",
        "passed": not failing,
        "gaps": [
            {
                "kind": g.kind, "finding_id": g.finding_id, "source_report": g.source_report,
                "row_id": g.row_id, "severity": g.severity, "detail": g.detail,
                "next_step": g.next_step, "fails_gate": g in failing,
            }
            for g in analysis.gaps
        ],
        "citations": [
            {
                "finding_id": rf.ref.id, "row_id": rf.row.id, "register_state": rf.ref.state,
                "computed_state": rf.computed_state, "verification": rf.verification,
                "known_open_evidence": [e.entry for e in rf.evidence if e.counts],
            }
            for rf in analysis.rows
        ],
        "warnings": list(analysis.warnings),
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"
