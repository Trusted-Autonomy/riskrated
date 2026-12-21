"""`rr register provisional-report`: every provisional row, the score a person gave it (if any),
the score `rr --provisional` would use for it, and where those two disagree with the gate.

Read-only. It loads the register without converting anything, so the own score of a row is the
one in the file. The trial score is the one flat number the trial mode gives an unscored row
(`[gate].min_score`, or `--provisional-score N`); it is not a rating.

Discrepancies (one per row at most):

- `own_score_below_gate`: a person scored the row below `[gate].min_score`. The gate does not
  count it at that score, but a flat trial score (`--provisional-override-scored`) would.
- `own_score_uncovered`: a person scored the row at or above the gate and it lacks evidence in
  some layer, so the gate will fail it once the row counts.

Order, worst first: `own_score_uncovered`, then unscored rows the trial gate would fail for lack
of evidence, then `own_score_below_gate`, then the rest; within a group the higher score used
first, then register order.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from .config import Layer
from .register import Register, Row, has_own_score

OWN_SCORE_BELOW_GATE = "own_score_below_gate"
OWN_SCORE_UNCOVERED = "own_score_uncovered"
SCHEMA = "riskrated-provisional-report/1"


@dataclass(frozen=True)
class ReportRow:
    id: str
    own_score: int | None
    trial_score_applied: int | None  # the flat trial score, or None when the row keeps its own
    score_used: int
    covering_tests: int
    missing_layers: tuple[str, ...]
    discrepancy: str | None
    rank: int
    line: int

    def describe(self, gate: int, trial_score: int) -> str:
        if self.discrepancy == OWN_SCORE_BELOW_GATE:
            return (
                f"own score {self.own_score} is below the gate {gate}; a flat trial score "
                f"would count it as {trial_score}"
            )
        if self.discrepancy == OWN_SCORE_UNCOVERED:
            what = (
                "no covering test" if not self.covering_tests
                else f"missing {', '.join(self.missing_layers)} coverage"
            )
            return f"own score {self.own_score} is at or above the gate {gate}; {what}"
        return ""


@dataclass(frozen=True)
class ProvisionalReport:
    gate: int
    trial_score: int
    trial_score_source: str
    override_scored: bool
    rows: tuple[ReportRow, ...]


def build_report(
    register: Register, layers: tuple[Layer, ...], gate: int, trial_score: int,
    trial_score_source: str, override_scored: bool = False,
) -> ProvisionalReport:
    rows = [
        _report_row(row, layers, gate, trial_score, override_scored)
        for row in register.provisional
    ]
    rows.sort(key=lambda r: (r.rank, -r.score_used, r.line))
    return ProvisionalReport(gate, trial_score, trial_score_source, override_scored, tuple(rows))


def _report_row(
    row: Row, layers: tuple[Layer, ...], gate: int, trial_score: int, override_scored: bool
) -> ReportRow:
    own = has_own_score(row)
    applied = trial_score if (not own or override_scored) else None
    used = trial_score if applied is not None else row.score
    missing = tuple(
        layer.name for layer in layers
        if not any(layer.cites(entry) for entry in row.covering_tests)
    )
    discrepancy: str | None = None
    if own and row.score < gate:
        discrepancy = OWN_SCORE_BELOW_GATE
    elif own and missing:
        discrepancy = OWN_SCORE_UNCOVERED
    if discrepancy == OWN_SCORE_UNCOVERED:
        rank = 0
    elif not own and trial_score >= gate and missing:
        rank = 1
    elif discrepancy == OWN_SCORE_BELOW_GATE:
        rank = 2
    else:
        rank = 3
    return ReportRow(
        row.id, row.score if own else None, applied, used, len(row.covering_tests), missing,
        discrepancy, rank, row.line,
    )


def render_text(report: ProvisionalReport, register: Register) -> str:
    out = [
        f"Provisional rows in {register.path}: {len(report.rows)}",
        f"Gate threshold: {report.gate} ([gate].min_score). Trial score: {report.trial_score} "
        f"(from {report.trial_score_source}); one flat number for rows with no score of their "
        f"own, not a rating."
        + (" --provisional-override-scored: it replaces own scores too (what-if)."
           if report.override_scored else " A row with its own score keeps it."),
    ]
    if not report.rows:
        return "\n".join(out)
    header = ("id", "own score", "trial score applied", "score used", "discrepancy")
    table = [header] + [
        (
            r.id,
            "none" if r.own_score is None else str(r.own_score),
            "-" if r.trial_score_applied is None else str(r.trial_score_applied),
            str(r.score_used),
            r.describe(report.gate, report.trial_score),
        )
        for r in report.rows
    ]
    widths = [max(len(line[i]) for line in table) for i in range(len(header))]
    out.append("")
    for n, line in enumerate(table):
        cells = zip(line, widths, strict=True)
        out.append("  ".join(cell.ljust(width) for cell, width in cells).rstrip())
        if n == 0:
            out.append("  ".join("-" * w for w in widths))
    flagged = sum(1 for r in report.rows if r.discrepancy)
    out += ["", f"{flagged} of {len(report.rows)} row(s) flagged."]
    return "\n".join(out)


def render_json(report: ProvisionalReport, register: Register) -> str:
    doc = {
        "schema": SCHEMA,
        "register": str(register.path),
        "gate_threshold": report.gate,
        "trial_score": report.trial_score,
        "trial_score_source": report.trial_score_source,
        "override_scored": report.override_scored,
        "rows": [
            {
                "id": r.id,
                "own_score": r.own_score,
                "trial_score_applied": r.trial_score_applied,
                "score_used": r.score_used,
                "covering_tests": r.covering_tests,
                "missing_layers": list(r.missing_layers),
                "discrepancy": r.discrepancy,
            }
            for r in report.rows
        ],
    }
    return json.dumps(doc, indent=2) + "\n"
