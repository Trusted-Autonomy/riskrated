"""The gap list: the current gaps as a T-SEC style working paper (`rr gaps`).

Format (the shape of a review report's section 3 and section 5, so `rr findings import` reads
back what is written here):

    | ID | Sev | File:line | What | Fix | Gap | Next step |        findings that have a gap
    | Test | Isolates | Setup / inputs | Expected |                tests still to be written

A T-SEC row is emitted only for gaps that need a new test (a finding with no register row, an
open finding with no known-open test). The reviewer's own test proposals for that finding are
reused when the imported report has them; otherwise a row is synthesised from the finding.
Numbering is positional (T-SEC-1 ... in table order), the order is the order of the findings in
the imported reports; there is no timestamp, so the same inputs give the same bytes.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from ..config import Config
from ..gates import coverage_failures
from ..register import Register
from .analysis import Analysis, Gap
from .model import (
    GAP_OPEN_WITHOUT_EVIDENCE,
    GAP_REVIEW_FINDING_WITHOUT_ROW,
    Finding,
    FindingsData,
    GapTest,
    bound,
)

FORMATS = ("t-sec", "markdown", "json")
_NEEDS_TEST = (GAP_REVIEW_FINDING_WITHOUT_ROW, GAP_OPEN_WITHOUT_EVIDENCE)
_CELL_MAX = 300


@dataclass(frozen=True)
class UncoveredRow:
    row_id: str
    score: int
    problem: str


@dataclass(frozen=True)
class GapList:
    gaps: tuple[Gap, ...]
    findings: tuple[Finding, ...]  # findings that have at least one gap, report order
    tests: tuple[GapTest, ...]  # numbered T-SEC-1..n
    uncovered: tuple[UncoveredRow, ...]
    register_path: str


def _slug(text: str, limit: int) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
    if len(slug) > limit:
        slug = slug[:limit].rsplit("_", 1)[0] if "_" in slug[:limit] else slug[:limit]
    return slug.strip("_")


def synthesise(finding: Finding) -> GapTest:
    name = "test_" + re.sub(r"[^a-z0-9]", "", finding.id.lower())[:12]
    title = _slug(finding.title, 48)
    if title:
        name += "_" + title
    where = (
        ", ".join(loc.text() for loc in finding.locations)
        or finding.file_line or "the code the finding names"
    )
    what = finding.summary or finding.title
    expected = (
        f'Marked @pytest.mark.xfail(strict=True, reason="{finding.id}: {finding.title}") while '
        f"the finding is open; passes once it is fixed"
    )
    if finding.fix:
        expected += f": {finding.fix}"
    return GapTest(
        test=name,
        isolates=(finding.id,),
        setup=bound(f"Reproduce at {where}: {what}", _CELL_MAX),
        expected=bound(expected, _CELL_MAX),
    )


def build(
    config: Config, register: Register, analysis: Analysis, data: FindingsData,
    *, include_uncovered: bool,
) -> GapList:
    with_gaps: dict[tuple[str, str], Finding] = {}
    for gap in analysis.gaps:
        for finding in data.by_id(gap.finding_id, gap.source_report):
            with_gaps.setdefault(finding.key(), finding)
    ordered = tuple(f for f in data.findings if f.key() in with_gaps)

    wanted: list[Finding] = []
    for gap in analysis.gaps:
        if gap.kind in _NEEDS_TEST:
            for finding in data.by_id(gap.finding_id, gap.source_report):
                if finding not in wanted:
                    wanted.append(finding)
    wanted.sort(key=lambda f: data.findings.index(f))
    tests: list[GapTest] = []
    seen: set[tuple[str, str]] = set()
    for finding in wanted:
        provided = [
            t for t in data.gap_tests
            if finding.id in t.isolates and t.source_report in ("", finding.source_report)
        ]
        for t in provided or [synthesise(finding)]:
            key = (t.source_report, t.test)
            if key not in seen:
                seen.add(key)
                tests.append(t)
    numbered = tuple(
        GapTest(t.test, t.isolates, t.setup, t.expected, f"T-SEC-{n}", t.source_report, 0)
        for n, t in enumerate(tests, start=1)
    )

    uncovered: tuple[UncoveredRow, ...] = ()
    if include_uncovered:
        failures, _ = coverage_failures(register.rows, config.layers, config.min_score)
        uncovered = tuple(UncoveredRow(row.id, row.score, problem) for row, problem in failures)
    return GapList(analysis.gaps, ordered, numbered, uncovered, str(config.register_path))


def _cell(text: str) -> str:
    return " ".join(text.split()).replace("|", "\\|")


def _sev_cell(f: Finding) -> str:
    if f.severity is None:
        return _cell(f.severity_note) or "-"
    return _cell(f"**{f.severity}** {f.severity_note}".strip())


def _what_cell(f: Finding) -> str:
    return _cell(f"**{f.title}.** {f.summary}" if f.summary else f.title)


def _location_cell(f: Finding) -> str:
    if f.locations:
        return _cell(", ".join(f"`{loc.text()}`" for loc in f.locations))
    return _cell(f.file_line)


def render_t_sec(gl: GapList) -> str:
    lines = [
        "# Gap list",
        "",
        f"Written by `rr gaps` from the register `{gl.register_path}`: {len(gl.gaps)} gap(s), "
        f"{len(gl.tests)} test(s) to write. Working paper input for a human; it states where "
        f"findings, register rows and tests disagree and proves nothing about the code.",
        "",
    ]
    for kind, heading, what in (
        ("confirmed", "Findings with gaps", "What"),
        ("suspected", "Suspected findings with gaps", "Scenario"),
    ):
        members = [f for f in gl.findings if f.kind == kind]
        if not members:
            continue
        lines += [
            f"## {heading}", "",
            f"| ID | Sev | File:line | {what} | Fix | Gap | Next step |",
            "|---|---|---|---|---|---|---|",
        ]
        for f in members:
            mine = [
                g for g in gl.gaps
                if g.finding_id == f.id and g.source_report == f.source_report
            ]
            kinds = ", ".join(dict.fromkeys(g.kind for g in mine))
            steps = " / ".join(dict.fromkeys(g.next_step for g in mine))
            lines.append(
                f"| {f.id} | {_sev_cell(f)} | {_location_cell(f)} | {_what_cell(f)} | "
                f"{_cell(f.fix)} | {_cell(kinds)} | {_cell(bound(steps, _CELL_MAX))} |"
            )
        lines.append("")
    if gl.tests:
        lines += [
            "## Gap list: ready-to-write tests", "",
            "| Test | Isolates | Setup / inputs | Expected |",
            "|---|---|---|---|",
        ]
        for t in gl.tests:
            lines.append(
                f"| {t.id} `{t.test}` | {_cell(', '.join(t.isolates))} | {_cell(t.setup)} | "
                f"{_cell(t.expected)} |"
            )
        lines.append("")
    if gl.uncovered:
        lines += [
            "## Register rows below the coverage threshold", "",
            "| Row | Score | Problem |", "|---|---|---|",
        ]
        lines += [f"| {u.row_id} | {u.score} | {_cell(u.problem)} |" for u in gl.uncovered]
        lines.append("")
    if not (gl.gaps or gl.uncovered):
        lines += ["No gaps.", ""]
    return "\n".join(lines)


def render_markdown(gl: GapList) -> str:
    lines = [
        "# Gaps", "",
        f"Register `{gl.register_path}`: {len(gl.gaps)} finding gap(s), "
        f"{len(gl.uncovered)} row(s) below the coverage threshold.",
        "",
    ]
    if gl.gaps:
        lines += ["| Gap | Finding | Sev | Row | Detail | Next step |", "|---|---|---|---|---|---|"]
        for g in gl.gaps:
            lines.append(
                f"| {g.kind} | {g.finding_id} | {g.severity or '-'} | {g.row_id or '-'} | "
                f"{_cell(bound(g.detail, _CELL_MAX))} | {_cell(bound(g.next_step, _CELL_MAX))} |"
            )
        lines.append("")
    if gl.uncovered:
        lines += ["| Row | Score | Problem |", "|---|---|---|"]
        lines += [f"| {u.row_id} | {u.score} | {_cell(u.problem)} |" for u in gl.uncovered]
        lines.append("")
    if not (gl.gaps or gl.uncovered):
        lines += ["No gaps.", ""]
    return "\n".join(lines)


def render_json(gl: GapList) -> str:
    payload = {
        "schema": "riskrated.gaps/1",
        "register": gl.register_path,
        "gaps": [
            {
                "kind": g.kind, "finding_id": g.finding_id, "source_report": g.source_report,
                "row_id": g.row_id, "severity": g.severity, "title": g.title,
                "detail": g.detail, "next_step": g.next_step,
            }
            for g in gl.gaps
        ],
        "tests": [
            {"id": t.id, "test": t.test, "isolates": list(t.isolates), "setup": t.setup,
             "expected": t.expected}
            for t in gl.tests
        ],
        "uncovered_rows": [
            {"row_id": u.row_id, "score": u.score, "problem": u.problem} for u in gl.uncovered
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def render(gl: GapList, fmt: str) -> str:
    if fmt == "t-sec":
        return render_t_sec(gl)
    if fmt == "markdown":
        return render_markdown(gl)
    return render_json(gl)
