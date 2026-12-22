"""The standards report: "evidence against" a standard, clause by clause.

It lists, per clause, the evidence riskrated found, the gaps, the plan's actions and the items a
human must judge, and it says which evidence is automated and which still needs a person. It does
not say anyone complies, passes or is certified: a report like this is an aid for software and
operations auditors, nothing more. The plan baseline hash and the pack hash are printed so a reader
can tell exactly which plan and which version of the standard the report describes.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from riskrated.standards.model import (
    COMPILED,
    JUDGMENT,
    OUT_OF_SCOPE,
    PENDING_APPROVER,
    Clause,
    Pack,
)

from .planfile import A_REJECTED, C_EXCLUDED, Plan, PlanAction, PlanClause

ACTIVE_ACTION_STATUSES = ("recommended", "accepted", "modified", "added")


@dataclass(frozen=True)
class Skipped:
    clause: str
    action: str
    kind: str
    target: str
    reason: str


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _links_line(links: Sequence[dict[str, Any]], total: int) -> str:
    if not links:
        return ""
    shown = ", ".join(f"`{link['id']}`" for link in links)
    more = f" (+{total - len(links)} more in the plan)" if total > len(links) else ""
    return f" Links: {shown}{more}."


def _evidence_lines(
    entries: Sequence[dict[str, Any]], *, automated: bool, verification: dict[str, str]
) -> list[str]:
    if not entries:
        return []
    who = "automated" if automated else "fact shown to the reviewer, not a finding"
    lines = [
        f"| Check | Result | Strength | What it found ({who}) | Mapping |",
        "|---|---|---|---|---|",
    ]
    for e in entries:
        # `verification` comes from the pack, never from the plan file: a plan cannot vouch for a
        # mapping's review status.
        state = verification.get(e["mapping"], "unknown").upper()
        mapping = f"{e['mapping']} ({e['role']}, {state})"
        lines.append(
            f"| {_cell(e['label'])} | {e['status']} | {e['strength']} | {_cell(e['summary'])}"
            f"{_cell(_links_line(e['links'], e['links_total']))} | {mapping} |"
        )
    return lines


def _action_line(a: PlanAction) -> str:
    base = f"- **{a.priority}** `{a.kind}` [{a.status}] {a.title}"
    if a.targets_total:
        base += f" ({a.targets_total} target(s), effort {a.effort})"
    else:
        base += f" (effort {a.effort})"
    if a.status == A_REJECTED:
        base += f"; REJECTED: {a.reason}"
    elif a.reason:
        base += f"; reason: {a.reason}"
    if a.owner:
        base += f"; owner {a.owner}"
    return base


def _clause_section(
    clause: Clause, pc: PlanClause, skipped: Sequence[Skipped], *, reviewed: bool
) -> list[str]:
    verif = {m.id: m.verification for m in (*clause.mappings, *clause.context)}
    lines = [
        f"#### {clause.id} {clause.title}",
        "",
        f"- Disposition: **{clause.disposition}**; evidence state: **{pc.evidence_state}**"
        f"; plan status: {pc.status}",
        "- Paraphrase (own words"
        + ("" if reviewed else ", UNVERIFIED: no practitioner has reviewed it")
        + f"): {clause.paraphrase}",
    ]
    if pc.status == C_EXCLUDED:
        lines.append(f"- EXCLUDED by the plan owner: {pc.exclude_reason}")
    if pc.owner:
        lines.append(f"- Owner: {pc.owner}")
    if pc.notes:
        lines.append(f"- Notes: {pc.notes}")
    lines.append("")
    if clause.disposition == COMPILED:
        lines += ["**Evidence found (automated):**", ""]
        lines += _evidence_lines(pc.evidence, automated=True, verification=verif)
        lines += ["", f"**Gaps:** {pc.gap or 'none found by the automated checks'}", ""]
        lines += [
            f"**What the automation covers:** {clause.automated_scope}",
            "",
            f"**Needs human review:** {clause.human_review}",
            "",
        ]
    elif clause.disposition == JUDGMENT:
        rubric = clause.rubric
        assert rubric is not None
        lines += ["**Judgment item (human review; riskrated gives no verdict):**", ""]
        lines += [f"- Question: {rubric.question}", f"- Reviewer role: {rubric.reviewer_role}"]
        lines += [f"- Look for: {x}" for x in rubric.look_for]
        lines += [f"- Signs of a gap: {x}" for x in rubric.gap_signs]
        lines += [
            "- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____",
            "",
        ]
        if pc.context:
            lines += ["**Facts shown to the reviewer:**", ""]
            lines += _evidence_lines(pc.context, automated=False, verification=verif)
            lines.append("")
    else:
        lines += [
            f"**Not assessed by riskrated.** {clause.reason} "
            f"(approver: {clause.approver}"
            f"{' - NOT YET APPROVED' if clause.approver == PENDING_APPROVER else ''}).",
            "",
        ]
    if pc.actions:
        lines += ["**Plan actions:**", ""]
        lines += [_action_line(a) for a in pc.actions]
        lines.append("")
    mine = [s for s in skipped if s.clause == clause.id]
    if mine:
        lines += ["**Not generated at apply:**", ""]
        lines += [f"- `{s.kind}` {s.target or s.action}: {s.reason}" for s in mine]
        lines.append("")
    return lines


def render_report(
    pack: Pack,
    plan: Plan,
    *,
    plan_sha256: str | None,
    skipped: Sequence[Skipped] = (),
    generated_files: Sequence[str] = (),
    rederived: bool = False,
) -> str:
    by_plan = {c.id: c for c in plan.clauses}
    reviewed = pack.status == "practitioner-reviewed"
    counts = pack.counts()
    states = Counter(c.evidence_state for c in plan.clauses)
    action_status: Counter[str] = Counter(a.status for c in plan.clauses for a in c.actions)
    lines: list[str] = [
        f"# Evidence against {pack.title}",
        "",
        "riskrated is an aid for software auditors and operations auditors. This report lists "
        "the evidence riskrated found in the project's risk register, tests and decisions, the "
        "gaps, and the questions a person must answer. It does not state, and must not be read "
        "as stating, that the project meets, satisfies or is certified against the standard.",
        "",
        "## Basis",
        "",
        f"- Standard pack: `{pack.id}` {pack.version}, status **{pack.status}**, "
        f"sha256 `{pack.sha256}`",
        f"- Standard: {pack.edition} ({pack.authority}); {len(pack.clauses)} clauses",
        f"- Plan baseline hash (sha256 of the edited plan file): "
        f"`{plan_sha256 or 'none: no edited plan supplied; a fresh recommendation'}`",
        "- Evidence re-derived from the project: "
        + (
            "yes (checked against a fresh recommendation)"
            if rederived
            else "NO (plan content unverified against the project)"
        ),
        f"- Plan generation hash (tool-owned content): `{plan.generation_hash}`",
        f"- Inputs: config `{plan.inputs.get('config_sha256')}`, register "
        f"`{plan.inputs.get('register_sha256')}`, rr map `{plan.inputs.get('map_sha256')}`, "
        f"decision scan `{plan.inputs.get('scan_sha256')}`",
        f"- Scoring model: {plan.inputs.get('scoring_model')}; decisions root: "
        f"`{plan.inputs.get('decisions_root')}`",
        f"- Constraints in the plan: exclude_paths={plan.constraints.exclude_paths}, "
        f"exclude_rows={plan.constraints.exclude_rows}, max_effort={plan.constraints.max_effort}, "
        f"min_priority={plan.constraints.min_priority}",
        "",
        "## What is automated and what needs a person",
        "",
        "- **Automated evidence**: results computed by riskrated collectors from the project's own "
        "files and from an `rr map` result. They are reproducible and say what a check saw, not "
        "that a security practice is carried out.",
        "- **Needs human review**: every judgment clause, the part of each compiled clause the "
        "automation cannot reach (stated per clause), and every out-of-scope clause.",
        (
            "- Pack status: practitioner-reviewed."
            if reviewed
            else "- **UNVERIFIED**: no practitioner has reviewed this pack."
        )
        + f" {len(pack.unverified_mappings())} mapping(s) are UNVERIFIED and "
        f"{sum(1 for c in pack.clauses if c.approver == PENDING_APPROVER)} out-of-scope clause(s) "
        "have a PENDING approver.",
        "- Nothing the plan generates (scaffold stubs, proposed rows or citations) is evidence.",
        "",
        "## Summary",
        "",
        f"- Clauses: {len(pack.clauses)} (compiled {counts[COMPILED]}, judgment "
        f"{counts[JUDGMENT]}, out_of_scope {counts[OUT_OF_SCOPE]})",
        f"- Code-verifiable: {pack.coverage_line()}",
        "- Evidence state: " + ", ".join(f"{k} {states[k]}" for k in sorted(states)),
        "- Plan actions: "
        + (", ".join(f"{k} {action_status[k]}" for k in sorted(action_status)) or "none"),
        "",
        "## Clauses",
        "",
    ]
    practices = {p.id: p for p in pack.practices}
    group_titles = dict(pack.groups)
    last_group = last_practice = ""
    for clause in pack.clauses:
        practice = practices[clause.practice]
        if practice.group != last_group:
            lines += [f"### {practice.group} - {group_titles[practice.group]}", ""]
            last_group = practice.group
        if clause.practice != last_practice:
            lines += [f"{practice.id}: {practice.title}", ""]
            last_practice = clause.practice
        lines += _clause_section(clause, by_plan[clause.id], skipped, reviewed=reviewed)
    if skipped:
        lines += ["## Not generated at apply", ""]
        for s in skipped:
            lines.append(f"- {s.clause} `{s.kind}` {s.target or s.action}: {s.reason}")
        lines.append("")
    if generated_files:
        lines += ["## Generated files (none of them is evidence)", ""]
        lines += [f"- `{f}`" for f in generated_files]
        lines.append("")
    lines += [
        "## Limits",
        "",
        *[f"- {n}" for n in pack.non_claims],
        "- Dead and suspect citations come from the `rr map` result, not from the `rr check trace` "
        "gate (which runs the test collector out of process).",
        "- Guard-shaped decisions are a code shape (a decision that raises or asserts), not a "
        "security classification.",
        "",
    ]
    return "\n".join(lines)
