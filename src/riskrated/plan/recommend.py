"""`rr plan recommend`: scan the project's facts and recommend a coverage plan for a standard.

For every clause of the pack: the evidence found (links into rows, tests, decisions), the gap, and
recommended actions with a priority taken from the project's own risk tiers. Pure and
deterministic: the same pack and facts give byte-identical plans. Nothing it produces is evidence.
"""

from __future__ import annotations

import hashlib
from typing import Any

from riskrated import __version__
from riskrated.standards.model import COMPILED, JUDGMENT, ROLE_REQUIRED, Clause, MappingSpec, Pack
from riskrated.standards.yamlio import canonical_json

from .collectors import (
    K_JUDGMENT,
    OK,
    UNAVAILABLE,
    CollectorResult,
    Item,
    Suggestion,
    run_collector,
)
from .facts import TIER_PRIORITY, ProjectFacts, scan_fingerprint
from .planfile import (
    A_RECOMMENDED,
    C_RECOMMENDED,
    Constraints,
    Plan,
    PlanAction,
    PlanClause,
)
from .scanview import scan_records_fingerprint

DEFAULT_MAX_TARGETS = 25
UNRATED_PRIORITY = "P2"
TIER_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def effort_for(kind: str, n: int) -> str:
    """A rough size by number of targets: a guide for `max_effort`, not an estimate."""
    if kind in (K_JUDGMENT,):
        return "S"
    if kind == "provide_input":
        return "M"
    return "S" if n <= 3 else "M" if n <= 10 else "L"


def project_priority(facts: ProjectFacts) -> tuple[str, str]:
    gated = [r for r in facts.register.rows if r.id in facts.gated_ids]
    pool = gated or list(facts.register.rows)
    present = {facts.tier(r.id) for r in pool}
    tier = next((t for t in TIER_ORDER if t in present), "LOW")
    scope = "gated rows" if gated else "register rows"
    return (
        TIER_PRIORITY[tier],
        f"project-level action: the highest tier among the {scope} is {tier} "
        f"(scoring model {facts.config.assurance.scoring.model})",
    )


def _group_by_priority(
    facts: ProjectFacts, suggestion: Suggestion
) -> list[tuple[str, str, list[Item]]]:
    """Split a suggestion's items by the priority of the row each one bears on."""
    model = facts.config.assurance.scoring.model
    groups: dict[str, list[Item]] = {}
    basis: dict[str, str] = {}
    for item in suggestion.items:
        if item.row:
            tier = facts.tier(item.row)
            prio = TIER_PRIORITY[tier]
            basis.setdefault(prio, f"target row(s) rated {tier} ({model})")
        else:
            prio = UNRATED_PRIORITY
            basis.setdefault(
                prio,
                "target outside every register row, so it has no rating: treated as HIGH until "
                "a person rates it",
            )
        groups.setdefault(prio, []).append(item)
    return [(p, basis[p], groups[p]) for p in sorted(groups)]


def _make_action(
    clause_id: str,
    suggestion: Suggestion,
    priority: str,
    basis: str,
    targets_all: list[str],
    max_targets: int,
) -> PlanAction:
    ordered = sorted(dict.fromkeys(targets_all))
    shown = ordered[:max_targets]
    title = suggestion.title
    key = hashlib.sha1(f"{title}|{priority}".encode(), usedforsecurity=False).hexdigest()[:6]
    action = PlanAction(
        id=f"{clause_id}:{suggestion.kind}:{priority}:{key}",
        kind=suggestion.kind,
        title=title,
        rationale=suggestion.rationale
        + (
            f" Showing {len(shown)} of {len(ordered)} targets (the limit is a recommend option)."
            if len(ordered) > len(shown)
            else ""
        ),
        targets=shown,
        targets_total=len(ordered),
        priority=priority,
        priority_basis=basis,
        effort=effort_for(suggestion.kind, len(ordered)),
    )
    action.fingerprint = action.compute_fingerprint()
    return action


def _actions_for(
    facts: ProjectFacts, clause_id: str, suggestions: list[Suggestion], max_targets: int
) -> list[PlanAction]:
    actions: list[PlanAction] = []
    seen: set[str] = set()
    for sug in suggestions:
        if sug.items:
            for prio, basis, items in _group_by_priority(facts, sug):
                act = _make_action(
                    clause_id, sug, prio, basis, [i.target for i in items], max_targets
                )
                if act.id not in seen:
                    seen.add(act.id)
                    actions.append(act)
        else:
            prio, basis = project_priority(facts)
            act = _make_action(clause_id, sug, prio, basis, [], max_targets)
            if act.id not in seen:
                seen.add(act.id)
                actions.append(act)
    actions.sort(key=lambda a: (a.priority, a.kind, a.id))
    return actions


def _evidence_data(result: CollectorResult, spec: MappingSpec) -> dict[str, Any]:
    return {
        "mapping": spec.id,
        "collector": result.collector,
        "label": result.label,
        "role": spec.role,
        "verification": spec.verification,
        "status": result.status,
        "strength": result.strength,
        "summary": result.summary,
        "facts": result.facts,
        "links": [{"kind": link.kind, "id": link.id, "note": link.note} for link in result.links],
        "links_total": result.links_total,
    }


def _collect(
    facts: ProjectFacts,
    specs: tuple[MappingSpec, ...],
    cache: dict[str, CollectorResult],
) -> list[tuple[MappingSpec, CollectorResult]]:
    out: list[tuple[MappingSpec, CollectorResult]] = []
    for spec in specs:
        key = spec.collector + canonical_json(spec.params)
        if key not in cache:
            cache[key] = run_collector(spec.collector, facts, spec.params)
        out.append((spec, cache[key]))
    return out


def clause_state(statuses: list[tuple[MappingSpec, str]]) -> str:
    """The evidence state of a compiled clause from its mappings' statuses.

    Every required obligation must be met: a required mapping with no `any_of_group` is one
    obligation; the required mappings sharing an `any_of_group` are one obligation, met when any
    of them is OK (so CI config can satisfy a clause one way and a recorded scan another).
    Not met and an input is missing -> `input-missing`; not met otherwise -> `gap`.
    """
    obligations: dict[str, list[str]] = {}
    for spec, status in statuses:
        if spec.role == ROLE_REQUIRED:
            obligations.setdefault(spec.group or f"\0{spec.id}", []).append(status)
    unmet = [group for group in obligations.values() if OK not in group]
    if any(UNAVAILABLE in group for group in unmet):
        return "input-missing"
    return "gap" if unmet else "evidence-found"


def _required_notes(pairs: list[tuple[MappingSpec, CollectorResult]]) -> list[str]:
    """Gap text of the required mappings that are not met. A met group names no alternative."""
    met = {s.group for s, r in pairs if s.group and s.role == ROLE_REQUIRED and r.status == OK}
    notes: list[str] = []
    grouped: dict[str, list[str]] = {}
    for spec, result in pairs:
        if spec.role != ROLE_REQUIRED or result.status == OK or spec.group in met:
            continue
        text = f"{result.collector}: {result.summary}"
        if spec.group:
            grouped.setdefault(spec.group, []).append(text)
        else:
            notes.append(text)
    notes.extend("any one of: " + " | ".join(texts) for texts in grouped.values())
    return notes


def _recommend_clause(
    clause: Clause,
    facts: ProjectFacts,
    cache: dict[str, CollectorResult],
    max_targets: int,
) -> PlanClause:
    out = PlanClause(id=clause.id, title=clause.title, disposition=clause.disposition or "")
    suggestions: list[Suggestion] = []
    if clause.disposition == COMPILED:
        pairs = _collect(facts, clause.mappings, cache)
        out.evidence = [_evidence_data(r, s) for s, r in pairs]
        out.evidence_state = clause_state([(s, r.status) for s, r in pairs])
        notes = _required_notes(pairs)
        notes += [
            f"{r.collector} (supporting): {r.summary}" for s, r in pairs
            if s.role != ROLE_REQUIRED and r.status != OK
        ]  # fmt: skip
        out.gap = "; ".join(notes)
        for spec, result in pairs:
            if spec.suggest:
                suggestions.extend(result.suggestions)
    elif clause.disposition == JUDGMENT:
        pairs = _collect(facts, clause.context, cache)
        out.context = [_evidence_data(r, s) for s, r in pairs]
        out.evidence_state = "needs-human-judgment"
        assert clause.rubric is not None
        out.gap = "Needs a human answer: " + clause.rubric.question
        suggestions.append(
            Suggestion(
                K_JUDGMENT,
                f"Answer the judgment question for {clause.id}",
                f"{clause.rubric.question} Reviewer role: {clause.rubric.reviewer_role}. "
                f"Look for: {'; '.join(clause.rubric.look_for)}. "
                f"Signs of a gap: {'; '.join(clause.rubric.gap_signs)}.",
            )
        )
        # a context mapping suggests an action only when the pack opts in with `suggest: true`
        for spec, result in pairs:
            if spec.suggest:
                suggestions.extend(result.suggestions)
    else:
        out.evidence_state = "out-of-scope"
        out.gap = f"Not assessed by riskrated: {clause.reason}"
    out.actions = _actions_for(facts, clause.id, suggestions, max_targets)
    out.recommended_action_ids = [a.id for a in out.actions]
    out.evidence_hash = out.compute_evidence_hash()
    return out


def recommend(pack: Pack, facts: ProjectFacts, *, max_targets: int = DEFAULT_MAX_TARGETS) -> Plan:
    cache: dict[str, CollectorResult] = {}
    clauses = [_recommend_clause(c, facts, cache, max_targets) for c in pack.clauses]
    for c in clauses:
        c.status = C_RECOMMENDED
        for a in c.actions:
            a.status = A_RECOMMENDED
    plan = Plan(
        standard={
            "id": pack.id,
            "version": pack.version,
            "pack_sha256": pack.sha256,
            "pack_status": pack.status,
        },
        inputs={
            "config_sha256": facts.config.sha256,
            "register_sha256": facts.register.sha256,
            "map_sha256": facts.map.sha256 if facts.map is not None else None,
            "map_usable": bool(facts.map and facts.map.usable),
            "decisions_root": facts.decisions_root_rel,
            "scan_sha256": scan_fingerprint(facts),
            "scan_records_sha256": scan_records_fingerprint(facts),
            "scoring_model": facts.config.assurance.scoring.model,
        },
        limits={"max_targets_per_action": max_targets},
        tool_version=__version__,
        generation_hash="",
        constraints=Constraints(),
        clauses=clauses,
    )
    plan.generation_hash = plan.compute_generation_hash()
    return plan
