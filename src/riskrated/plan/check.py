"""`rr plan check`: validate a hand-edited plan before anything is generated from it.

Fail closed (exit 1) on: schema/enum errors; a clause dropped, duplicated or invented; a pack hash
that differs from the pack the plan was made from; a changed disposition; tampered evidence; a
recommended action deleted instead of rejected; a tool-owned action field edited without
`status: modified`; a rejection, modification or exclusion without a reason; a hand-added action
that is malformed. The edited plan's sha256 is recorded so a later report can name its baseline.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from riskrated.config import load_config
from riskrated.errors import RiskratedError
from riskrated.provisional import load_register_noticed
from riskrated.standards.loader import load_pack
from riskrated.standards.model import COMPILED, JUDGMENT, ROLE_REQUIRED, Pack, StandardError
from riskrated.standards.registry import trusted_pack_dir

from .collectors import ACTION_KINDS, GAP, OK, UNAVAILABLE
from .facts import ProjectFacts, scan_fingerprint
from .planfile import (
    A_ADDED,
    A_MODIFIED,
    A_REJECTED,
    ACTION_STATUSES,
    C_EXCLUDED,
    CLAUSE_STATUSES,
    EFFORTS,
    EVIDENCE_STATES,
    PRIORITIES,
    USER_ACTION_PREFIX,
    Plan,
    file_sha256,
    read_plan,
)
from .recommend import DEFAULT_MAX_TARGETS, recommend

RECORD_NAME = "plan-check.json"
REDERIVED_NO = (
    "Evidence re-derived from the project: NO (plan content unverified against the project)"
)


@dataclass
class PlanVerdict:
    plan: Plan | None
    pack: Pack | None
    plan_sha256: str
    problems: list[str]
    warnings: list[str]
    counts: dict[str, int]
    rederived: bool = False

    @property
    def passed(self) -> bool:
        return not self.problems and self.plan is not None and self.pack is not None


def _check_actions(plan: Plan, problems: list[str]) -> None:
    seen: set[str] = set()
    for clause in plan.clauses:
        recommended = set(clause.recommended_action_ids)
        by_id = {a.id: a for a in clause.actions}
        for aid in clause.recommended_action_ids:
            if aid not in by_id:
                problems.append(
                    f"clause {clause.id}: recommended action {aid} was deleted; keep it and set "
                    f"`status: rejected` with a `reason` instead"
                )
        for action in clause.actions:
            where = f"clause {clause.id} action {action.id}"
            if action.id in seen:
                problems.append(f"{where}: action id appears more than once")
            seen.add(action.id)
            if action.status not in ACTION_STATUSES:
                problems.append(f"{where}: status must be one of {', '.join(ACTION_STATUSES)}")
            if action.kind not in ACTION_KINDS:
                problems.append(f"{where}: unknown kind {action.kind!r}")
            if action.priority not in PRIORITIES:
                problems.append(f"{where}: priority must be one of {', '.join(PRIORITIES)}")
            if action.effort not in EFFORTS:
                problems.append(f"{where}: effort must be one of {', '.join(EFFORTS)}")
            if not action.title.strip():
                problems.append(f"{where}: title must not be blank")
            if action.id in recommended:
                if action.status == A_ADDED:
                    problems.append(f"{where}: a recommended action cannot have status added")
                if action.compute_fingerprint() != action.fingerprint:
                    if action.status != A_MODIFIED:
                        problems.append(
                            f"{where}: a tool-owned field (kind/title/rationale/targets/priority/"
                            f"effort) was edited; set `status: modified` with a `reason`"
                        )
                elif action.status == A_MODIFIED:
                    problems.append(
                        f"{where}: status modified but no tool-owned field differs from the "
                        f"recommendation; use accepted"
                    )
                if action.status in (A_REJECTED, A_MODIFIED) and not action.reason.strip():
                    problems.append(f"{where}: status {action.status} needs a `reason`")
            else:
                if action.status != A_ADDED or not action.id.startswith(USER_ACTION_PREFIX):
                    problems.append(
                        f"{where}: not a recommended action; a hand-added action needs an id "
                        f"starting {USER_ACTION_PREFIX!r} and `status: added`"
                    )
                elif not action.rationale.strip():
                    problems.append(f"{where}: an added action needs a `rationale`")


def _check_evidence_against_pack(plan: Plan, pack: Pack, problems: list[str]) -> None:
    """Every evidence entry must match the pack's mapping it claims to come from. The plan can not
    invent a mapping, change its role or its review status, or carry a malformed entry."""
    by_pack = {c.id: c for c in pack.clauses}
    for pc in plan.clauses:
        clause = by_pack.get(pc.id)
        if clause is None:
            continue
        where = f"clause {pc.id}"
        if clause.disposition == COMPILED:
            specs, entries, other = clause.mappings, pc.evidence, pc.context
            state_ok: set[str] = {"evidence-found", "gap", "input-missing"}
        elif clause.disposition == JUDGMENT:
            specs, entries, other = clause.context, pc.context, pc.evidence
            state_ok = {"needs-human-judgment"}
        else:
            specs, entries, other = (), [], [*pc.evidence, *pc.context]
            state_ok = {"out-of-scope"}
        if other:
            problems.append(f"{where}: carries evidence the pack's disposition does not allow")
        if pc.evidence_state not in state_ok:
            problems.append(
                f"{where}: evidence_state {pc.evidence_state!r} is impossible for a "
                f"{clause.disposition} clause"
            )
        if len(entries) != len(specs):
            problems.append(
                f"{where}: {len(entries)} evidence entries but the pack defines {len(specs)} "
                f"mapping(s)"
            )
            continue
        derived: list[tuple[Any, str]] = []
        for spec, entry in zip(specs, entries, strict=True):
            label = f"{where} mapping {spec.id}"
            if not _entry_well_formed(entry):
                problems.append(f"{label}: the evidence entry is malformed")
                continue
            for key, expected in (
                ("mapping", spec.id), ("collector", spec.collector), ("role", spec.role),
                ("verification", spec.verification),
            ):  # fmt: skip
                if entry[key] != expected:
                    problems.append(
                        f"{label}: {key} {entry[key]!r} differs from the pack's {expected!r}"
                    )
            derived.append((spec, entry["status"]))
        if clause.disposition == COMPILED and len(derived) == len(specs):
            required = [s for sp, s in derived if sp.role == ROLE_REQUIRED]
            if any(s == UNAVAILABLE for s in required):
                expected_state = "input-missing"
            elif any(s == GAP for s in required):
                expected_state = "gap"
            else:
                expected_state = "evidence-found"
            if pc.evidence_state != expected_state:
                problems.append(
                    f"{where}: evidence_state {pc.evidence_state!r} does not follow from its "
                    f"required evidence ({expected_state!r})"
                )


_ENTRY_STR_KEYS = ("mapping", "collector", "label", "role", "verification", "status", "strength",
                   "summary")  # fmt: skip


def _entry_well_formed(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    if any(not isinstance(entry.get(k), str) for k in _ENTRY_STR_KEYS):
        return False
    if entry["status"] not in (OK, GAP, UNAVAILABLE):
        return False
    links = entry.get("links")
    if not isinstance(links, list) or not isinstance(entry.get("links_total"), int):
        return False
    return all(
        isinstance(link, dict) and all(isinstance(link.get(k), str) for k in ("kind", "id", "note"))
        for link in links
    ) and isinstance(entry.get("facts"), dict)


def _rederive(
    plan: Plan,
    pack: Pack,
    facts: ProjectFacts,
    stale: list[str],
    strict: bool,
    problems: list[str],
) -> None:
    """Run `recommend` again on the project and compare the tool-owned content. A difference on
    an unchanged project means the plan's evidence was edited or forged; a difference after the
    project changed is stale evidence (reported through `stale`)."""
    if plan.inputs.get("map_sha256") != (facts.map.sha256 if facts.map else None):
        stale.append("rr map result")
    if plan.inputs.get("scan_sha256") != scan_fingerprint(facts):
        stale.append("decision scan")
    raw_limit = plan.limits.get("max_targets_per_action", DEFAULT_MAX_TARGETS)
    limit = raw_limit if isinstance(raw_limit, int) and raw_limit >= 1 else DEFAULT_MAX_TARGETS
    fresh = {c.id: c for c in recommend(pack, facts, max_targets=limit).clauses}
    differing: list[str] = []
    for pc in plan.clauses:
        fc = fresh.get(pc.id)
        if fc is None:
            continue
        if fc.compute_evidence_hash() != pc.compute_evidence_hash():
            differing.append(f"clause {pc.id}: evidence, gap or action ids differ")
            continue
        fresh_actions = {a.id: a for a in fc.actions}
        for a in pc.actions:
            if a.status in (A_ADDED, A_MODIFIED):
                continue
            twin = fresh_actions.get(a.id)
            if twin is None or twin.compute_fingerprint() != a.compute_fingerprint():
                differing.append(f"clause {pc.id}: action {a.id} differs")
    if differing and (not stale or strict):
        problems.append(
            "the plan's tool-owned content differs from what `rr plan recommend` gives for this "
            "project now, so it was edited or is stale: "
            + "; ".join(differing[:10])
            + (f"; and {len(differing) - 10} more" if len(differing) > 10 else "")
        )
    elif differing:
        stale.append("evidence (it no longer matches a fresh recommendation)")


def check_plan(
    plan_path: Path,
    *,
    pack_dir: Path | None = None,
    config_path: Path | None = None,
    root: Path | None = None,
    strict: bool = False,
    facts_for: Callable[[Plan], ProjectFacts] | None = None,
) -> PlanVerdict:
    plan, problems = read_plan(plan_path)
    sha = file_sha256(plan_path)
    warnings: list[str] = []
    counts = {"clauses": 0, "rejected_actions": 0, "excluded_clauses": 0, "added_actions": 0}
    if plan is None:
        return PlanVerdict(None, None, sha, problems, warnings, counts)

    pack: Pack | None = None
    try:
        directory = pack_dir
        if directory is None:
            directory = trusted_pack_dir(str(plan.standard.get("id", "")))
            if directory is None:
                raise StandardError(
                    f"the plan names standard {plan.standard.get('id')!r}, which is not a shipped "
                    f"or installed pack; pass --pack-dir <directory> to check it against a pack "
                    f"you supply (a plan never selects a pack from a path)"
                )
        pack = load_pack(directory)
        if pack.id != plan.standard.get("id"):
            problems.append(
                f"the plan is for standard {plan.standard.get('id')!r} but the pack is {pack.id!r}"
            )
        if plan.standard.get("pack_status") != pack.status:
            problems.append(
                f"the plan records pack_status {plan.standard.get('pack_status')!r} but the pack "
                f"is {pack.status!r}"
            )
    except RiskratedError as exc:
        problems.append(str(exc))
    if pack is not None:
        if plan.standard.get("pack_sha256") != pack.sha256:
            problems.append(
                f"the pack changed since the plan was made (plan "
                f"{str(plan.standard.get('pack_sha256'))[:12]}, pack {pack.sha256[:12]}); "
                f"re-run `rr plan recommend` and re-apply your edits"
            )
        by_pack = {c.id: c for c in pack.clauses}
        seen: set[str] = set()
        for pc in plan.clauses:
            if pc.id in seen:
                problems.append(f"clause {pc.id}: appears more than once in the plan")
            seen.add(pc.id)
            if pc.id not in by_pack:
                problems.append(f"clause {pc.id}: not in the pack (invented clause)")
            elif (by_pack[pc.id].disposition or "") != pc.disposition:
                problems.append(
                    f"clause {pc.id}: disposition {pc.disposition!r} differs from the pack's "
                    f"{by_pack[pc.id].disposition!r}"
                )
        for missing in sorted(set(by_pack) - seen):
            problems.append(
                f"clause {missing}: DROPPED from the plan; every clause must stay "
                f"(exclude it with a reason instead)"
            )

    if pack is not None:
        _check_evidence_against_pack(plan, pack, problems)
    for clause in plan.clauses:
        where = f"clause {clause.id}"
        if clause.status not in CLAUSE_STATUSES:
            problems.append(f"{where}: status must be one of {', '.join(CLAUSE_STATUSES)}")
        if clause.status == C_EXCLUDED and not clause.exclude_reason.strip():
            problems.append(f"{where}: status excluded needs an `exclude_reason`")
        if clause.evidence_state not in EVIDENCE_STATES:
            problems.append(f"{where}: unknown evidence_state {clause.evidence_state!r}")
        if clause.compute_evidence_hash() != clause.evidence_hash:
            problems.append(
                f"{where}: the tool-owned evidence, gap or recommended_action_ids were edited "
                f"(evidence_hash mismatch); evidence is only changed by `rr plan recommend`"
            )
        counts["rejected_actions"] += sum(1 for a in clause.actions if a.status == A_REJECTED)
        counts["added_actions"] += sum(1 for a in clause.actions if a.status == A_ADDED)
        counts["excluded_clauses"] += 1 if clause.status == C_EXCLUDED else 0
    counts["clauses"] = len(plan.clauses)
    _check_actions(plan, problems)
    if plan.compute_generation_hash() != plan.generation_hash:
        problems.append(
            "generation_hash does not match the plan's tool-owned content: the evidence, the "
            "generated block or an action fingerprint was edited"
        )

    stale: list[str] = []
    rederived = False
    if config_path is not None:
        try:
            config = load_config(config_path, root)
            register = load_register_noticed(
                config.resolve(config.register_path), config.register_format
            )
        except RiskratedError as exc:
            problems.append(f"cannot compare the plan with the project: {exc}")
        else:
            if plan.inputs.get("config_sha256") != config.sha256:
                stale.append("config")
            if plan.inputs.get("register_sha256") != register.sha256:
                stale.append("register")
            if facts_for is not None and pack is not None:
                try:
                    facts = facts_for(plan)
                except RiskratedError as exc:
                    problems.append(f"cannot re-derive the plan's evidence: {exc}")
                else:
                    _rederive(plan, pack, facts, stale, strict, problems)
                    rederived = True
            if stale:
                message = (
                    f"the {' and '.join(stale)} changed since the plan was made; its evidence "
                    f"may be stale (re-run `rr plan recommend` to refresh)"
                )
                (problems if strict else warnings).append(message)
    if not rederived:
        message = REDERIVED_NO + " (pass --config, and --map if the plan was made with one)"
        (problems if strict else warnings).append(message)
    if pack is not None and pack.status != "practitioner-reviewed":
        warnings.append(f"pack status is {pack.status}: its mappings and rubrics are UNVERIFIED")
    untouched = sum(1 for c in plan.clauses if c.status == "recommended")
    if untouched:
        warnings.append(f"{untouched} clause(s) still have status recommended (not yet reviewed)")
    return PlanVerdict(plan, pack, sha, problems, warnings, counts, rederived)


def record_verdict(verdict: PlanVerdict, path: Path) -> None:
    data: dict[str, Any] = {
        "schema": "rr-plan-check",
        "schema_version": 1,
        "verdict": "pass" if verdict.passed else "fail",
        "plan_sha256": verdict.plan_sha256,
        "generation_hash": verdict.plan.generation_hash if verdict.plan else None,
        "pack_sha256": verdict.plan.standard.get("pack_sha256") if verdict.plan else None,
        "counts": verdict.counts,
        "evidence_rederived_from_project": verdict.rederived,
        "problems": verdict.problems,
        "warnings": verdict.warnings,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
