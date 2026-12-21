"""Glue: Decision -> coupling report -> MC/DC solve result."""

from __future__ import annotations

from dataclasses import dataclass

from riskrated.decisions.coupling import CouplingReport, classify, make_feasibility
from riskrated.decisions.ir import COUPLING_UNCOUPLED, COUPLING_UNKNOWN, Decision
from riskrated.decisions.solver import (
    DEFAULT_CONDITION_CAP,
    ConditionCapExceeded,
    Criterion,
    EvalModel,
    SolveResult,
    solve,
)


@dataclass(frozen=True, slots=True)
class Config:
    criterion: Criterion = Criterion.MASKING
    cap: int = DEFAULT_CONDITION_CAP
    model: EvalModel = EvalModel.SHORT_CIRCUIT


@dataclass(frozen=True, slots=True)
class DecisionAnalysis:
    decision: Decision
    coupling: CouplingReport
    result: SolveResult | None
    skipped_reason: str | None


def analyze_decision(decision: Decision, config: Config | None = None) -> DecisionAnalysis:
    cfg = config or Config()
    coupling = classify(decision.conditions)
    if not decision.analyzable:
        return DecisionAnalysis(decision, coupling, None, decision.unanalyzable_reason)
    applied = cfg.criterion
    notes: list[str] = list(decision.semantic_notes)
    if cfg.criterion is Criterion.UNIQUE_CAUSE and coupling.coupling_class != COUPLING_UNCOUPLED:
        applied = Criterion.MASKING
        notes.append(
            f"unique-cause requested but the decision is {coupling.coupling_class}; "
            "masking MC/DC applied (plan 02 section 4)"
        )
    if coupling.coupling_class == COUPLING_UNKNOWN:
        notes.append(
            "coupling unknown: at least one condition could not be read, so whether the "
            "conditions share a variable is not known. No vector was removed for coupling; a "
            "required vector may be infeasible. A human reads the conditions listed under "
            "coupling before relying on these vectors"
        )
    try:
        result = solve(
            decision.expression,
            decision.condition_ids,
            criterion=applied,
            model=cfg.model,
            feasibility=make_feasibility(decision.conditions),
            cap=cfg.cap,
            criterion_requested=cfg.criterion,
            notes=notes,
        )
    except ConditionCapExceeded as exc:
        return DecisionAnalysis(decision, coupling, None, str(exc))
    return DecisionAnalysis(decision, coupling, result, None)
