"""Run the assurance gates together, apply the ratchet and the adoption stage.

`rr check all` is the one command CI is meant to run once a project adopts the 1b controls:
the two 1a gates (unchanged functions), then scoring, profile, requirements and req-links where
configured. Findings are then filtered through the ratchet (if a ratchet file exists) and the
stage (`[mode] stage = "report-only"` reports everything and never fails the build).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from ..config import Config
from ..gates import check_coverage, check_trace
from ..resolvers import EvidenceResolver
from .context import Inputs, read_lock
from .profilegate import check_profile
from .profiles import SELECT_SCORE
from .ratchet import RatchetVerdict, apply_ratchet, finding_key
from .reqlinks import check_requirement_links
from .requirements import RequirementInputs, check_requirements
from .scoring import GateResult, check_scoring


def coverage_result(inputs: Inputs, layer_status: Mapping[str, str]) -> GateResult:
    config = inputs.config
    result = check_coverage(
        inputs.register.rows, config.layers, config.min_score, layer_status,
        require_executed=config.require_executed,
    )
    qualifier = f"listed, not executed: {', '.join(result.not_executed)}" \
        if result.not_executed else ""
    return GateResult("coverage", result.problems, qualifier=qualifier)


def trace_result(inputs: Inputs, resolvers: Mapping[str, EvidenceResolver]) -> GateResult:
    result = check_trace(inputs.register.rows, inputs.config.layers, resolvers)
    return GateResult("trace", result.dead, tuple(result.warnings))


def requirements_result(
    inputs: Inputs, resolvers: Mapping[str, EvidenceResolver], layer_status: Mapping[str, str]
) -> GateResult:
    assert inputs.requirements is not None
    for resolver in resolvers.values():
        resolver.prepare()
    lock = inputs.lock
    return check_requirements(
        inputs.config,
        RequirementInputs(
            requirements=inputs.requirements,
            tags=inputs.tags,
            row_ids=frozenset(r.id for r in inputs.register.rows),
            decision_ids=frozenset(d["id"] for d in lock.decisions) if lock else None,
            layer_status=layer_status,
        ),
        resolvers,
    )


def profile_result(inputs: Inputs) -> GateResult:
    return check_profile(
        inputs.config,
        inputs.register.rows,
        inputs.tiers,
        inputs.requirements or (),
        inputs.tags,
    )


def req_links_result(inputs: Inputs) -> GateResult:
    lock = inputs.lock if inputs.lock is not None else read_lock(inputs.config, required=True)
    assert lock is not None
    known = {r.id for r in inputs.requirements} if inputs.requirements is not None else None
    return check_requirement_links(lock, known)


def run_all(
    inputs: Inputs, resolvers: Mapping[str, EvidenceResolver], layer_status: Mapping[str, str]
) -> list[GateResult]:
    config: Config = inputs.config
    results = [
        coverage_result(inputs, layer_status),
        trace_result(inputs, resolvers),
        check_scoring(config.assurance.scoring, inputs.ratings),
    ]
    if config.assurance.profile.selector != SELECT_SCORE:
        results.append(profile_result(inputs))
    if inputs.requirements is not None:
        results.append(requirements_result(inputs, resolvers, layer_status))
    if inputs.lock is not None:
        results.append(req_links_result(inputs))
    return results


def all_finding_keys(results: list[GateResult]) -> list[str]:
    return [finding_key(r.name, p) for r in results for p in r.problems]


@dataclass(frozen=True)
class Verdict:
    results: tuple[GateResult, ...]
    ratchet: RatchetVerdict | None
    stage: str
    red: bool  # the build is red under the configured stage

    @property
    def raw_red(self) -> bool:
        return any(not r.passed for r in self.results)


def judge(
    inputs: Inputs, results: list[GateResult], *, extra_problems: tuple[str, ...] = ()
) -> Verdict:
    stage = inputs.config.assurance.stage
    ratchet: RatchetVerdict | None = None
    if inputs.ratchet is not None:
        ratchet = apply_ratchet(all_finding_keys(results), inputs.ratchet.accepted)
        failing = bool(ratchet.problems)
    else:
        failing = any(not r.passed for r in results)
    failing = failing or bool(extra_problems)
    return Verdict(tuple(results), ratchet, stage, failing and stage != "report-only")


def stage_exit(failed: bool, stage: str) -> int:
    """Exit code for a gate verdict under the adoption stage: report-only never fails."""
    return 1 if failed and stage != "report-only" else 0
