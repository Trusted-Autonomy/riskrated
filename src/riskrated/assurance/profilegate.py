"""`rr check profile`: the method-table gate (plan 01, 5.4, task 1b-T5).

Under the shipped `legacy` profile this IS the 1a coverage gate (it calls the same function and
prints the same problem lines), so the first adopter's backend service keeps one verdict until
it migrates.
Under a tier profile every row is looked up by its derived tier; each HR cell must be met, R and
NA cells are reported only. Evidence presence is checked the way the coverage gate checks it
(a citation with the layer prefix); that the citation resolves is the traceability gate's job.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from ..config import Config
from ..errors import ConfigError
from ..gates import check_coverage
from ..register import Row
from .profiles import (
    ALL_LAYERS,
    METHODS,
    REQUIREMENT_TESTS,
    SELECT_SCORE,
    VALIDATION_SCENARIOS,
    VERIFICATION_TESTS,
    Profile,
)
from .requirements import Requirement, linked_tests
from .scoring import GateResult

MET = "met"
UNMET = "unmet"
UNCHECKED = "unchecked"


@dataclass(frozen=True)
class MethodResult:
    method: str
    level: str
    status: str  # met | unmet | unchecked
    detail: str
    rationale: str = ""


def _layer_for(config: Config, profile: Profile, method: str) -> str:
    name = profile.layer_map.get(method)
    if name is None or not any(layer.name == name for layer in config.layers):
        raise ConfigError(
            f"profile {profile.name}: method {method} maps to layer {name!r}, which is not a "
            f"configured layer (set [profile.layer_map].{method})"
        )
    return name


def validate_profile_against_config(config: Config, profile: Profile, needs_reqs: bool) -> None:
    """Config-level preconditions of HR cells (exit 2 when broken, never a silent pass)."""
    for methods in profile.cells.values():
        for method, cell in methods.items():
            if cell.level != "HR":
                continue
            if method in (VERIFICATION_TESTS, VALIDATION_SCENARIOS):
                _layer_for(config, profile, method)
            if method == REQUIREMENT_TESTS and not needs_reqs:
                raise ConfigError(
                    f"profile {profile.name} requires requirement tests (HR), but "
                    f"[requirements].path is not configured"
                )


def evaluate_row(
    config: Config,
    profile: Profile,
    row: Row,
    tier: str,
    requirements: Sequence[Requirement],
    tags: Mapping[str, list[str]],
) -> list[MethodResult]:
    cells = profile.cells.get(tier, {})
    results: list[MethodResult] = []
    for method in METHODS:
        cell = cells.get(method)
        if cell is None or cell.level == "NA":
            continue
        if method in (VERIFICATION_TESTS, VALIDATION_SCENARIOS):
            layer_name = _layer_for(config, profile, method)
            layer = next(lay for lay in config.layers if lay.name == layer_name)
            ok = any(layer.cites(e) for e in row.covering_tests)
            detail = (
                f"cites {layer.name} ({layer.prefix}) evidence" if ok
                else f"cites no {layer.name} ({layer.prefix}) evidence"
            )
            results.append(MethodResult(method, cell.level, MET if ok else UNMET, detail,
                                        cell.rationale))
        elif method == REQUIREMENT_TESTS:
            linked = [r for r in requirements if row.id in r.rows]
            if not linked:
                results.append(MethodResult(method, cell.level, UNMET,
                                            "linked to no requirement", cell.rationale))
            else:
                bare = [r.id for r in linked if not linked_tests(r, tags)]
                if bare:
                    results.append(MethodResult(
                        method, cell.level, UNMET,
                        f"requirement(s) without a test: {', '.join(bare)}", cell.rationale))
                else:
                    results.append(MethodResult(
                        method, cell.level, MET,
                        f"requirement(s) with tests: {', '.join(r.id for r in linked)}",
                        cell.rationale))
        elif method == ALL_LAYERS:
            missing = [
                layer.name for layer in config.layers
                if not any(layer.cites(e) for e in row.covering_tests)
            ]
            if missing:
                results.append(MethodResult(
                    method, cell.level, UNMET,
                    f"cites no evidence from layer(s): {', '.join(missing)}", cell.rationale))
            else:
                results.append(MethodResult(method, cell.level, MET,
                                            "cites evidence from every configured layer",
                                            cell.rationale))
        else:
            target = f" (target {cell.target})" if cell.target else ""
            results.append(MethodResult(method, cell.level, UNCHECKED,
                                        f"no checker yet{target}", cell.rationale))
    return results


def check_profile(
    config: Config,
    rows: tuple[Row, ...],
    tiers: Mapping[str, str],
    requirements: Sequence[Requirement],
    tags: Mapping[str, list[str]],
) -> GateResult:
    profile = config.assurance.profile
    validate_profile_against_config(
        config, profile, needs_reqs=config.assurance.requirements_path is not None
    )
    if profile.selector == SELECT_SCORE:
        coverage = check_coverage(rows, config.layers, config.min_score)
        return GateResult(
            "profile", coverage.problems,
            (f"profile legacy: {coverage.gated_rows} row(s) with score >= {config.min_score} "
             f"gated; identical to `rr check coverage`",),
        )
    problems: list[str] = []
    reported: dict[tuple[str, str], list[str]] = {}
    for row in rows:
        tier = tiers[row.id]
        for result in evaluate_row(config, profile, row, tier, requirements, tags):
            if result.status == UNMET and result.level == "HR":
                problems.append(
                    f"{row.id} (tier {tier}): {result.method} is HR but the row {result.detail}"
                )
            elif result.status == UNMET:
                reported.setdefault((tier, result.method), []).append(row.id)
    notes = [
        f"recommended (R), not gated: {method} at {tier}: {len(ids)} row(s) short "
        f"({', '.join(ids[:6])}{', ...' if len(ids) > 6 else ''})"
        for (tier, method), ids in sorted(reported.items())
    ]
    notes.append(
        "methods with no checker yet (structural coverage tracing, mutation, review "
        "independence, fault injection) are listed as recommended and are not verified"
    )
    return GateResult("profile", tuple(problems), tuple(notes))
