"""Profiles as method tables (plan 01, section 5.4). Schema provisional v1.

A profile maps a rigor tier to methods, one cell per method:

HR  highly recommended, GATED: `rr check profile` fails a row that does not satisfy it
R   recommended, REPORTED only (the report lists what is missing; the gate does not fail)
NA  not applicable

Any cell below HR needs a recorded rationale (a cell that quietly says "not needed" is the
cheapest way to weaken a gate). Only methods the library can check today may be HR; a method
with no checker yet (structural coverage tracing is phase 4, mutation is phase 4, review
independence and fault injection have no evidence source) is R or NA, and the shipped table
says so in its rationale. A configuration that makes such a cell HR is rejected: a gate that
cannot be verified must not pretend to gate.

Shipped profiles:

``legacy``      reproduces the 1a coverage gate exactly: rows whose recorded score is at or above
                `[gate].min_score` need evidence in every configured layer. Selected by score
                threshold, not tier, because the legacy threshold is a free number.
``default-v2``  tier-selected. HIGH and CRITICAL need requirement tests, verification tests and
                validation scenarios.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..errors import ConfigError

LEGACY = "legacy"
DEFAULT_V2 = "default-v2"
CUSTOM = "custom"
PROFILE_NAMES = (LEGACY, DEFAULT_V2, CUSTOM)

LEVELS = ("NA", "R", "HR")
SELECT_TIER = "tier"
SELECT_SCORE = "score-threshold"

ALL_LAYERS = "layer_evidence"
REQUIREMENT_TESTS = "requirement_tests"
VERIFICATION_TESTS = "verification_tests"
VALIDATION_SCENARIOS = "validation_scenarios"
STRUCTURAL = "structural_coverage"
MUTATION = "mutation_check"
REVIEW = "review_independence"
FAULT = "fault_injection"

# method -> (enforceable now, allowed `target` values or None)
METHODS: dict[str, tuple[bool, tuple[str, ...] | None]] = {
    ALL_LAYERS: (True, None),
    REQUIREMENT_TESTS: (True, None),
    VERIFICATION_TESTS: (True, None),
    VALIDATION_SCENARIOS: (True, None),
    STRUCTURAL: (False, ("none", "statement", "decision", "mcdc")),
    MUTATION: (False, None),
    REVIEW: (False, ("self", "peer", "independent")),
    FAULT: (False, None),
}
# Phase 7 hooks (plan 09 4.3 item 5): accepted, stored, hashed in the baseline, not enforced.
RESERVED_ATTRS = ("independence", "evidence_period")
DEFAULT_LAYER_MAP = {VERIFICATION_TESTS: "verification", VALIDATION_SCENARIOS: "validation"}
LEGACY_TIER_KEY = "*"


@dataclass(frozen=True)
class Cell:
    level: str
    rationale: str = ""
    target: str | None = None
    reserved: tuple[tuple[str, str], ...] = ()

    def value(self) -> dict[str, object]:
        """What the control baseline hashes (the rationale text is not policy)."""
        out: dict[str, object] = {"level": self.level}
        if self.target is not None:
            out["target"] = self.target
        if self.reserved:
            out["reserved"] = dict(self.reserved)
        return out


@dataclass(frozen=True)
class Profile:
    name: str
    selector: str
    cells: dict[str, dict[str, Cell]]
    layer_map: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_LAYER_MAP))

    def value(self) -> dict[str, object]:
        return {
            "name": self.name,
            "selector": self.selector,
            "layer_map": dict(sorted(self.layer_map.items())),
            "cells": {
                tier: {m: cell.value() for m, cell in sorted(methods.items())}
                for tier, methods in sorted(self.cells.items())
            },
        }


def validate_cell(where: str, method: str, cell: Cell) -> None:
    if method not in METHODS:
        raise ConfigError(f"{where}: unknown method {method!r} (known: {', '.join(METHODS)})")
    if cell.level not in LEVELS:
        raise ConfigError(f"{where}: level must be one of {', '.join(LEVELS)}, got {cell.level!r}")
    enforceable, targets = METHODS[method]
    if cell.level == "HR" and not enforceable:
        raise ConfigError(
            f"{where}: {method} cannot be HR: the library has no checker for it yet, and a gate "
            f"that cannot be verified must not pretend to gate (use R with a rationale)"
        )
    if cell.level != "HR" and not cell.rationale.strip():
        raise ConfigError(f"{where}: a {cell.level} cell needs a recorded rationale")
    if cell.target is not None and (targets is None or cell.target not in targets):
        allowed = ", ".join(targets) if targets else "none (this method takes no target)"
        raise ConfigError(f"{where}: target {cell.target!r} is not allowed (allowed: {allowed})")


def _c(level: str, rationale: str = "", target: str | None = None) -> Cell:
    return Cell(level, rationale, target)


_NO_TRACER = "no tracer exists until phase 4; reported, not gated"
_NO_CHECKER = "no checker exists yet (no evidence source); reported, not gated"


def _build_default_v2() -> Profile:
    low = {
        REQUIREMENT_TESTS: _c("NA", "requirements are optional below HIGH (plan 01 5.5)"),
        VERIFICATION_TESTS: _c("R", "LOW is reported, not gated, as in the legacy thresholds"),
        VALIDATION_SCENARIOS: _c("NA", "no validation layer is required for LOW impact"),
        STRUCTURAL: _c("NA", "statement coverage is not asked of LOW rows", "none"),
        MUTATION: _c("NA", "disproportionate for LOW"),
        REVIEW: _c("R", _NO_CHECKER, "self"),
        FAULT: _c("NA", "disproportionate for LOW"),
    }
    medium = {
        REQUIREMENT_TESTS: _c("R", "optional below HIGH (plan 01 5.5)"),
        VERIFICATION_TESTS: _c("R", "MEDIUM is reported, not gated, as in the legacy thresholds"),
        VALIDATION_SCENARIOS: _c("R", "recommended; gated from HIGH"),
        STRUCTURAL: _c("R", _NO_TRACER, "statement"),
        MUTATION: _c("NA", "not asked of MEDIUM"),
        REVIEW: _c("R", _NO_CHECKER, "peer"),
        FAULT: _c("NA", "not asked of MEDIUM"),
    }
    high = {
        REQUIREMENT_TESTS: _c("HR"),
        VERIFICATION_TESTS: _c("HR"),
        VALIDATION_SCENARIOS: _c("HR"),
        STRUCTURAL: _c("R", _NO_TRACER, "decision"),
        MUTATION: _c("R", _NO_TRACER),
        REVIEW: _c("R", _NO_CHECKER, "peer"),
        FAULT: _c("R", _NO_CHECKER),
    }
    critical = {
        REQUIREMENT_TESTS: _c("HR"),
        VERIFICATION_TESTS: _c("HR"),
        VALIDATION_SCENARIOS: _c("HR"),
        STRUCTURAL: _c("R", _NO_TRACER + "; `rr check req-links` gates the decision scope", "mcdc"),
        MUTATION: _c("R", _NO_TRACER),
        REVIEW: _c("R", _NO_CHECKER, "independent"),
        FAULT: _c("R", _NO_CHECKER),
    }
    cells = {"LOW": low, "MEDIUM": medium, "HIGH": high, "CRITICAL": critical}
    for tier, methods in cells.items():
        for method, cell in methods.items():
            validate_cell(f"profile default-v2 {tier}.{method}", method, cell)
    return Profile(DEFAULT_V2, SELECT_TIER, cells)


DEFAULT_V2_PROFILE = _build_default_v2()
LEGACY_PROFILE = Profile(
    LEGACY, SELECT_SCORE, {LEGACY_TIER_KEY: {ALL_LAYERS: _c("HR")}}, layer_map={}
)


def shipped_profile(name: str) -> Profile:
    if name == LEGACY:
        return LEGACY_PROFILE
    if name == DEFAULT_V2:
        return DEFAULT_V2_PROFILE
    raise ConfigError(f"{name!r} is not a shipped profile")


def with_layer_map(profile: Profile, layer_map: dict[str, str]) -> Profile:
    merged = dict(profile.layer_map)
    merged.update(layer_map)
    return Profile(profile.name, profile.selector, profile.cells, merged)
