"""Config tables owned by the assurance layer (plan 01 section 5): strict, like the rest of config.

    [scoring]            model = "legacy-product" | "impact-led-v2"
    [scoring.matrix]     I1 = ["LOW", ...5 tiers for L1..L5], I2, I3, I4      (impact-led-v2)
    [scoring.detectability]   D1 = 0, D2 = 0, D3 = 1                           (levels of raise)
    [profile]            name = "legacy" | "default-v2" | "custom"
    [profile.layer_map]  verification_tests = "<layer name>", validation_scenarios = "<layer name>"
    [profile.cells.<TIER>]   <method> = { level = "HR|R|NA", rationale = "...", target = "..." }
    [requirements]       path = "requirements.yaml", lock = "riskrated.decisions.lock.json"
    [baseline]           path = "riskrated.baseline.json"
    [mode]               stage = "enforce" | "report-only", mutation = "off" | "on"
    [ratchet]            path = "riskrated.ratchet.json"

Everything defaults to the 1a behavior: legacy scoring, legacy profile, enforce, no requirements.

Note: the plan sketches `scoring = ...` and `[matrix]`; here both live under `[scoring]` because
the 1a `[matrix]` table already names the traceability-matrix template.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

from ..errors import ConfigError
from .model import (
    DEFAULT_DETECTABILITY_RAISE,
    DEFAULT_MATRIX,
    LEGACY_PRODUCT,
    MODELS,
    TIERS,
    ScoringSettings,
    validate_matrix,
)
from .profiles import (
    CUSTOM,
    DEFAULT_LAYER_MAP,
    LEGACY,
    LEVELS,
    PROFILE_NAMES,
    RESERVED_ATTRS,
    SELECT_TIER,
    VALIDATION_SCENARIOS,
    Cell,
    Profile,
    shipped_profile,
    validate_cell,
    with_layer_map,
)

ASSURANCE_TABLES = frozenset(
    {"scoring", "profile", "requirements", "baseline", "mode", "ratchet"}
)
STAGES = ("enforce", "report-only")
MUTATION_SETTINGS = ("off", "on")
DEFAULT_BASELINE_PATH = "riskrated.baseline.json"
DEFAULT_RATCHET_PATH = "riskrated.ratchet.json"
DEFAULT_LOCK_PATH = "riskrated.decisions.lock.json"


@dataclass(frozen=True)
class AssuranceSettings:
    scoring: ScoringSettings = field(default_factory=ScoringSettings)
    profile: Profile = field(default_factory=lambda: shipped_profile(LEGACY))
    requirements_path: str | None = None
    lock_path: str = DEFAULT_LOCK_PATH
    lock_configured: bool = False
    baseline_path: str = DEFAULT_BASELINE_PATH
    stage: str = "enforce"
    mutation: str = "off"
    ratchet_path: str = DEFAULT_RATCHET_PATH


def _table(raw: dict[str, Any], key: str, allowed: set[str]) -> dict[str, Any]:
    value = raw.get(key, {})
    if not isinstance(value, dict):
        raise ConfigError(f"[{key}] must be a table")
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise ConfigError(
            f"unknown key(s) in [{key}]: {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(allowed))})"
        )
    return value


def _rel(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where} must be a non-empty string path")
    posix = PurePosixPath(value.replace("\\", "/"))
    if posix.is_absolute() or (len(value) > 1 and value[1] == ":") or ".." in posix.parts:
        raise ConfigError(f"{where} must be relative and stay inside the project, got {value!r}")
    return value


def _choice(value: object, allowed: tuple[str, ...], where: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise ConfigError(f"{where} must be one of {', '.join(allowed)}, got {value!r}")
    return value


def _parse_scoring(raw: dict[str, Any]) -> ScoringSettings:
    table = _table(raw, "scoring", {"model", "matrix", "detectability"})
    model = _choice(table.get("model", LEGACY_PRODUCT), MODELS, "[scoring].model")
    matrix: dict[str, tuple[str, ...]] | None = None
    detect: dict[int, int] | None = None
    if "matrix" in table:
        raw_matrix = table["matrix"]
        if not isinstance(raw_matrix, dict):
            raise ConfigError("[scoring.matrix] must be a table")
        matrix = {}
        for key, cells in raw_matrix.items():
            if not isinstance(cells, list) or not all(isinstance(c, str) for c in cells):
                raise ConfigError(f"[scoring.matrix].{key} must be a list of tier names")
            matrix[str(key)] = tuple(cells)
    if "detectability" in table:
        raw_detect = table["detectability"]
        if not isinstance(raw_detect, dict):
            raise ConfigError("[scoring.detectability] must be a table")
        detect = {}
        for key, amount in raw_detect.items():
            if (
                not isinstance(key, str)
                or key[:1] != "D"
                or not key[1:].isdigit()
                or isinstance(amount, bool)
                or not isinstance(amount, int)
            ):
                raise ConfigError("[scoring.detectability] entries look like D3 = 1")
            detect[int(key[1:])] = amount
    if model == LEGACY_PRODUCT and (matrix is not None or detect is not None):
        raise ConfigError("[scoring.matrix]/[scoring.detectability] apply only to impact-led-v2")
    # `is not None`, not `or`: an empty table is a config error, never silently the default
    validate_matrix(
        matrix if matrix is not None else DEFAULT_MATRIX,
        detect if detect is not None else DEFAULT_DETECTABILITY_RAISE,
    )
    return ScoringSettings(model, matrix, detect)


def _parse_cell(where: str, raw: object) -> Cell:
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} must be a table like {{ level = \"HR\" }}")
    allowed = {"level", "rationale", "target", *RESERVED_ATTRS}
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ConfigError(
            f"unknown key(s) in {where}: {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(allowed))})"
        )
    if "level" not in raw:
        raise ConfigError(f"{where} needs `level`")
    for key in ("rationale", "target", *RESERVED_ATTRS):
        if key in raw and not isinstance(raw[key], str):
            raise ConfigError(f"{where}.{key} must be a string")
    return Cell(
        level=_choice(raw["level"], LEVELS, f"{where}.level"),
        rationale=raw.get("rationale", ""),
        target=raw.get("target"),
        reserved=tuple((k, raw[k]) for k in RESERVED_ATTRS if k in raw),
    )


def _parse_profile(raw: dict[str, Any]) -> Profile:
    table = _table(raw, "profile", {"name", "layer_map", "cells"})
    name = _choice(table.get("name", LEGACY), PROFILE_NAMES, "[profile].name")
    layer_map: dict[str, str] = {}
    if "layer_map" in table:
        raw_map = table["layer_map"]
        if not isinstance(raw_map, dict) or not all(
            isinstance(k, str) and isinstance(v, str) and v for k, v in raw_map.items()
        ):
            raise ConfigError("[profile.layer_map] must map method names to layer names")
        for method in raw_map:
            if method not in DEFAULT_LAYER_MAP:
                raise ConfigError(
                    f"[profile.layer_map].{method}: only {', '.join(DEFAULT_LAYER_MAP)} map to "
                    f"layers"
                )
        layer_map = dict(raw_map)
    if name != CUSTOM:
        if "cells" in table:
            raise ConfigError(
                f"[profile.cells] is only allowed with name = \"custom\" (got {name})"
            )
        profile = shipped_profile(name)
        return with_layer_map(profile, layer_map) if layer_map else profile
    raw_cells = table.get("cells")
    if not isinstance(raw_cells, dict) or set(raw_cells) != set(TIERS):
        raise ConfigError(
            f"[profile.cells] must define exactly the tiers {', '.join(TIERS)} for a custom profile"
        )
    cells: dict[str, dict[str, Cell]] = {}
    for tier in TIERS:
        raw_tier = raw_cells[tier]
        if not isinstance(raw_tier, dict):
            raise ConfigError(f"[profile.cells.{tier}] must be a table")
        cells[tier] = {}
        for method, raw_cell in raw_tier.items():
            where = f"[profile.cells.{tier}].{method}"
            cell = _parse_cell(where, raw_cell)
            validate_cell(where, method, cell)
            cells[tier][method] = cell
        if VALIDATION_SCENARIOS not in cells[tier]:
            raise ConfigError(
                f"[profile.cells.{tier}] has no {VALIDATION_SCENARIOS} cell: a tier with no "
                f"validation layer must say why (level = \"NA\", rationale = \"...\")"
            )
    return Profile(CUSTOM, SELECT_TIER, cells, {**DEFAULT_LAYER_MAP, **layer_map})


def parse_settings(raw: dict[str, Any]) -> AssuranceSettings:
    scoring = _parse_scoring(raw)
    profile = _parse_profile(raw)
    requirements = _table(raw, "requirements", {"path", "lock"})
    baseline = _table(raw, "baseline", {"path"})
    mode = _table(raw, "mode", {"stage", "mutation"})
    ratchet = _table(raw, "ratchet", {"path"})
    return AssuranceSettings(
        scoring=scoring,
        profile=profile,
        requirements_path=_rel(requirements["path"], "[requirements].path")
        if "path" in requirements else None,
        lock_path=_rel(requirements.get("lock", DEFAULT_LOCK_PATH), "[requirements].lock"),
        lock_configured="lock" in requirements,
        baseline_path=_rel(baseline.get("path", DEFAULT_BASELINE_PATH), "[baseline].path"),
        stage=_choice(mode.get("stage", "enforce"), STAGES, "[mode].stage"),
        mutation=_choice(mode.get("mutation", "off"), MUTATION_SETTINGS, "[mode].mutation"),
        ratchet_path=_rel(ratchet.get("path", DEFAULT_RATCHET_PATH), "[ratchet].path"),
    )


