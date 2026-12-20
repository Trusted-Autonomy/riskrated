"""`riskrated.toml` loader (schema_version 1, the 1a subset).

Strict by design: unknown keys, wrong types, absolute paths and paths that escape the
project are all configuration errors (exit 2), never silently ignored. The config is code in
a trust boundary (plan 08): a typo in a key must not quietly weaken a gate.

Tables
------
schema_version = 1
[project]   name
[register]  path, format
[gate]      min_score, require_executed
[[layers]]  name, prefix, kind, root, command, source, results_dir, description
[domains]   DOMAIN = "label"          (matrix section titles and order)
[domains.DOMAIN] definition, label    (a definition for drafting; `domain_settings.py`)
[draft]     domains                   (the only domains drafting may use; optional)
            max_input_chars, max_requests, max_total_chars, max_chunks, usd_per_mtok_in,
            usd_per_mtok_out        (drafting run limits and prices; `draft_limits.py`)
[report]    template, out_dir, exception_markers  (template path is relative to the config file)
[matrix]    template                  (same)
[run]       record                    (path of the run record, relative to the project root)
[scoring] [profile] [requirements] [baseline] [mode] [ratchet]
            phase 1b tables, owned and validated by `assurance/settings.py` (provisional v1);
            all default to the 1a behavior
[scans]     scan evidence (`scans/settings.py`), absent = off      (provisional v1)
[routes]    route-to-risk map (`routes/settings.py`), absent = off (provisional v1)
[llm]       model transport for register drafting (`llm/settings.py`), absent = off
[data]      map, vendor_review_max_days, floors   (data classification map; `datamap/settings.py`)
[review]    backend, url, model_label, ...        (advisory test review, off when absent;
            `review/settings.py`)
[scan]      languages                 (source languages the decision scan reads; `scan_settings.py`)
[ci]        out_dir, formats, steps, ... (`rr ci`; `pipeline/settings.py`)
"""

from __future__ import annotations

import hashlib
import os
import tomllib
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Any

from .assurance.settings import ASSURANCE_TABLES, AssuranceSettings, parse_settings
from .datamap.settings import DataSettings, parse_data_settings
from .domain_settings import DraftSettings, parse_domains_table, parse_draft_settings
from .errors import ConfigError
from .llm.settings import LlmSettings, parse_llm
from .pipeline.settings import CiSettings, parse_ci_settings
from .register import SUPPORTED_FORMATS
from .review.settings import ReviewSettings, parse_review_settings
from .routes.settings import RoutesSettings, parse_routes
from .scan_settings import ScanSettings, parse_scan_settings
from .scans.settings import SCAN_PREFIX, ScansSettings, parse_scans
from .starter import LAYER_SNIPPET, REGISTER_SNIPPET, SCHEMA_SNIPPET, add_hint

SCHEMA_VERSION = 1
KINDS = ("pytest", "manifest")
DEFAULT_PYTEST_COMMAND = ("python", "-m", "pytest")
DEFAULT_RECORD_PATH = ".riskrated/run-record.json"
DEFAULT_OUT_DIR = "docs/audits"
DEFAULT_MIN_SCORE = 12
MIN_SCORE_CAP_ENV = "RR_CI_MIN_SCORE_CAP"

_TOP_KEYS = {"schema_version", "project", "register", "gate", "layers", "domains", "report",
             "matrix", "run", "tracing", "vv", "data", "review", "scan", "draft",
             # tables owned by the post-1b families, each parsed by its own package
             "findings", "scans", "routes", "authz", "mutation", "patterns",
             "llm", "ci"} | ASSURANCE_TABLES
_LAYER_KEYS = {
    "name", "prefix", "kind", "root", "command", "source", "results_dir", "description",
}


@dataclass(frozen=True)
class Layer:
    name: str
    prefix: str
    kind: str
    root: str
    command: tuple[str, ...]
    source: str
    results_dir: str | None
    description: str
    # extra citation prefixes that count for this layer in the coverage gate (set by
    # `[scans] satisfies_layer`; empty for every layer otherwise)
    also_accepts: tuple[str, ...] = ()

    @property
    def word(self) -> str:
        """The prefix without its trailing colon ("pytest:" -> "pytest")."""
        return self.prefix.rstrip(":")

    def cites(self, entry: str) -> bool:
        """Does this citation count as evidence for the layer (prefix or `also_accepts`)?"""
        return entry.startswith(self.prefix) or any(
            entry.startswith(extra) for extra in self.also_accepts
        )


@dataclass(frozen=True)
class Config:
    config_path: Path
    config_dir: Path
    root: Path
    sha256: str
    project_name: str
    register_path: str
    register_format: str
    min_score: int
    layers: tuple[Layer, ...]
    require_executed: bool = False
    domains: dict[str, str] = field(default_factory=dict)
    report_template: str | None = None
    matrix_template: str | None = None
    out_dir: str = DEFAULT_OUT_DIR
    exception_markers: tuple[str, ...] = ()
    record_path: str = DEFAULT_RECORD_PATH
    assurance: AssuranceSettings = field(default_factory=AssuranceSettings)
    scans: ScansSettings | None = None
    routes: RoutesSettings | None = None
    llm: LlmSettings | None = None
    data: DataSettings | None = None
    review: ReviewSettings | None = None
    scan: ScanSettings | None = None
    draft: DraftSettings = field(default_factory=DraftSettings)
    ci: CiSettings | None = None

    def resolve(self, rel: str) -> Path:
        return _contained(self.root, rel)

    def config_relative(self, rel: str) -> Path:
        """A path named relative to the config file (templates), kept inside its directory."""
        return _contained(self.config_dir, rel)

    def layer_cwd(self, layer: Layer) -> Path:
        return self.root / layer.root


def _table(raw: dict[str, Any], key: str, allowed: set[str]) -> dict[str, Any]:
    value = raw.get(key, {})
    if not isinstance(value, dict):
        raise ConfigError(f"[{key}] must be a table")
    unknown = sorted(set(value) - allowed)
    if unknown:
        allowed_text = ", ".join(sorted(allowed))
        raise ConfigError(
            f"unknown key(s) in [{key}]: {', '.join(unknown)} (allowed: {allowed_text})"
        )
    return value


def _contained(base: Path, rel: str) -> Path:
    """`base / rel`, refused when a symlink makes it point outside `base`.

    `_safe_rel` rejects `..` and absolute paths lexically; a symlink inside the tree can still
    carry a read or write elsewhere, which is not what a project-relative path promises."""
    path = base / rel
    if not Path(os.path.normpath(path)).is_relative_to(Path(os.path.normpath(base))):
        raise ConfigError(f"{rel!r} is outside {base}; it must stay inside the project")
    if not path.resolve().is_relative_to(base.resolve()):
        raise ConfigError(f"{rel!r} resolves outside {base} through a symlink")
    return path


def _safe_rel(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where} must be a non-empty string path")
    posix = PurePosixPath(value.replace("\\", "/"))
    if posix.is_absolute() or (len(value) > 1 and value[1] == ":"):
        raise ConfigError(f"{where} must be relative, got {value!r}")
    if ".." in posix.parts:
        raise ConfigError(f"{where} must stay inside the project, got {value!r}")
    return value


def _str(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where} must be a non-empty string")
    return value


def _command(value: object, where: str) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(part, str) and part for part in value)
    ):
        raise ConfigError(f"{where} must be a non-empty list of non-empty strings")
    return tuple(value)


def _markers(value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(m, str) and m for m in value):
        raise ConfigError("[report].exception_markers must be a list of non-empty strings")
    return tuple(value)


def _parse_layer(index: int, raw: object) -> Layer:
    where = f"[[layers]] #{index + 1}"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} must be a table")
    unknown = sorted(set(raw) - _LAYER_KEYS)
    if unknown:
        raise ConfigError(
            f"unknown key(s) in {where}: {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(_LAYER_KEYS))})"
        )
    for required in ("name", "prefix", "kind"):
        if required not in raw:
            raise ConfigError(f"{where} is missing required key `{required}`")
    kind = _str(raw["kind"], f"{where}.kind")
    if kind not in KINDS:
        raise ConfigError(f"{where}.kind must be one of {', '.join(KINDS)}, got {kind!r}")
    prefix = _str(raw["prefix"], f"{where}.prefix")
    if not prefix.endswith(":"):
        raise ConfigError(f"{where}.prefix must end with ':', got {prefix!r}")
    if kind == "manifest":
        if "command" not in raw:
            raise ConfigError(f"{where} (kind manifest) needs `command`")
        command = _command(raw["command"], f"{where}.command")
    else:
        command = (
            _command(raw["command"], f"{where}.command")
            if "command" in raw
            else DEFAULT_PYTEST_COMMAND
        )
    results_dir = raw.get("results_dir")
    return Layer(
        name=_str(raw["name"], f"{where}.name"),
        prefix=prefix,
        kind=kind,
        root=_safe_rel(raw.get("root", "."), f"{where}.root"),
        command=command,
        source=_str(raw["source"], f"{where}.source") if "source" in raw
        else "the manifest command output",
        results_dir=_safe_rel(results_dir, f"{where}.results_dir") if results_dir is not None
        else None,
        description=_str(raw["description"], f"{where}.description") if "description" in raw
        else f"tests for the {raw['name']} layer",
    )


def _apply_scans(layers: tuple[Layer, ...], scans: ScansSettings) -> tuple[Layer, ...]:
    """Validate `[scans]` against the layers; let `scan:` citations count for `satisfies_layer`.

    `scan:` is the citation prefix of scan evidence, so no layer may use it (or a prefix of
    it): the trace gate would not know whose citation a `scan:...` entry is."""
    for layer in layers:
        if layer.prefix.startswith(SCAN_PREFIX) or SCAN_PREFIX.startswith(layer.prefix):
            raise ConfigError(
                f"[[layers]] {layer.name!r}: prefix {layer.prefix!r} collides with {SCAN_PREFIX!r},"
                f" the citation prefix of [scans] evidence; rename the layer prefix"
            )
    if scans.satisfies_layer is None:
        return layers
    if scans.satisfies_layer not in {layer.name for layer in layers}:
        raise ConfigError(
            f"[scans].satisfies_layer {scans.satisfies_layer!r} is not a [[layers]] name "
            f"(layers: {', '.join(layer.name for layer in layers)})"
        )
    return tuple(
        replace(layer, also_accepts=(*layer.also_accepts, SCAN_PREFIX))
        if layer.name == scans.satisfies_layer else layer
        for layer in layers
    )


def load_config(config_path: Path, root: Path | None = None) -> Config:
    if not config_path.is_file():
        raise ConfigError(
            f"config not found: {config_path} (run `rr init` to write a minimal one, or pass "
            "--config PATH)"
        )
    raw_bytes = config_path.read_bytes()
    try:
        raw = tomllib.loads(raw_bytes.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{config_path}: invalid TOML: {exc}") from exc

    unknown_top = sorted(set(raw) - _TOP_KEYS)
    if unknown_top:
        raise ConfigError(
            f"{config_path}: unknown top-level key(s): {', '.join(unknown_top)} "
            f"(allowed: {', '.join(sorted(_TOP_KEYS))})"
        )
    version = raw.get("schema_version")
    if version is None:
        raise ConfigError(
            add_hint(
                f"{config_path}: schema_version is missing",
                SCHEMA_SNIPPET,
                f"the top of {config_path.name}, before any [table]",
            )
        )
    if isinstance(version, bool) or version != SCHEMA_VERSION:
        raise ConfigError(
            f"{config_path}: schema_version must be {SCHEMA_VERSION}, got {version!r}"
        )

    config_dir = config_path.resolve().parent
    effective_root = (root if root is not None else config_dir).resolve()

    project = _table(raw, "project", {"name"})
    register = _table(raw, "register", {"path", "format"})
    gate = _table(raw, "gate", {"min_score", "require_executed"})
    report = _table(raw, "report", {"template", "out_dir", "exception_markers"})
    matrix = _table(raw, "matrix", {"template"})
    run = _table(raw, "run", {"record"})

    if "path" not in register:
        raise ConfigError(
            add_hint(
                "[register] needs `path` (the risk register file)",
                REGISTER_SNIPPET,
                config_path.name,
            )
        )
    fmt = _str(register.get("format", "legacy-v0"), "[register].format")
    if fmt not in SUPPORTED_FORMATS:
        raise ConfigError(
            f"[register].format must be one of {', '.join(SUPPORTED_FORMATS)}, got {fmt!r}"
        )
    min_score = gate.get("min_score", DEFAULT_MIN_SCORE)
    if isinstance(min_score, bool) or not isinstance(min_score, int) or min_score < 0:
        raise ConfigError(f"[gate].min_score must be a non-negative integer, got {min_score!r}")
    require_executed = gate.get("require_executed", False)
    if not isinstance(require_executed, bool):
        raise ConfigError(
            f"[gate].require_executed must be true or false, got {require_executed!r}"
        )
    # `rr ci pr` sets this for the checks it runs: the stricter (lower) of the base ref's and the
    # head's min_score, so a pull request cannot raise the threshold and gate fewer rows.
    cap = os.environ.get(MIN_SCORE_CAP_ENV, "").strip()
    if cap:
        try:
            min_score = min(min_score, int(cap))
        except ValueError as exc:
            raise ConfigError(f"{MIN_SCORE_CAP_ENV} must be an integer, got {cap!r}") from exc

    raw_layers = raw.get("layers")
    if not isinstance(raw_layers, list) or not raw_layers:
        raise ConfigError(
            add_hint(
                "at least one [[layers]] table is required (a layer is one suite of tests)",
                LAYER_SNIPPET,
                config_path.name,
            )
        )
    layers = tuple(_parse_layer(i, item) for i, item in enumerate(raw_layers))
    names = [layer.name for layer in layers]
    if len(set(names)) != len(names):
        raise ConfigError("[[layers]] names must be unique")
    for a in layers:
        for b in layers:
            if a is not b and b.prefix.startswith(a.prefix):
                raise ConfigError(
                    f"[[layers]] prefixes are ambiguous: {a.prefix!r} is a prefix of {b.prefix!r}"
                )
    scans_settings = parse_scans(raw)
    if scans_settings is not None:
        layers = _apply_scans(layers, scans_settings)
    routes_settings = parse_routes(raw)
    llm_settings = parse_llm(raw)

    domain_labels, domain_definitions = parse_domains_table(raw)
    draft_settings = parse_draft_settings(raw, domain_definitions)

    def opt_rel(table: dict[str, Any], key: str, where: str) -> str | None:
        return _safe_rel(table[key], where) if key in table else None

    return Config(
        config_path=config_path.resolve(),
        config_dir=config_dir,
        root=effective_root,
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
        project_name=_str(project["name"], "[project].name") if "name" in project
        else effective_root.name,
        register_path=_safe_rel(register["path"], "[register].path"),
        register_format=fmt,
        min_score=min_score,
        require_executed=require_executed,
        layers=layers,
        domains=domain_labels,
        report_template=opt_rel(report, "template", "[report].template"),
        matrix_template=opt_rel(matrix, "template", "[matrix].template"),
        out_dir=_safe_rel(report.get("out_dir", DEFAULT_OUT_DIR), "[report].out_dir"),
        exception_markers=_markers(report.get("exception_markers", [])),
        record_path=_safe_rel(run.get("record", DEFAULT_RECORD_PATH), "[run].record"),
        assurance=parse_settings(raw),
        scans=scans_settings,
        routes=routes_settings,
        llm=llm_settings,
        data=parse_data_settings(raw),
        review=parse_review_settings(raw),
        scan=parse_scan_settings(raw),
        draft=draft_settings,
        ci=parse_ci_settings(raw),
    )
