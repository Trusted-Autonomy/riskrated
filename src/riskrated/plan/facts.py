"""Load the project facts a recommendation is computed from.

Inputs, all read-only: the config and register, the in-process decision scan, the derived tiers
(impact-led or legacy, whatever the project's scoring profile gives), and optionally an `rr map`
JSON result. Nothing here runs tests or writes to the project. A missing optional input is recorded
as a reason, not guessed: collectors that need it report `unavailable`.
"""

from __future__ import annotations

import gzip
import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from riskrated.assurance.context import Inputs, build_inputs
from riskrated.config import Config, load_config
from riskrated.decisions.ir import Decision
from riskrated.decisions.scan import scan_path
from riskrated.errors import ConfigError
from riskrated.gates import CoverageResult, check_coverage
from riskrated.provisional import load_register_noticed
from riskrated.register import Register, Row
from riskrated.skipdirs import FolderPolicy
from riskrated.standards.monitorkit.files import FileStore
from riskrated.standards.yamlio import canonical_json

MAP_SCHEMA = "rr-test-mapping"
MAP_SCHEMA_VERSION = 1

TIER_PRIORITY = {"CRITICAL": "P1", "HIGH": "P2", "MEDIUM": "P3", "LOW": "P4"}
PRIORITY_RANK = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
GUARD_RAISE_PREFIXES = ("then: raise", "then: re-raise")
GUARD_ASSERT_PREFIX = "raise AssertionError"


def sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class Guard:
    """A guard-shaped decision: it denies by raising, or asserts. A shape, not a classification."""

    id: str
    file: str  # repo-relative
    function: str
    kind: str  # "deny-raise" | "assert"
    rows: tuple[str, ...]
    test_count: int | None  # None: no usable `rr map` result for decisions


@dataclass(frozen=True)
class MapFacts:
    doc: dict[str, Any]
    sha256: str
    problems: tuple[str, ...]  # why the map must not be used as evidence (empty: usable)

    @property
    def usable(self) -> bool:
        return not self.problems


@dataclass
class ProjectFacts:
    root: Path
    config: Config
    register: Register
    inputs: Inputs
    coverage: CoverageResult
    tiers: dict[str, str]
    decisions_root_rel: str | None
    decisions: tuple[Decision, ...]
    scan_files: int
    scan_failures: tuple[tuple[str, str], ...]
    scan_problem: str | None
    map: MapFacts | None
    map_problem: str | None
    guards: tuple[Guard, ...] = ()
    notes: list[str] = field(default_factory=list)
    repo_files: list[str] | None = None
    monitor_files: FileStore | None = None  # parsed config files shared by the monitor rules
    as_of: date = field(default_factory=lambda: datetime.now(UTC).date())  # for expiry checks
    scan_cache: dict[str, Any] = field(default_factory=dict)  # `scanview.scan_view` memo

    @property
    def gated_ids(self) -> frozenset[str]:
        return frozenset(r.id for r in self.register.rows if r.score >= self.config.min_score)

    def row(self, row_id: str) -> Row | None:
        for row in self.register.rows:
            if row.id == row_id:
                return row
        return None

    def tier(self, row_id: str) -> str:
        return self.tiers.get(row_id, "LOW")

    def top_tier(self) -> str:
        order = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        present = {self.tier(r.id) for r in self.register.rows}
        for tier in order:
            if tier in present:
                return tier
        return "LOW"


def read_map(path: Path) -> tuple[dict[str, Any], str]:
    try:
        raw = path.read_bytes()
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        doc = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, gzip.BadGzipFile, EOFError) as exc:
        raise ConfigError(f"{path}: cannot read the rr map result: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("schema") != MAP_SCHEMA:
        raise ConfigError(f"{path}: not an rr map result (schema {MAP_SCHEMA!r} expected)")
    if doc.get("schema_version") != MAP_SCHEMA_VERSION:
        raise ConfigError(
            f"{path}: unsupported rr map schema_version {doc.get('schema_version')!r} "
            f"(this reader supports {MAP_SCHEMA_VERSION}; fail closed)"
        )
    return doc, sha256_bytes(raw)


def _map_problems(doc: dict[str, Any], config: Config, register: Register) -> list[str]:
    problems: list[str] = []
    inputs = doc.get("inputs") or {}
    reg = (inputs.get("register") or {}).get("sha256")
    if reg != register.sha256:
        problems.append(
            "the map was made against a different register (hash differs); re-run `rr map`"
        )
    return problems


def impl_matchers(rows: tuple[Row, ...]) -> list[tuple[str, str, str | None]]:
    out: list[tuple[str, str, str | None]] = []
    for row in rows:
        for entry in row.implementation:
            path, _, func = entry.partition("::")
            path = path.strip().strip("/")
            if path:
                out.append((row.id, path, func.strip() or None))
    return out


def rows_for_decision(
    matchers: list[tuple[str, str, str | None]], file: str, function: str
) -> tuple[str, ...]:
    hit: set[str] = set()
    for row_id, path, func in matchers:
        if file != path and not file.startswith(path + "/"):
            continue
        if func is not None and function != func and not function.startswith(func + "."):
            continue
        hit.add(row_id)
    return tuple(sorted(hit))


def guard_kind(decision: Decision) -> str | None:
    if decision.consequence.startswith(GUARD_RAISE_PREFIXES):
        return "deny-raise"
    if decision.form == "assert" or decision.consequence.startswith(GUARD_ASSERT_PREFIX):
        return "assert"
    return None


def _join(rel_root: str, path: str) -> str:
    return path if rel_root in ("", ".") else f"{rel_root.rstrip('/')}/{path}"


def build_guards(
    decisions: tuple[Decision, ...],
    rel_root: str,
    rows: tuple[Row, ...],
    map_decisions: dict[str, dict[str, Any]] | None,
) -> tuple[Guard, ...]:
    matchers = impl_matchers(rows)
    guards: list[Guard] = []
    for d in decisions:
        kind = guard_kind(d)
        if kind is None:
            continue
        file = _join(rel_root, d.path)
        tests: int | None = None
        if map_decisions is not None:
            entry = map_decisions.get(d.id)
            if entry is not None:
                tests = int(entry.get("static_tests_total", 0)) + int(
                    entry.get("dynamic_reached_by_passing_tests", 0)
                )
        guards.append(
            Guard(
                d.id, file, d.function, kind, rows_for_decision(matchers, file, d.function), tests
            )
        )
    return tuple(sorted(guards, key=lambda g: g.id))


def load_facts(
    config_path: Path,
    *,
    root: Path | None = None,
    map_path: Path | None = None,
    decisions_root: str | None = None,
    as_of: date | None = None,
) -> ProjectFacts:
    config = load_config(config_path, root)
    register = load_register_noticed(config.resolve(config.register_path), config.register_format)
    inputs = build_inputs(config, register)
    coverage = check_coverage(register.rows, config.layers, config.min_score)
    notes: list[str] = []

    map_facts: MapFacts | None = None
    map_problem: str | None = None
    if map_path is None:
        map_problem = "no `rr map` result was given (--map); run `rr map` and pass its JSON"
    else:
        doc, sha = read_map(map_path)
        map_facts = MapFacts(doc, sha, tuple(_map_problems(doc, config, register)))

    rel_root: str | None = decisions_root
    if rel_root is None and map_facts is not None:
        lock = (map_facts.doc.get("inputs") or {}).get("decision_lock") or {}
        rel_root = lock.get("root") if isinstance(lock.get("root"), str) else None
    scan_problem: str | None = None
    decisions: tuple[Decision, ...] = ()
    files = 0
    failures: tuple[tuple[str, str], ...] = ()
    if rel_root is None:
        scan_problem = (
            "no decisions root: pass --decisions-root (the directory `rr scan` runs over), or "
            "an `rr map` result made with --lock"
        )
    else:
        project_root = config.root.resolve()
        target = (project_root / rel_root).resolve()
        if not target.is_relative_to(project_root):
            raise ConfigError(
                f"decisions root {rel_root!r} resolves outside the project root; a plan or "
                f"command may only scan a directory inside the project"
            )
        if not target.is_dir():
            raise ConfigError(f"decisions root {rel_root!r} is not a directory under {config.root}")
        scanned = scan_path(
            target, target, policy=FolderPolicy.for_settings(target, config.scan)
        )
        decisions = tuple(sorted(scanned.decisions, key=lambda d: d.id))
        files = len(scanned.files)
        failures = tuple(sorted(scanned.failures))

    map_decisions: dict[str, dict[str, Any]] | None = None
    if map_facts is not None and map_facts.usable:
        listed = {d["id"]: d for d in map_facts.doc.get("decisions", []) if "id" in d}
        scan_ids = {d.id for d in decisions}
        if scan_ids and not (scan_ids & set(listed)):
            notes.append(
                "the map's decision ids do not match the scan's; decision-test links unused"
            )
        else:
            map_decisions = listed

    guards = build_guards(decisions, rel_root or ".", register.rows, map_decisions)
    return ProjectFacts(
        root=config.root,
        config=config,
        register=register,
        inputs=inputs,
        coverage=coverage,
        tiers=dict(inputs.tiers),
        decisions_root_rel=rel_root,
        decisions=decisions,
        scan_files=files,
        scan_failures=failures,
        scan_problem=scan_problem,
        map=map_facts,
        map_problem=map_problem,
        guards=guards,
        notes=notes,
        as_of=as_of or datetime.now(UTC).date(),
    )


def scan_fingerprint(facts: ProjectFacts) -> str | None:
    if facts.decisions_root_rel is None:
        return None
    payload = canonical_json(
        [[d.id, d.source_hash] for d in facts.decisions]
        + [["scan-failure", f, m] for f, m in facts.scan_failures]
    )
    return sha256_bytes(payload.encode("utf-8"))
