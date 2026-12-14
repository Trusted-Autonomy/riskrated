"""Plan and execute a review: Tier 1 facts for every cited test, Tier 2 questions per test.

Planning reads files and (through the existing resolvers) asks pytest what is collectible;
it sends nothing. Execution is the only place a backend is called.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .. import __version__
from ..bands import band_for_score
from ..config import Config, Layer
from ..errors import ConfigError
from ..register import Register, Row
from ..resolvers import EvidenceResolver, build_resolvers
from ..resolvers.base import Dead
from . import sidecar as sc
from .backend import Backend, BackendProtocolError, BackendUnavailable
from .combine import combine
from .facts import Located, Unreviewable, compute_facts, locate_test
from .questions import QUESTION_SET_VERSION, QUESTIONS, BuiltContext, build_context
from .secrets import scan_for_secrets
from .settings import ReviewSettings

MAP_SCHEMA = "rr-test-mapping"
_REACHES = ("confirmed-dynamic", "plausible-static")
_MAX_MAP_BYTES = 64 * 1024 * 1024


@dataclass
class PlannedTest:
    row: Row
    test_id: str
    reason: str | None = None  # set => unreviewable
    located: Located | None = None
    source_path: str | None = None
    facts: dict[str, Any] | None = None
    context: BuiltContext | None = None
    secret_rules: list[str] | None = None


def effective_min_score(config: Config, settings: ReviewSettings) -> int:
    return settings.min_row_score if settings.min_row_score is not None else config.min_score


def load_map(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ConfigError(
            f"--map {path}: file not found; run `rr map` and pass its test-mapping.json"
        )
    try:
        if path.stat().st_size > _MAX_MAP_BYTES:
            raise ConfigError(f"--map {path}: larger than {_MAX_MAP_BYTES} bytes")
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"--map {path}: cannot read as JSON ({exc})") from exc
    if not isinstance(doc, dict) or doc.get("schema") != MAP_SCHEMA or not isinstance(
        doc.get("rows"), list
    ):
        raise ConfigError(f"--map {path}: not an {MAP_SCHEMA} file; pass the output of `rr map`")
    return doc


def map_fact(map_doc: dict[str, Any] | None, row_id: str, test_id: str) -> dict[str, Any]:
    if map_doc is None:
        return {"checked": False}
    for row in map_doc["rows"]:
        if row.get("id") != row_id:
            continue
        for cit in row.get("citations", []):
            if cit.get("entry") == test_id:
                verdict = cit.get("verdict")
                return {
                    "checked": True, "verdict": verdict,
                    "reaches_implementation": verdict in _REACHES,
                }
        return {"checked": True, "verdict": None, "reaches_implementation": None,
                "note": "the map has the row but not this citation"}
    return {"checked": True, "verdict": None, "reaches_implementation": None,
            "note": "the map has no such row"}


def _strip_root(layer: Layer, ref: str) -> str:
    root = layer.root.rstrip("/")
    if root in ("", "."):
        return ref
    prefix = root + "/"
    return ref[len(prefix):] if ref.startswith(prefix) else ref


def _strip_params(segment: str) -> str:
    return segment.split("[", 1)[0]


def _plan_one(
    config: Config, row: Row, entry: str, resolvers: dict[str, EvidenceResolver],
    prepared: set[str], map_doc: dict[str, Any] | None, max_chars: int,
) -> PlannedTest:
    planned = PlannedTest(row, entry)
    layer = next((ly for ly in config.layers if entry.startswith(ly.prefix)), None)
    if layer is None:
        planned.reason = "citation matches no configured layer prefix"
        return planned
    if layer.kind != "pytest":
        planned.reason = (
            f"layer {layer.name!r} is a {layer.kind} layer: its scenarios are listed by a "
            f"command, so there is no test source text to read"
        )
        return planned
    resolver = resolvers[layer.name]
    if layer.name not in prepared:
        resolver.prepare()  # may raise ResolverError (exit 2), as for `rr check trace`
        prepared.add(layer.name)
    resolved = resolver.resolve(entry)
    if isinstance(resolved, Dead):
        planned.reason = resolved.reason
        return planned
    ref = _strip_root(layer, entry[len(layer.prefix):])
    file_part, sep, node_part = ref.partition("::")
    if not sep:
        planned.reason = (
            "the citation names a whole file, not one test, so there is no single body to review"
        )
        return planned
    path = config.layer_cwd(layer) / file_part
    try:
        inside = path.resolve().is_relative_to(config.root.resolve())
    except OSError:
        inside = False
    if not inside:
        planned.reason = "the cited test file resolves outside the project"
        return planned
    parts = [_strip_params(p) for p in node_part.split("::")]
    located = locate_test(path, parts)
    if isinstance(located, Unreviewable):
        planned.reason = located.reason
        return planned
    planned.located = located
    planned.source_path = path.resolve().relative_to(config.root.resolve()).as_posix()
    planned.facts = compute_facts(located, row.implementation, map_fact(map_doc, row.id, entry))
    planned.context = build_context(
        row_id=row.id, description=row.description, mitigations=row.mitigations,
        test_source=located.text, implementation_paths=row.implementation, max_chars=max_chars,
    )
    planned.secret_rules = scan_for_secrets(planned.context.text)
    return planned


def select_rows(
    register: Register, min_score: int, only: list[str] | None
) -> tuple[Row, ...]:
    if only:
        known = {r.id for r in register.rows}
        missing = [r for r in only if r not in known]
        if missing:
            raise ConfigError(
                f"--rows: no such row id(s) in the register: {', '.join(missing)}; "
                f"check the ids in {register.path.name}"
            )
        return tuple(r for r in register.rows if r.id in only)
    return tuple(r for r in register.rows if r.score >= min_score)


def plan_tests(
    config: Config, rows: tuple[Row, ...], settings: ReviewSettings,
    map_doc: dict[str, Any] | None,
) -> list[PlannedTest]:
    resolvers = build_resolvers(config)
    prepared: set[str] = set()
    out: list[PlannedTest] = []
    for row in rows:
        for entry in row.covering_tests:
            out.append(_plan_one(
                config, row, entry, resolvers, prepared, map_doc, settings.max_context_chars
            ))
    return out


def _base_entry(p: PlannedTest, settings: ReviewSettings) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "test_id": p.test_id, "advisory": True, "produced_by": "model",
        "question_set_version": QUESTION_SET_VERSION,
        "model_label": settings.model_label, "backend": settings.backend,
        "implementation": list(p.row.implementation),
    }
    if p.reason is not None:
        entry.update(status="unreviewable", reason=p.reason, facts=None, verdict=None)
        return entry
    assert p.located is not None and p.context is not None and p.facts is not None
    entry.update(
        facts=p.facts, source_path=p.source_path, symbol=p.located.qualname,
        source_digest=p.located.digest,
        context_digest=hashlib.sha256(p.context.text.encode("utf-8")).hexdigest(),
        context_chars=len(p.context.text), truncated=p.context.truncated,
        verdict=None,
    )
    return entry


def _reusable(old: dict[str, Any] | None, new: dict[str, Any]) -> bool:
    if not old or old.get("status") != "reviewed":
        return False
    keys = ("source_digest", "context_digest", "question_set_version", "model_label", "backend")
    return all(old.get(k) == new.get(k) for k in keys)


@dataclass
class ExecResult:
    entries: dict[tuple[str, str], dict[str, Any]]
    reused: set[tuple[str, str]]
    aborted: BackendUnavailable | None = None


def execute(
    planned: list[PlannedTest], backend: Backend, settings: ReviewSettings,
    old: dict[str, Any] | None, *, refresh: bool, say: Callable[[str], None],
) -> ExecResult:
    result = ExecResult({}, set())
    for p in planned:
        key = (p.row.id, p.test_id)
        entry = _base_entry(p, settings)
        if p.reason is not None:
            result.entries[key] = entry
            continue
        assert p.context is not None
        previous = (old or {}).get("rows", {}).get(p.row.id, {}).get("tests", {}).get(p.test_id)
        if secret_rules := (p.secret_rules or []):
            entry.update(
                status="withheld",
                reason="withheld: possible secret in the context (rules: "
                       f"{', '.join(secret_rules)}); nothing was sent",
            )
            result.entries[key] = entry
            continue
        if not refresh and _reusable(previous, entry):
            assert previous is not None
            entry.update({k: previous[k] for k in ("status", "questions", "verdict",
                                                   "verdict_confidence")})
            result.entries[key] = entry
            result.reused.add(key)
            continue
        answers: list[dict[str, Any]] = []
        failure: str | None = None
        for question in QUESTIONS:
            try:
                answer = backend.ask(question.text, p.context.text, question.schema)
            except BackendUnavailable as exc:
                result.aborted = exc
                return result
            except BackendProtocolError as exc:
                failure = f"{question.id}: {exc}"
                break
            answers.append({
                "question_id": question.id, "answer": answer.result,
                "confidence": answer.confidence, "model_id": answer.model_id,
                "latency_ms": answer.latency_ms,
            })
        entry["questions"] = answers
        if failure is not None:
            entry.update(status="error", reason=f"backend answer rejected, not coerced: {failure}")
        else:
            by_id = {a["question_id"]: a for a in answers}
            verdict = combine(
                bool(by_id["relevance"]["answer"]), str(by_id["assertion_strength"]["answer"]),
                bool(by_id["would_catch"]["answer"]),
                (by_id["relevance"]["confidence"], by_id["assertion_strength"]["confidence"],
                 by_id["would_catch"]["confidence"]),
            )
            entry.update(
                status="reviewed", verdict=verdict.verdict, verdict_confidence=verdict.confidence
            )
        result.entries[key] = entry
        say(f"  {p.row.id} {p.test_id}: {entry['status']}"
            + (f" -> {entry['verdict']}" if entry["status"] == "reviewed" else ""))
    return result


def assemble(
    config: Config, register: Register, rows: tuple[Row, ...], planned: list[PlannedTest],
    result: ExecResult, settings: ReviewSettings, old: dict[str, Any] | None,
) -> dict[str, Any]:
    old_rows = (old or {}).get("rows", {})
    run_ids = {r.id for r in rows}
    out_rows: dict[str, Any] = {k: v for k, v in old_rows.items() if k not in run_ids}
    for row in rows:
        tests: dict[str, Any] = {}
        for p in planned:
            if p.row.id != row.id:
                continue
            entry = result.entries.get((row.id, p.test_id))
            if entry is None:  # run aborted before this test: keep what was stored, if anything
                entry = old_rows.get(row.id, {}).get("tests", {}).get(p.test_id)
            if entry is not None:
                tests[p.test_id] = entry
        out_rows[row.id] = {"score": row.score, "band": band_for_score(row.score), "tests": tests}
    calibration = (old or {}).get("calibration")
    if calibration and (
        calibration.get("question_set_version") != QUESTION_SET_VERSION
        or calibration.get("model_label") != settings.model_label
    ):
        calibration = None  # measured for another model or question set
    return {
        "schema": sc.SCHEMA, "schema_version": sc.SCHEMA_VERSION,
        "advisory": True, "produced_by": "model", "tool_version": __version__,
        "question_set_version": QUESTION_SET_VERSION,
        "backend": {"kind": settings.backend, "model_label": settings.model_label},
        "register_sha256": register.sha256,
        "calibration": calibration,
        "rows": dict(sorted(out_rows.items())),
        "meta": {"generated_at": datetime.now(UTC).isoformat(timespec="seconds")},
    }
