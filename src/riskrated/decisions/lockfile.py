"""Deterministic decisions lockfile (plan 02 section 6, task T8).

``riskrated.decisions.lock.json`` records, per in-scope decision: its conditions, normalized
expression, derived vector set with feasibility notes, required pairs, the criterion actually
applied, ``source_hash`` and requirement links. Output is byte-identical on repeat runs: sorted
keys, fixed indentation, ASCII-only, no timestamps, no source positions (so reformatting a file does
not change the lock; a changed expression changes ``source_hash`` and the entry).

The schema is **provisional** (``schema_status: "provisional"``): milestone 1.2 freeze needs two
human raters and has not happened. Readers refuse any other ``schema_version`` (fail closed).
Version 2 added the ``unknown`` coupling class, ``coupling_unread`` and ``folded_operands`` per
entry, and literal operands folded out of expressions (hashes of such decisions changed). An older
lock is refused with a message to run ``rr scan --update``. Schema 2 also records the ``[scan]``
``include`` and ``exclude`` entries in ``config.scan`` (only when either is set; a lock without the
key is read as having none).
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from riskrated.decisions import languages as langs
from riskrated.decisions.engine import Config, DecisionAnalysis
from riskrated.decisions.ir import COUPLING_UNKNOWN, HASH_SCHEMA_TAG, expr_to_json, render
from riskrated.decisions.solver import Feasibility

LOCK_FILENAME = "riskrated.decisions.lock.json"
SCHEMA_VERSION = 2
SCHEMA_STATUS = "provisional"


class LockError(ValueError):
    """The lockfile is malformed, from an unknown schema, or otherwise untrustworthy."""


class OldSchemaError(LockError):
    """The lock was written by an older riskrated. `rr scan --update` regenerates it."""


@dataclass(frozen=True, slots=True)
class Lock:
    schema_version: int
    schema_status: str
    config: dict[str, Any]
    scope: tuple[dict[str, Any], ...]
    decisions: tuple[dict[str, Any], ...]

    def by_id(self) -> dict[str, dict[str, Any]]:
        return {d["id"]: d for d in self.decisions}


def _vector_json(values: Sequence[str], ids: Sequence[str], outcome: bool) -> dict[str, Any]:
    return {"values": dict(zip(ids, values, strict=True)), "outcome": outcome}


def build_entry(analysis: DecisionAnalysis, requirement_ids: Sequence[str] = ()) -> dict[str, Any]:
    d = analysis.decision
    entry: dict[str, Any] = {
        "id": d.id,
        "language": d.language,
        "path": d.path,
        "function": d.function,
        "form": d.form,
        "ordinal": d.ordinal,
        "consequence": d.consequence,
        "conditions": [{"id": c.id, "normalized": c.normalized} for c in d.conditions],
        "expression": expr_to_json(d.expression),
        "expression_text": render(d.expression, d.texts),
        "source_hash": d.source_hash,
        "coupling_class": analysis.coupling.coupling_class,
        "value_select": d.value_select,
        "analyzable": analysis.result is not None,
        "requirement_ids": sorted(set(requirement_ids)),
    }
    unread = sorted(
        {
            cid
            for det in analysis.coupling.details
            if det.kind == COUPLING_UNKNOWN
            for cid in det.conditions
        }
    )
    if unread:
        entry["coupling_unread"] = unread
    if d.folded:
        entry["folded_operands"] = list(d.folded)
    result = analysis.result
    if result is None:
        entry["unanalyzable_reason"] = analysis.skipped_reason
        return entry
    ids = result.condition_ids
    selected = []
    for rank, idx in enumerate(result.selected, start=1):
        info = result.universe[idx]
        selected.append(
            {
                "id": f"v{rank}",
                **_vector_json(info.vector.values, ids, info.vector.outcome),
                "feasibility": str(info.feasibility),
                "note": info.note,
            }
        )
    chosen = set(result.selected)
    excluded = [
        {
            **_vector_json(info.vector.values, ids, info.vector.outcome),
            "feasibility": str(info.feasibility),
            "note": info.note,
        }
        for idx, info in enumerate(result.universe)
        if idx not in chosen and info.feasibility is not Feasibility.FEASIBLE
    ]
    entry.update(
        {
            "criterion_requested": str(result.criterion_requested),
            "criterion_applied": str(result.criterion_applied),
            "model": str(result.model),
            "minimality": result.minimality,
            "vectors": selected,
            "non_feasible_vectors_not_selected": excluded,
            "required_pairs": [
                {
                    "condition": p.condition,
                    "true_vector": result.vector_label(p.true_vector),
                    "false_vector": result.vector_label(p.false_vector),
                    "uses_unknown_feasibility": p.uses_unknown,
                }
                for p in result.pairs
            ],
            "uncovered_conditions": [
                {"condition": u.condition, "reason": u.reason} for u in result.uncovered
            ],
            "notes": list(result.notes),
        }
    )
    return entry


def build_lock(
    analyses: Sequence[DecisionAnalysis],
    config: Config,
    scope: Sequence[Mapping[str, Any]],
    requirement_ids: Mapping[str, Sequence[str]] | None = None,
    languages: Sequence[str] | None = None,
    scan_include: Sequence[str] = (),
    scan_exclude: Sequence[str] = (),
) -> Lock:
    supports = langs.enabled(languages)
    reqs = requirement_ids or {}
    entries = sorted(
        (build_entry(a, reqs.get(a.decision.id, ())) for a in analyses), key=lambda e: e["id"]
    )
    ids = [e["id"] for e in entries]
    if len(set(ids)) != len(ids):
        raise LockError("duplicate decision ids; cannot write a lock")
    lock_config: dict[str, Any] = {
        "hash_scheme": HASH_SCHEMA_TAG,
        "criterion": str(config.criterion),
        "condition_cap": config.cap,
        "model": str(config.model),
    }
    if langs.names_of(supports) == ["python"]:
        # A Python-only lock keeps the single `analyzer` key so its bytes never change.
        lock_config["analyzer"] = supports[0].analyzer_id
    else:
        lock_config["analyzers"] = langs.analyzers_of(supports)
        grammars = langs.grammars_of(supports)
        if grammars:
            lock_config["grammars"] = grammars
    if scan_include or scan_exclude:
        # Recorded only when set, so a project with no [scan] include/exclude keeps its bytes.
        lock_config["scan"] = {
            "include": sorted(scan_include),
            "exclude": sorted(scan_exclude),
        }
    return Lock(
        schema_version=SCHEMA_VERSION,
        schema_status=SCHEMA_STATUS,
        config=lock_config,
        scope=tuple(dict(s) for s in scope),
        decisions=tuple(entries),
    )


def lock_analyzers(config: Mapping[str, Any]) -> dict[str, str]:
    """Analyzer id per language. A lock with the old single `analyzer` key is Python-only."""
    many = config.get("analyzers")
    if isinstance(many, dict):
        return {str(k): str(v) for k, v in many.items()}
    one = config.get("analyzer")
    return {"python": str(one)} if one is not None else {}


def lock_grammars(config: Mapping[str, Any]) -> dict[str, str]:
    many = config.get("grammars")
    if isinstance(many, dict):
        return {str(k): str(v) for k, v in many.items()}
    return {}


def lock_scan_lists(config: Mapping[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The `[scan] include` and `exclude` entries the lock was built under, sorted. A lock with no
    `scan` key records none (equal to empty lists)."""
    table = config.get("scan")
    if not isinstance(table, dict):
        return (), ()
    return tuple(sorted(table.get("include", ()))), tuple(sorted(table.get("exclude", ())))


def _check_scan_config(config: Mapping[str, Any]) -> None:
    if "scan" not in config:
        return
    table = config["scan"]
    if not isinstance(table, dict) or set(table) - {"include", "exclude"}:
        raise LockError("lock config 'scan' must be an object with 'include' and 'exclude'")
    for key, value in table.items():
        if not isinstance(value, list) or not all(isinstance(e, str) and e for e in value):
            raise LockError(f"lock config scan.{key} must be a list of non-empty strings")


def dumps(lock: Lock) -> str:
    payload = {
        "schema_version": lock.schema_version,
        "schema_status": lock.schema_status,
        "config": lock.config,
        "scope": list(lock.scope),
        "decisions": list(lock.decisions),
    }
    return json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=True) + "\n"


_REQUIRED_ENTRY_KEYS = {
    "id",
    "language",
    "path",
    "function",
    "conditions",
    "expression",
    "source_hash",
    "analyzable",
    "requirement_ids",
    "coupling_class",
}


def check_entry_path(path: object) -> str:
    """A lock entry's `path` is data that later steps join onto a directory and write to, so it must
    be a relative POSIX path with no `..`, `.`, empty segment, backslash, drive or NUL: it can then
    never name a file outside the source root (`Path("/a") / "/etc/x"` becomes `/etc/x`)."""
    if not isinstance(path, str) or not path:
        raise LockError(f"decision path must be a non-empty string, got {path!r}")
    if "\\" in path or "\0" in path or ":" in path or path.startswith("/"):
        raise LockError(f"decision path {path!r} must be a relative POSIX path")
    if any(part in {"", ".", ".."} for part in path.split("/")):
        raise LockError(f"decision path {path!r} must not contain '..', '.' or empty segments")
    return path


def loads(text: str) -> Lock:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LockError(f"lockfile is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise LockError("lockfile root must be an object")
    version = data.get("schema_version")
    if isinstance(version, int) and not isinstance(version, bool) and version < SCHEMA_VERSION:
        raise OldSchemaError(
            f"lock schema_version {version} is from an older riskrated (this one writes "
            f"{SCHEMA_VERSION}); regenerate it with `rr scan --update`"
        )
    if version != SCHEMA_VERSION:
        raise LockError(
            f"unsupported lock schema_version {version!r}; "
            f"this reader supports {SCHEMA_VERSION} only (fail closed)"
        )
    for key in ("config", "scope", "decisions"):
        if key not in data:
            raise LockError(f"lockfile is missing {key!r}")
    if not isinstance(data["config"], dict):
        raise LockError("lock 'config' must be an object")
    _check_scan_config(data["config"])
    decisions = data["decisions"]
    if not isinstance(decisions, list):
        raise LockError("'decisions' must be a list")
    for entry in decisions:
        if not isinstance(entry, dict) or not _REQUIRED_ENTRY_KEYS <= entry.keys():
            raise LockError(f"malformed decision entry: {entry!r}")
        check_entry_path(entry["path"])
    ids = [e["id"] for e in decisions]
    if len(set(ids)) != len(ids):
        raise LockError("duplicate decision ids in lockfile")
    return Lock(
        schema_version=data["schema_version"],
        schema_status=str(data.get("schema_status", "")),
        config=dict(data["config"]),
        scope=tuple(data["scope"]),
        decisions=tuple(decisions),
    )
