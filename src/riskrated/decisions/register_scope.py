"""Register-driven scope selection and the scope-exclusion log (plan 02 task T9).

Scope is "what the register says is risky": every register row at or above a configured tier
(``min_band``) or score (``min_score``), plus any explicitly named rows, contributes its
``implementation[]`` references (``path`` or ``path::function``, relative to the repository root)
as scope entries. Each entry carries the row id, so the lock records *why* a decision is in scope.

Nothing is dropped silently. The exclusion log lists

* every register row that was not selected, with its score, band and the rule that excluded it;
* every ``implementation[]`` reference that could not be turned into a scope entry (outside the
  scanned root, not Python, file missing, function not found), with the reason;
* every decision in the scan that no selected row covers, with the reason (belongs only to rows
  below the threshold, or no register row lists its file).

The schema of the entries is the plain dict form `riskrated.decisions.scope` already takes, so
this module adds no new lock fields beyond ``row``. Provisional v1.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from riskrated.bands import BANDS, band_for_score
from riskrated.decisions import languages as langs
from riskrated.decisions.ir import split_decision_id
from riskrated.decisions.scope import Exclusion, ScopeSelection, glob_match
from riskrated.decisions.symbols import function_spans
from riskrated.register import Row


class RegisterScopeError(ValueError):
    """The scope request is inconsistent (unknown band/row, both thresholds given)."""


@dataclass(frozen=True, slots=True)
class RowDecision:
    id: str
    score: int
    band: str
    selected: bool
    reason: str


@dataclass(frozen=True, slots=True)
class Unresolved:
    row_id: str
    reference: str
    reason: str


@dataclass(frozen=True, slots=True)
class RegisterScope:
    entries: tuple[dict[str, Any], ...]
    rows: tuple[RowDecision, ...]
    unresolved: tuple[Unresolved, ...]
    rule: str

    @property
    def selected_rows(self) -> tuple[RowDecision, ...]:
        return tuple(r for r in self.rows if r.selected)

    @property
    def excluded_rows(self) -> tuple[RowDecision, ...]:
        return tuple(r for r in self.rows if not r.selected)


def _band_floor(name: str) -> float:
    for band, low, _high in BANDS:
        if band == name.upper():
            return low
    raise RegisterScopeError(f"unknown tier {name!r}; known: {', '.join(b[0] for b in BANDS)}")


def _split_reference(ref: str) -> tuple[str, str | None]:
    path, sep, func = ref.partition("::")
    return path.strip(), (func.strip() or None) if sep else None


def select_rows(
    rows: Sequence[Row],
    *,
    min_score: int | None = None,
    min_band: str | None = None,
    row_ids: Sequence[str] = (),
) -> tuple[list[RowDecision], str]:
    if min_score is not None and min_band is not None:
        raise RegisterScopeError("give either min_score or min_band, not both")
    if min_score is None and min_band is None and not row_ids:
        raise RegisterScopeError("register scope needs min_score, min_band or at least one row id")
    known = {r.id for r in rows}
    missing = sorted(set(row_ids) - known)
    if missing:
        raise RegisterScopeError(f"row id(s) not in the register: {', '.join(missing)}")
    floor: float | None
    if min_band is not None:
        floor = _band_floor(min_band)
        rule = f"tier >= {min_band.upper()}"
    elif min_score is not None:
        floor = float(min_score)
        rule = f"score >= {min_score}"
    else:
        floor, rule = None, "explicit row ids only"
    if row_ids:
        rule += f"; explicit rows: {', '.join(sorted(set(row_ids)))}"
    out: list[RowDecision] = []
    for row in rows:
        band = band_for_score(row.score)
        if row.id in row_ids:
            out.append(RowDecision(row.id, row.score, band, True, "explicitly named"))
        elif floor is not None and row.score >= floor:
            out.append(RowDecision(row.id, row.score, band, True, f"score {row.score} ({band})"))
        else:
            why = (
                "not an explicitly named row"
                if floor is None
                else f"score {row.score} ({band}) is below the threshold ({rule})"
            )
            out.append(RowDecision(row.id, row.score, band, False, why))
    return out, rule


def _resolve_path(repo_root: Path, scan_root: Path, path: str) -> tuple[Path | None, str]:
    full = (repo_root / path).resolve()
    if not full.exists():
        return None, f"path `{path}` does not exist under the repository root"
    try:
        rel = full.relative_to(scan_root)
    except ValueError:
        return None, f"path `{path}` is outside the scanned root `{scan_root}`"
    return rel, ""


def _not_enabled_reason(language: str) -> str:
    return (
        f"language-not-enabled: a {language} file, but {language} is not enabled for this scan, "
        f"so none of its decisions are read or locked; this is not a pass. Enable it with "
        f"--languages (or [scan] languages), for example --languages python,{language}"
    )


def _not_enabled_in_dir(directory: Path, supports: Sequence[langs.LanguageSupport]) -> list[str]:
    """One reason per registered-but-not-enabled language that has files under ``directory``."""
    from riskrated.decisions.scan import DEFAULT_EXCLUDE_DIRS

    enabled_names = {s.language for s in supports}
    found: dict[str, int] = {}
    for path in sorted(directory.rglob("*")):
        support = langs.get_by_path(path.name)
        if support is None or support.language in enabled_names or not path.is_file():
            continue
        if any(part in DEFAULT_EXCLUDE_DIRS for part in path.relative_to(directory).parts[:-1]):
            continue
        found[support.language] = found.get(support.language, 0) + 1
    return [
        f"{_not_enabled_reason(name)} ({count} file(s) under this directory are skipped)"
        for name, count in sorted(found.items())
    ]


def _function_names(source: str, rel: str, support: langs.LanguageSupport) -> list[str]:
    """Qualified function names as decision ids spell them. Python reads every def (even one
    without a decision); other languages know a function only through the decisions in it."""
    if support.language == "python":
        return [s.name for s in function_spans(source)]
    return sorted({d.function for d in support.extract(source, rel)})


def _match_names(names: Sequence[str], wanted: str, separator: str) -> list[str]:
    if separator == ".":
        return [n for n in names if n == wanted or n.endswith(f".{wanted}")]
    return [n for n in names if n == wanted or n.endswith(f"{separator}{wanted}")]


def build_register_scope(
    rows: Sequence[Row],
    scan_root: Path,
    repo_root: Path,
    *,
    min_score: int | None = None,
    min_band: str | None = None,
    row_ids: Sequence[str] = (),
    languages: Sequence[str] | None = None,
) -> RegisterScope:
    supports = langs.enabled(languages)
    scan_root = scan_root.resolve()
    repo_root = repo_root.resolve()
    decided, rule = select_rows(rows, min_score=min_score, min_band=min_band, row_ids=row_ids)
    chosen = {d.id for d in decided if d.selected}
    entries: list[dict[str, Any]] = []
    unresolved: list[Unresolved] = []
    for row in rows:
        if row.id not in chosen:
            continue
        band = band_for_score(row.score)
        reason = f"register row {row.id} (score {row.score}, {band})"
        if not row.implementation:
            unresolved.append(Unresolved(row.id, "", "row has no implementation[] entries"))
        for ref in row.implementation:
            path, func = _split_reference(ref)
            rel, why = _resolve_path(repo_root, scan_root, path)
            if rel is None:
                unresolved.append(Unresolved(row.id, ref, why))
                continue
            full = scan_root / rel
            if full.is_dir():
                for glob in langs.dir_globs(str(rel), supports):
                    entries.append({"path": glob, "row": row.id, "reason": reason})
                unresolved.extend(
                    Unresolved(row.id, ref, why) for why in _not_enabled_in_dir(full, supports)
                )
                continue
            support = langs.get_by_path(full.name)
            if support is None:
                if langs.names_of(supports) == ["python"]:
                    why = "not a Python file; decisions are read from .py only"
                else:
                    why = (
                        "not a source file of any known language "
                        f"({', '.join(langs.known())}); nothing is read from it"
                    )
                unresolved.append(Unresolved(row.id, ref, why))
                continue
            if support not in supports:
                unresolved.append(Unresolved(row.id, ref, _not_enabled_reason(support.language)))
                continue
            rel_posix = rel.as_posix()
            if func is None:
                entries.append({"path": rel_posix, "row": row.id, "reason": reason})
                continue
            try:
                names = _function_names(full.read_text(encoding="utf-8"), rel_posix, support)
            except (SyntaxError, UnicodeDecodeError, support.parse_failure) as exc:
                unresolved.append(Unresolved(row.id, ref, f"file does not parse: {exc}"))
                continue
            hits = _match_names(names, func, support.separator)
            if not hits:
                unresolved.append(
                    Unresolved(row.id, ref, f"function `{func}` not found in `{rel_posix}`")
                )
                continue
            for hit in hits:
                for pattern in (hit, f"{hit}{support.separator}*"):
                    entries.append(
                        {"path": rel_posix, "function": pattern, "row": row.id, "reason": reason}
                    )
    unique = {json.dumps(e, sort_keys=True): e for e in entries}
    ordered = tuple(unique[k] for k in sorted(unique))
    return RegisterScope(ordered, tuple(decided), tuple(unresolved), rule)


# ------------------------------------------------------------------------------- exclusion log


@dataclass(frozen=True, slots=True)
class ScopeLog:
    rule: str
    selected_rows: tuple[RowDecision, ...]
    excluded_rows: tuple[RowDecision, ...]
    unresolved: tuple[Unresolved, ...]
    excluded_decisions: tuple[Exclusion, ...]
    in_scope_count: int


def _owners(
    rows: Sequence[Row], repo_root: Path, scan_root: Path
) -> dict[str, list[tuple[str, str | None]]]:
    """scan-relative file (or dir glob) -> [(row id, function)] over all register rows."""
    owners: dict[str, list[tuple[str, str | None]]] = {}
    for row in rows:
        for ref in row.implementation:
            path, func = _split_reference(ref)
            rel, _ = _resolve_path(repo_root, scan_root, path)
            if rel is None:
                continue
            key = rel.as_posix()
            if (scan_root / rel).is_dir():
                key = "**/*" if key == "." else f"{key}/**/*"
            owners.setdefault(key, []).append((row.id, func))
    return owners


def _explain(
    ex: Exclusion,
    owners: Mapping[str, list[tuple[str, str | None]]],
    by_row: Mapping[str, RowDecision],
    selected: set[str],
) -> str:
    refs = [
        (row_id, func)
        for pattern, items in owners.items()
        if glob_match(pattern, ex.path)
        for row_id, func in items
    ]
    if not refs:
        return "no register row lists this file in implementation[]"
    selected_refs = [(r, f) for r, f in refs if r in selected]
    if selected_refs:
        named = sorted({f"{r}::{f}" if f else r for r, f in selected_refs})
        return (
            f"file is implementation[] of selected row(s) but only through function(s) "
            f"{', '.join(named)}; this decision is in `{_function_of(ex.decision_id)}`"
        )
    below = sorted({f"{r} (score {by_row[r].score}, {by_row[r].band})" for r, _ in refs})
    return f"belongs only to register row(s) below the threshold: {', '.join(below)}"


def build_scope_log(
    selection: ScopeSelection,
    regscope: RegisterScope | None,
    rows: Sequence[Row] = (),
    repo_root: Path | None = None,
    scan_root: Path | None = None,
) -> ScopeLog:
    """Exclusion log for a selection. With a register scope the excluded decisions get a
    row-aware reason; without one the scope selection's own reasons are kept verbatim."""
    excluded = selection.exclusions
    if regscope is not None and repo_root is not None and scan_root is not None:
        owners = _owners(rows, repo_root.resolve(), scan_root.resolve())
        by_row = {r.id: r for r in regscope.rows}
        selected = {r.id for r in regscope.selected_rows}
        excluded = tuple(
            Exclusion(e.decision_id, e.path, _explain(e, owners, by_row, selected))
            for e in excluded
        )
    return ScopeLog(
        rule=regscope.rule if regscope else "explicit scope entries",
        selected_rows=regscope.selected_rows if regscope else (),
        excluded_rows=regscope.excluded_rows if regscope else (),
        unresolved=regscope.unresolved if regscope else (),
        excluded_decisions=tuple(excluded),
        in_scope_count=len(selection.in_scope),
    )


def _function_of(decision_id: str) -> str:
    parts = split_decision_id(decision_id)
    return parts[1] if parts else ""


def render_scope_log(log: ScopeLog, fmt: str = "text") -> str:
    if fmt == "json":
        return (
            json.dumps(
                {
                    "schema": "riskrated scope-exclusion log, provisional v1",
                    "rule": log.rule,
                    "in_scope_decisions": log.in_scope_count,
                    "selected_rows": [_row_json(r) for r in log.selected_rows],
                    "excluded_rows": [_row_json(r) for r in log.excluded_rows],
                    "unresolved_implementation": [
                        {"row": u.row_id, "reference": u.reference, "reason": u.reason}
                        for u in log.unresolved
                    ],
                    "excluded_decisions": [
                        {"id": e.decision_id, "path": e.path, "reason": e.reason}
                        for e in log.excluded_decisions
                    ],
                },
                sort_keys=True,
                indent=2,
            )
            + "\n"
        )
    md = fmt == "md"
    h = (lambda t: f"## {t}") if md else (lambda t: t.upper())
    out = [
        "# Scope-exclusion log (provisional v1)" if md else "SCOPE-EXCLUSION LOG (provisional v1)",
        f"rule: {log.rule}",
        f"in scope: {log.in_scope_count} decision(s); excluded: {len(log.excluded_decisions)} "
        f"decision(s), {len(log.excluded_rows)} register row(s); "
        f"{len(log.unresolved)} unresolved implementation reference(s)",
        "",
        h(f"Register rows not selected ({len(log.excluded_rows)})"),
    ]
    out += [f"- {r.id}: {r.reason}" for r in log.excluded_rows] or ["- none"]
    out += ["", h(f"Unresolved implementation references ({len(log.unresolved)})")]
    out += [f"- {u.row_id}: `{u.reference}`: {u.reason}" for u in log.unresolved] or ["- none"]
    out += ["", h(f"Decisions excluded from scope ({len(log.excluded_decisions)})")]
    out += [f"- {e.decision_id}: {e.reason}" for e in log.excluded_decisions] or ["- none"]
    return "\n".join(out) + "\n"


def _row_json(r: RowDecision) -> dict[str, Any]:
    return {
        "id": r.id,
        "score": r.score,
        "band": r.band,
        "selected": r.selected,
        "reason": r.reason,
    }
