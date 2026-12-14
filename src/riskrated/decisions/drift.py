"""Drift checking on top of `scan.compute_drift` (plan 02 task T12).

`compute_drift` already reports new-decision, changed-hash, removed-decision, stale-lock, config and
parse/unanalyzable findings. This module adds

* **orphaned-tag**: a test carries ``@pytest.mark.mcdc("<decision-id> v<k>")`` (or a
  ``# mcdc: <decision-id> v<k>`` comment) for a decision that is not in scope any more, or for a
  vector number the decision no longer has;
* **scope-changed**: the scope the register now implies differs from the scope recorded in the lock;
* **downstream impact** for every finding: the register rows, tagged tests and requirement ids that
  depend on the decision, so a reviewer sees what a drifted decision invalidates.

Tag scanning reads text only (regular expressions over the test files); it never imports or runs
tests. A tag is only as good as the string in it: a tag in a string that is not an actual marker
use would also match, which can only produce a spurious orphan finding (fail closed), never hide
one.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from riskrated.decisions import languages as langs
from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.ir import Decision, split_decision_id
from riskrated.decisions.lockfile import Lock
from riskrated.decisions.scan import Finding, ScanResult, compute_drift, iter_source_files
from riskrated.decisions.scope import ScopeSelection, glob_match
from riskrated.register import Row

_MARKER = re.compile(r"""mark\.mcdc\(\s*["']([^"'\n]+?)\s+v(\d+)\s*["']\s*\)""")
_COMMENT = re.compile(r"#\s*mcdc:\s*(\S+)\s+v(\d+)")
_SLASH_COMMENT = re.compile(r"//\s*mcdc:\s*(\S+)\s+v(\d+)")


@dataclass(frozen=True, slots=True)
class Tag:
    path: str
    line: int
    decision_id: str
    vector: int

    @property
    def label(self) -> str:
        return f"mcdc: {self.decision_id} v{self.vector}"


def scan_tags(
    dirs: Sequence[Path], relative_to: Path, languages: Sequence[str] | None = None
) -> list[Tag]:
    """All mcdc tags in the files of the enabled languages under ``dirs`` (default Python only;
    files without the word ``mcdc`` are not even parsed). Python files carry ``mark.mcdc`` or
    ``# mcdc:`` tags; every other language carries ``// mcdc:`` comment tags."""
    supports = langs.enabled(languages)
    tags: list[Tag] = []
    seen: set[Path] = set()
    for directory in dirs:
        for file in iter_source_files(directory.resolve(), supports):
            if file in seen:
                continue
            seen.add(file)
            text = file.read_text(encoding="utf-8", errors="replace")
            if "mcdc" not in text:
                continue
            try:
                shown = file.relative_to(relative_to.resolve()).as_posix()
            except ValueError:
                shown = file.as_posix()
            is_py = file.suffix.lower() == ".py"
            for rx in (_MARKER, _COMMENT) if is_py else (_SLASH_COMMENT,):
                for m in rx.finditer(text):
                    line = text.count("\n", 0, m.start()) + 1
                    tags.append(Tag(shown, line, m.group(1), int(m.group(2))))
    return sorted(set(tags), key=lambda t: (t.path, t.line, t.decision_id, t.vector))


def function_matches(function: str, wanted: str) -> bool:
    """Does a decision in ``function`` belong to a register reference to ``wanted``?
    The exact qualified name, a method/nested function named by its last segment(s), or anything
    nested inside it."""
    return (
        function == wanted
        or function.startswith(f"{wanted}.")
        or function.endswith(f".{wanted}")
        or f".{wanted}." in function
    )


def rows_for(
    rows: Sequence[Row], decision_path: str, function: str, path_prefix: str = ""
) -> list[Row]:
    """Register rows whose implementation[] covers a decision. ``path_prefix`` is the scan root's
    path relative to the repository root (``server/src/pkg``), so decision paths line up with the
    register's repo-relative references."""
    prefix = f"{path_prefix.rstrip('/')}/" if path_prefix else ""
    full = f"{prefix}{decision_path}"
    out: list[Row] = []
    for row in rows:
        for ref in row.implementation:
            path, _, func = ref.partition("::")
            path = path.strip().rstrip("/")
            hit = full == path or full.startswith(f"{path}/")
            if hit and (not func or function_matches(function, func.strip())):
                out.append(row)
                break
    return out


def _scope_rows(scope: Sequence[Mapping[str, Any]], path: str, function: str) -> list[str]:
    ids: set[str] = set()
    for entry in scope:
        row = entry.get("row")
        if not row:
            continue
        if "path" in entry and not glob_match(str(entry["path"]), path):
            continue
        if "function" in entry and not glob_match(str(entry["function"]), function):
            continue
        ids.add(str(row))
    return sorted(ids)


@dataclass(frozen=True, slots=True)
class DriftContext:
    """What `downstream` needs. Everything optional: with no register and no tests the impact
    lines fall back to what the lock itself records."""

    tags: Sequence[Tag] = ()
    rows: Sequence[Row] = ()
    path_prefix: str = ""


def downstream(
    decision_id: str,
    lock: Lock,
    ctx: DriftContext,
    path: str | None = None,
    function: str | None = None,
) -> tuple[str, ...]:
    entry = lock.by_id().get(decision_id)
    if entry is not None:
        path = path or entry["path"]
        function = function or entry["function"]
    if path is None or function is None:
        parts = split_decision_id(decision_id)
        if parts:
            path, function = path or parts[0], function or parts[1]
    lines: list[str] = []
    if path is not None and function is not None:
        by_id: dict[str, str] = {}
        for row in rows_for(ctx.rows, path, function, ctx.path_prefix):
            n = len(row.covering_tests)
            by_id[row.id] = (
                f"register row {row.id} (score {row.score}; {n} covering evidence item(s) "
                "become stale until re-run)"
            )
        for rid in _scope_rows(lock.scope, path, function):
            by_id.setdefault(rid, f"register row {rid} (from the lock's scope entries)")
        lines += [by_id[k] for k in sorted(by_id)]
    for tag in ctx.tags:
        if tag.decision_id == decision_id:
            lines.append(f"test tag {tag.label} at {tag.path}:{tag.line}")
    if entry is not None and entry.get("requirement_ids"):
        lines.append(f"requirement(s) {', '.join(entry['requirement_ids'])}")
    return tuple(lines)


def orphaned_tags(
    tags: Sequence[Tag],
    selection: ScopeSelection,
    all_decisions: Sequence[Decision],
    config: Config,
) -> list[Finding]:
    in_scope = {d.id: d for d in selection.in_scope}
    existing = {d.id for d in all_decisions}
    vector_counts: dict[str, int | None] = {}
    findings: list[Finding] = []
    for tag in tags:
        where = f"{tag.path}:{tag.line}"
        d = in_scope.get(tag.decision_id)
        if d is None:
            why = (
                "the decision still exists but is no longer in scope"
                if tag.decision_id in existing
                else "no decision with that id exists any more (removed, renamed, or its ordinal "
                "shifted)"
            )
            findings.append(
                Finding(
                    "orphaned-tag",
                    tag.decision_id,
                    f"test tag `{tag.label}` at {where}: {why}; the test no longer proves "
                    "anything about current code",
                )
            )
            continue
        if tag.decision_id not in vector_counts:
            analysis = analyze_decision(d, config)
            vector_counts[tag.decision_id] = (
                len(analysis.result.selected) if analysis.result is not None else None
            )
        count = vector_counts[tag.decision_id]
        if count is not None and not 1 <= tag.vector <= count:
            findings.append(
                Finding(
                    "orphaned-tag",
                    tag.decision_id,
                    f"test tag `{tag.label}` at {where}: the decision now has {count} "
                    f"vector(s) (v1..v{count}); v{tag.vector} does not exist",
                )
            )
    return findings


def check_drift(
    lock: Lock,
    config: Config,
    scan: ScanResult,
    scope: Sequence[Mapping[str, Any]],
    ctx: DriftContext,
    expected_scope: Sequence[Mapping[str, Any]] | None = None,
) -> tuple[list[Finding], ScopeSelection]:
    """`compute_drift` plus orphaned tags, scope drift and downstream impact on every finding."""
    findings, selection = compute_drift(lock, config, scan, scope)
    findings += orphaned_tags(ctx.tags, selection, scan.decisions, config)
    if expected_scope is not None and [dict(e) for e in expected_scope] != [
        dict(e) for e in lock.scope
    ]:
        old = {str(sorted(e.items())) for e in lock.scope}
        new = {str(sorted(e.items())) for e in expected_scope}
        findings.append(
            Finding(
                "scope-changed",
                "-",
                f"the scope the register implies differs from the lock's scope "
                f"({len(new - old)} entr(ies) added, {len(old - new)} removed); run "
                "`rr scan --update` and have a human review the scope change",
            )
        )
    findings = [
        replace(f, downstream=downstream(f.decision_id, lock, ctx))
        if not f.downstream and f.decision_id != "-"
        else f
        for f in findings
    ]
    return findings, selection
