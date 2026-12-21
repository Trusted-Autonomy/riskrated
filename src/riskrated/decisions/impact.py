"""`rr scan --impact <ref>`: from a git diff to register rows, tests and evidence (plan 02 T13).

Given a base ref (``main``, ``abc123``, ``origin/main...HEAD``) the module reads ``git diff -U0``,
maps each hunk to the Python functions it touches (in the new file and, for deletions, in the old
one), and then to the register rows whose ``implementation[]`` references those files/functions.
A row is **stale** when its implementation changed *in any way*: a non-decision edit counts, because
the evidence that the row is mitigated was produced against the old code. Stale rows' covering
tests are listed as evidence that must be re-run, and a marker file records them until a later
passing `rr run` record clears it (see `remaining_stale`).

Why a non-decision edit stales a row: ``source_hash`` only changes when a decision's expression
changes, so drift checking alone would leave the evidence for a row trusted after, say, a changed
return value, a new side effect or a swapped helper call. The impact report separates the reasons
so a reviewer can see which rows are stale only because of an edit *elsewhere in the same file*
(``--narrow`` drops those; the default keeps them because call graphs are not followed).

Rules, per ``implementation[]`` reference of a row:

* a changed file the reference names (or a file under a named directory) is a hit;
* a reference with ``::function`` is stale when the diff touches that function (or anything nested
  in it), removes or renames it, or edits module level (imports, constants, decorators, class
  bodies), and, unless ``--narrow``, when it edits any other function in the same file;
* a reference without a function, or to a non-Python file, is stale on any change to the file;
* a changed test file named by a row's ``pytest:`` covering test makes that row stale too.

Blank-line-only changes are ignored (``--ignore-blank-lines``). Comment-only and formatting
changes are *not* ignored; riskrated cannot know a comment did not matter. Renames show as a
delete plus an add (both paths are changes). Not covered: changes in files no register row lists,
transitive dependencies (a helper in another file), generated code and data/config files the
register does not name. Schema of the marker: provisional v1.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from riskrated.bands import band_for_score
from riskrated.decisions import languages as langs
from riskrated.decisions.drift import function_matches
from riskrated.decisions.symbols import FunctionSpan, function_spans
from riskrated.register import Row

STALE_MARKER_DEFAULT = ".riskrated/stale-evidence.json"
SCHEMA_VERSION = 1


class ImpactError(RuntimeError):
    """git failed or the ref does not resolve."""


def _git(repo: Path, *args: str) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise ImpactError(f"git {' '.join(args)}: git could not be run ({exc})") from exc
    if proc.returncode != 0:
        raise ImpactError(f"git {' '.join(args)}: {proc.stderr.strip() or proc.returncode}")
    return proc.stdout


@dataclass(frozen=True, slots=True)
class Revs:
    base: str
    head: str | None  # None = the working tree
    head_label: str


def resolve_revs(repo: Path, ref: str) -> Revs:
    """``A...B`` diffs from the merge base of A and B to B; ``A..B`` from A to B; a bare ref is
    compared with the working tree (so uncommitted edits count)."""
    if "..." in ref:
        a, _, b = ref.partition("...")
        base = _git(repo, "merge-base", a or "HEAD", b or "HEAD").strip()
        head = _git(repo, "rev-parse", b or "HEAD").strip()
        return Revs(base, head, head)
    if ".." in ref:
        a, _, b = ref.partition("..")
        return Revs(
            _git(repo, "rev-parse", a or "HEAD").strip(),
            _git(repo, "rev-parse", b or "HEAD").strip(),
            b,
        )
    return Revs(_git(repo, "rev-parse", ref).strip(), None, "working tree")


@dataclass(slots=True)
class FileChange:
    path: str
    old_ranges: list[tuple[int, int]] = field(default_factory=list)  # inclusive, old file lines
    new_ranges: list[tuple[int, int]] = field(default_factory=list)
    binary_or_unparsed: bool = False


_FILE_HDR = re.compile(r"^diff --git a/(.+) b/\1$")
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def parse_diff(text: str) -> list[FileChange]:
    changes: list[FileChange] = []
    current: FileChange | None = None
    for line in text.splitlines():
        m = _FILE_HDR.match(line)
        if m:
            current = FileChange(m.group(1))
            changes.append(current)
            continue
        if current is None:
            continue
        h = _HUNK.match(line)
        if h:
            a, b = int(h.group(1)), int(h.group(2) if h.group(2) is not None else 1)
            c, d = int(h.group(3)), int(h.group(4) if h.group(4) is not None else 1)
            if b:
                current.old_ranges.append((a, a + b - 1))
            if d:
                current.new_ranges.append((c, c + d - 1))
            else:  # pure deletion: it happened between new lines c and c+1
                current.new_ranges.append((max(c, 1), c + 1))
        elif line.startswith("Binary files"):
            current.binary_or_unparsed = True
    return changes


def changed_files(repo: Path, revs: Revs) -> list[FileChange]:
    args = [
        "diff",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-renames",
        "--ignore-blank-lines",
        "--relative",
    ]
    args += [revs.base] + ([revs.head] if revs.head else [])
    return parse_diff(_git(repo, *args))


def _file_at(repo: Path, rev: str | None, path: str) -> str | None:
    if rev is None:
        file = repo / path
        return file.read_text(encoding="utf-8", errors="replace") if file.is_file() else None
    proc = subprocess.run(
        ["git", "-C", str(repo), "show", f"{rev}:./{path}"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.stdout if proc.returncode == 0 else None


def _intersecting(spans: Sequence[FunctionSpan], ranges: Sequence[tuple[int, int]]) -> set[str]:
    return {s.name for s in spans if any(lo <= s.end and s.start <= hi for lo, hi in ranges)}


def _outside_functions(spans: Sequence[FunctionSpan], ranges: Sequence[tuple[int, int]]) -> bool:
    for lo, hi in ranges:
        for line in range(lo, hi + 1):
            if not any(s.start <= line <= s.end for s in spans):
                return True
    return False


@dataclass(slots=True)
class FileImpact:
    path: str
    touched: set[str] = field(default_factory=set)  # qualified functions with changed lines
    removed: set[str] = field(default_factory=set)  # functions present before, gone now
    added: set[str] = field(default_factory=set)
    module_level: bool = False
    is_python: bool = True
    parse_problem: str = ""
    decisions_added: list[str] = field(default_factory=list)
    decisions_removed: list[str] = field(default_factory=list)
    decisions_changed: list[str] = field(default_factory=list)

    @property
    def decision_changed(self) -> bool:
        return bool(self.decisions_added or self.decisions_removed or self.decisions_changed)


def analyze_file(
    repo: Path,
    revs: Revs,
    change: FileChange,
    scan_prefix: str = "",
    scanned: Callable[[str], bool] | None = None,
) -> FileImpact:
    fi = FileImpact(change.path, is_python=change.path.endswith(".py"))
    if not fi.is_python:
        return fi
    old_src = _file_at(repo, revs.base, change.path)
    new_src = _file_at(repo, revs.head, change.path)
    try:
        old_spans = function_spans(old_src) if old_src is not None else []
        new_spans = function_spans(new_src) if new_src is not None else []
    except SyntaxError as exc:
        fi.parse_problem = f"does not parse: {exc.msg} (line {exc.lineno})"
        fi.module_level = True
        return fi
    if old_src is None or new_src is None:  # added or deleted file: everything changed
        fi.module_level = True
    fi.touched = _intersecting(new_spans, change.new_ranges) | _intersecting(
        old_spans, change.old_ranges
    )
    fi.module_level = (
        fi.module_level
        or _outside_functions(new_spans, change.new_ranges)
        or _outside_functions(old_spans, change.old_ranges)
    )
    new_names = {s.name for s in new_spans}
    old_names = {s.name for s in old_spans}
    fi.removed = old_names - new_names
    fi.added = new_names - old_names
    prefix = f"{scan_prefix.rstrip('/')}/" if scan_prefix else ""
    if change.path.startswith(prefix):
        rel = change.path[len(prefix) :]
        if scanned is not None and not scanned(rel):
            return fi  # outside what `rr scan` reads ([scan] include / exclude): no decision diff
        old_d = _decisions(old_src, rel)
        new_d = _decisions(new_src, rel)
        fi.decisions_added = sorted(set(new_d) - set(old_d))
        fi.decisions_removed = sorted(set(old_d) - set(new_d))
        fi.decisions_changed = sorted(k for k in set(old_d) & set(new_d) if old_d[k] != new_d[k])
    return fi


def _decisions(source: str | None, rel: str) -> dict[str, str]:
    if source is None:
        return {}
    support = langs.get_by_path(rel)
    if support is None:
        return {}
    try:
        return {d.id: d.source_hash for d in support.extract(source, rel)}
    except (SyntaxError, support.parse_failure):
        return {}


@dataclass(slots=True)
class RowImpact:
    row_id: str
    score: int
    band: str
    reasons: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    decision_changes: list[str] = field(default_factory=list)
    files: set[str] = field(default_factory=set)
    stale: bool = False


@dataclass(slots=True)
class ImpactReport:
    base: str
    head: str
    ref: str
    files: list[FileImpact]
    rows: list[RowImpact]
    unmatched_files: list[str]
    narrow: bool

    @property
    def stale_evidence(self) -> list[str]:
        return sorted({e for r in self.rows if r.stale for e in r.evidence})

    def to_json(self) -> dict[str, Any]:
        return {
            "schema": "riskrated impact report, provisional v1",
            "ref": self.ref,
            "base": self.base,
            "head": self.head,
            "narrow": self.narrow,
            "files": [
                {
                    "path": f.path,
                    "touched_functions": sorted(f.touched),
                    "removed_functions": sorted(f.removed),
                    "module_level_edit": f.module_level,
                    "decisions_added": f.decisions_added,
                    "decisions_removed": f.decisions_removed,
                    "decisions_changed": f.decisions_changed,
                    "problem": f.parse_problem,
                }
                for f in self.files
            ],
            "rows": [
                {
                    "id": r.row_id,
                    "score": r.score,
                    "band": r.band,
                    "stale": r.stale,
                    "reasons": r.reasons,
                    "decision_changes": r.decision_changes,
                    "evidence_to_rerun": r.evidence,
                }
                for r in self.rows
            ],
            "stale_evidence": self.stale_evidence,
            "changed_files_no_row_lists": self.unmatched_files,
        }

    def render_text(self) -> str:
        out = [
            f"impact of {self.ref}: {len(self.files)} changed file(s), "
            f"{sum(1 for r in self.rows if r.stale)} register row(s) with stale evidence",
        ]
        for r in sorted(self.rows, key=lambda r: (-r.score, r.row_id)):
            out.append(
                f"  row {r.row_id} (score {r.score}, {r.band}): "
                f"{'STALE' if r.stale else 'listed, not stale'}"
            )
            out += [f"    - {why}" for why in r.reasons]
            out += [f"    - decision {c}" for c in r.decision_changes]
            if r.stale and r.evidence:
                out.append(f"    evidence stale until re-run: {', '.join(r.evidence)}")
        if self.unmatched_files:
            out.append("changed files no register row lists (not mapped to any row):")
            out += [f"  {p}" for p in self.unmatched_files]
        out.append(f"{len(self.stale_evidence)} evidence item(s) must be re-run")
        return "\n".join(out) + "\n"


def _is_under(changed: str, ref_path: str) -> bool:
    ref_path = ref_path.rstrip("/")
    return changed == ref_path or changed.startswith(f"{ref_path}/")


def impact_report(
    repo: Path,
    ref: str,
    rows: Sequence[Row],
    scan_prefix: str = "",
    narrow: bool = False,
    scanned: Callable[[str], bool] | None = None,
) -> ImpactReport:
    """``scan_prefix`` is the scanned root relative to ``repo`` (so decision ids, which are
    relative to the scan root, can be compared before/after). ``scanned`` says whether a path
    relative to the scan root is read by `rr scan` (the folder policy); a changed file it rejects
    still stales the rows that cite it, but has no decision diff."""
    revs = resolve_revs(repo, ref)
    analyzed = {
        ch.path: analyze_file(repo, revs, ch, scan_prefix, scanned)
        for ch in changed_files(repo, revs)
    }
    impacts: dict[str, RowImpact] = {}
    matched: set[str] = set()

    def hit(row: Row, path: str, reason: str, stale: bool = True) -> None:
        ri = impacts.setdefault(
            row.id,
            RowImpact(
                row.id, row.score, band_for_score(row.score), evidence=list(row.covering_tests)
            ),
        )
        matched.add(path)
        ri.files.add(path)
        if reason not in ri.reasons:
            ri.reasons.append(reason)
        ri.stale = ri.stale or stale

    for row in rows:
        for ref_str in row.implementation:
            raw_path, _, raw_func = ref_str.partition("::")
            path, func = raw_path.strip(), raw_func.strip()
            for fi in (analyzed[p] for p in sorted(analyzed) if _is_under(p, path)):
                here = fi.path
                if not fi.is_python or not func:
                    hit(row, here, f"implementation file changed: {here}")
                elif fi.parse_problem:
                    hit(row, here, f"{here} {fi.parse_problem}")
                elif any(function_matches(n, func) for n in fi.removed):
                    hit(row, here, f"`{func}` was removed or renamed in {here}")
                elif any(function_matches(t, func) for t in fi.touched):
                    hit(row, here, f"edit inside `{func}` in {here}")
                elif fi.module_level:
                    hit(
                        row,
                        here,
                        f"module-level edit in {here} (imports, constants, decorators or class "
                        f"bodies) may affect `{func}`",
                    )
                else:
                    hit(
                        row,
                        here,
                        f"edit elsewhere in {here} ({', '.join(sorted(fi.touched)) or '?'}); "
                        f"`{func}` itself is untouched, calls are not followed",
                        stale=not narrow,
                    )
        for test in row.covering_tests:
            kind, _, rest = test.partition(":")
            test_path = rest.partition("::")[0]
            if kind == "pytest" and test_path:
                for p in sorted(analyzed):
                    if _is_under(p, test_path):
                        hit(row, p, f"covering test file changed: {p}")
    for ri in impacts.values():
        for p in sorted(ri.files):
            fi = analyzed[p]
            ri.decision_changes += [f"added {d}" for d in fi.decisions_added]
            ri.decision_changes += [f"removed {d}" for d in fi.decisions_removed]
            ri.decision_changes += [f"changed {d}" for d in fi.decisions_changed]
        ri.decision_changes = sorted(set(ri.decision_changes))
        if not ri.decision_changes and ri.stale:
            ri.reasons.append(
                "no decision expression changed: a non-decision edit; its evidence is still stale"
            )
    return ImpactReport(
        base=revs.base,
        head=revs.head or "working tree",
        ref=ref,
        files=[analyzed[p] for p in sorted(analyzed)],
        rows=sorted(impacts.values(), key=lambda r: r.row_id),
        unmatched_files=sorted(p for p in analyzed if p not in matched),
        narrow=narrow,
    )


# ---------------------------------------------------------------------------- stale marker


def write_marker(path: Path, report: ImpactReport, now: datetime | None = None) -> None:
    now = now or datetime.now(UTC)
    existing: dict[str, Any] = {}
    if path.exists():
        try:
            existing = json.loads(path.read_text(encoding="utf-8")).get("rows", {})
        except (OSError, ValueError, AttributeError):
            existing = {}
    rows: dict[str, Any] = dict(existing)
    for r in report.rows:
        if not r.stale:
            continue
        old = rows.get(r.row_id, {"reasons": [], "evidence": []})
        rows[r.row_id] = {
            "reasons": sorted(set(old["reasons"]) | set(r.reasons)),
            "evidence": sorted(set(old["evidence"]) | set(r.evidence)),
        }
    data = {
        "schema_version": SCHEMA_VERSION,
        "schema_status": "provisional",
        "marked_at": now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ref": report.ref,
        "base": report.base,
        "head": report.head,
        "rows": rows,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def remaining_stale(marker: Path, run_record: Path) -> tuple[dict[str, Any], str]:
    """Rows still stale: ``({row: {...}}, why)``. Cleared only when a run record newer than the
    marker exists and every layer passed. A run record says the suites ran green; it does not say
    which test covered which row (coverage gate v2 will), so one green full run clears all rows."""
    if not marker.exists():
        return {}, "no stale-evidence marker"
    data = json.loads(marker.read_text(encoding="utf-8"))
    rows: dict[str, Any] = data.get("rows", {})
    if not rows:
        return {}, "marker lists no stale rows"
    if not run_record.exists():
        return rows, f"no run record at {run_record}; re-run the suites with `rr run`"
    try:
        rec = json.loads(run_record.read_text(encoding="utf-8"))
        started = str(rec["started_at"])
        statuses = [str(layer["status"]) for layer in rec["layers"]]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return rows, f"run record unreadable ({exc})"
    if started <= str(data.get("marked_at", "")):
        return rows, f"run record ({started}) is not newer than the stale marker"
    if not statuses or any(s != "passed" for s in statuses):
        return rows, "the newer run record has a layer that did not pass"
    return {}, f"cleared by the passing run record started {started}"
