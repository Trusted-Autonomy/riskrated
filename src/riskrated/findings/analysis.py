"""Findings x register x tests: the computed view and the gap list.

Inputs are read, never changed: the imported findings, the register rows that cite them
(`finding:` key), the covering pytest tests (read statically, see `xfail.py`), and the
`rr verify-fix` records. Nothing here decides a finding is closed; it lists where the pieces
disagree, and for a verified fix prints the register line a human would change.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from ..config import Config, Layer
from ..errors import RiskratedError
from ..register import FindingRef, Register, Row
from . import pytest_run as pr
from . import verifications as vf
from .model import (
    GAP_FIXED_UNVERIFIED,
    GAP_KINDS,
    GAP_OPEN_WITHOUT_EVIDENCE,
    GAP_REVIEW_FINDING_WITHOUT_ROW,
    GAP_STALE_VERIFICATION,
    GAP_XFAIL_NOW_PASSING,
    SEVERITIES,
    Finding,
    FindingsData,
)
from .settings import FindingsSettings
from .xfail import FileMarks, XfailMark, scan_source

CLAIMED_FIXED = ("fixed-unverified", "fixed-verified")


@dataclass(frozen=True)
class Evidence:
    """What one covering pytest citation of a finding's row says about the finding."""

    entry: str
    file: str
    status: str  # strict-xfail | xfail-not-counted | partial-param-xfail | no-xfail | unreadable
    counts: bool  # accepted as "known and open" evidence
    reason: str | None = None
    note: str = ""
    probe: str | None = None  # xfailed | xpass-strict | ... when the test was run


@dataclass(frozen=True)
class Gap:
    kind: str
    finding_id: str
    title: str
    severity: str | None
    detail: str
    next_step: str
    source_report: str | None = None
    row_id: str | None = None


@dataclass(frozen=True)
class RowFinding:
    row: Row
    ref: FindingRef
    finding: Finding | None
    entries: tuple[str, ...]  # covering entries of pytest layers
    evidence: tuple[Evidence, ...]
    verification: str  # "-" (not claimed fixed) | verified | none | failed | stale
    record: vf.Verification | None
    computed_state: str
    register_edit: str = ""  # what a human should change, when the register is behind
    reason: str = ""  # why verification is not "verified"


@dataclass
class Analysis:
    findings: tuple[Finding, ...]
    rows: tuple[RowFinding, ...]
    gaps: tuple[Gap, ...]
    warnings: tuple[str, ...]
    skipped_below_threshold: tuple[str, ...] = ()
    probed: bool = False
    notes: list[str] = field(default_factory=list)

    def failing(self, settings: FindingsSettings) -> tuple[Gap, ...]:
        return tuple(g for g in self.gaps if g.kind in settings.fail_on)


class FindingsError(RiskratedError):
    """Register and reports cannot be reconciled (ambiguous or dangling reference)."""


def pytest_layer(config: Config, entry: str) -> Layer | None:
    for layer in config.layers:
        if entry.startswith(layer.prefix):
            return layer if layer.kind == "pytest" else None
    return None


def covering_entries(config: Config, row: Row) -> tuple[str, ...]:
    return tuple(e for e in row.covering_tests if pytest_layer(config, e) is not None)


def file_hash(config: Config, rel: str) -> str | None:
    path = config.root / rel
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
    except OSError:
        return None


class _Marks:
    """Parsed test modules, each read once."""

    def __init__(self) -> None:
        self._cache: dict[Path, FileMarks | str] = {}

    def get(self, path: Path) -> FileMarks | str:
        if path not in self._cache:
            try:
                self._cache[path] = scan_source(path.read_text(encoding="utf-8"))
            except FileNotFoundError:
                self._cache[path] = "test file not found"
            except (OSError, UnicodeDecodeError) as exc:
                self._cache[path] = f"test file unreadable ({exc.__class__.__name__})"
            except SyntaxError as exc:
                self._cache[path] = f"test file does not parse (line {exc.lineno})"
        return self._cache[path]


def _evidence(config: Config, marks: _Marks, entry: str) -> Evidence:
    layer = pytest_layer(config, entry)
    assert layer is not None
    ref = pr.entry_ref(config, layer, entry)
    rel = pr.entry_file(config, layer, entry)
    parts = tuple(ref.split("[", 1)[0].split("::"))
    cwd = config.layer_cwd(layer).resolve()
    absolute = (config.layer_cwd(layer) / parts[0]).resolve()
    if not absolute.is_relative_to(cwd):
        return Evidence(entry, rel, "unreadable", False, note="path leaves the layer root")
    found = marks.get(absolute)
    if isinstance(found, str):
        return Evidence(entry, rel, "unreadable", False, note=found)
    seen, effective, partial = found.lookup(parts[1:])
    xfails: list[XfailMark] = [m for m in effective]
    counting = next((m for m in xfails if m.known_open), None)
    if counting is not None:
        return Evidence(entry, rel, "strict-xfail", True, reason=counting.reason)
    if xfails:
        return Evidence(entry, rel, "xfail-not-counted", False, note=xfails[0].why_not())
    if partial:
        return Evidence(
            entry, rel, "partial-param-xfail", False,
            note="xfail only on some pytest.param(...) instances, not the whole test",
        )
    note = "" if seen else "no such test found in the file's source (defined dynamically?)"
    return Evidence(entry, rel, "no-xfail", False, note=note or "no xfail marker")


def _verification(
    config: Config, records: list[vf.Verification], row: Row, ref: FindingRef,
    finding: Finding | None, entries: tuple[str, ...],
) -> tuple[str, vf.Verification | None, str]:
    report = finding.source_report if finding else ref.source_report
    record = vf.latest(records, ref.id, report, row.id)
    if record is None:
        return "none", None, "no `rr verify-fix` record for this finding and row"
    when = f"{record.verified_at}" + (f", commit {record.git_sha[:12]}" if record.git_sha else "")
    if record.outcome != "verified":
        return "failed", record, f"the last verification attempt failed ({when})"
    recorded = {t.entry for t in record.tests}
    if recorded != set(entries):
        return "stale", record, (
            f"the row's covering pytest tests changed since verification ({when}): "
            f"recorded {sorted(recorded)}, now {sorted(entries)}"
        )
    for entry in sorted(entries):
        layer = pytest_layer(config, entry)
        assert layer is not None
        rel = pr.entry_file(config, layer, entry)
        if file_hash(config, rel) != record.test_files.get(rel):
            return "stale", record, (
                f"test file {rel} changed since verification ({when}); "
                f"the record covers an older version of it"
            )
    return "verified", record, ""


def _next_state_edit(row: Row, ref: FindingRef, reg_name: str) -> str:
    where = f"{reg_name}:{ref.state_line or ref.line}"
    if ref.state_line:
        return f"{where}: set `state: fixed-verified` (row {row.id}, finding {ref.id})"
    return f"{where}: add `state: fixed-verified` to the finding block (row {row.id}, {ref.id})"


def analyse(
    config: Config,
    register: Register,
    settings: FindingsSettings,
    data: FindingsData,
    records: list[vf.Verification],
    *,
    probe: bool,
) -> Analysis:
    reg_name = str(config.register_path)
    warnings: list[str] = list(data.warnings)
    report_labels = {s.path for s in data.sources}

    # row refs -> findings
    pairs: list[tuple[Row, FindingRef, Finding | None]] = []
    for row in register.rows:
        for ref in row.findings:
            candidates = data.by_id(ref.id, ref.source_report)
            if len(candidates) > 1:
                raise FindingsError(
                    f"{reg_name}:{ref.line}: row {row.id} cites finding {ref.id!r}, which "
                    f"exists in {len(candidates)} reports "
                    f"({', '.join(sorted(c.source_report for c in candidates))}); add "
                    f"`source_report:` to the finding block to say which"
                )
            finding = candidates[0] if candidates else None
            if finding is None and data.findings:
                where = (
                    f"in report {ref.source_report!r}" if ref.source_report else "in any report"
                )
                warnings.append(
                    f"{reg_name}:{ref.line}: row {row.id} cites finding {ref.id!r}, which "
                    f"is not defined {where} of [findings] reports; check the id"
                )
            if ref.source_report and report_labels and ref.source_report not in report_labels:
                warnings.append(
                    f"{reg_name}:{ref.line}: row {row.id} names source_report "
                    f"{ref.source_report!r}, which is not among the imported reports "
                    f"({', '.join(sorted(report_labels))})"
                )
            pairs.append((row, ref, finding))

    marks = _Marks()
    built: list[RowFinding] = []
    for row, ref, finding in pairs:
        entries = covering_entries(config, row)
        evidence = tuple(_evidence(config, marks, e) for e in entries)
        status, record, reason = (
            _verification(config, records, row, ref, finding, entries)
            if ref.state in CLAIMED_FIXED else ("-", None, "")
        )
        computed = ref.state
        edit = ""
        if ref.state in CLAIMED_FIXED:
            computed = "fixed-verified" if status == "verified" else "fixed-unverified"
            if status == "verified" and ref.state != "fixed-verified":
                edit = _next_state_edit(row, ref, reg_name)
        built.append(RowFinding(
            row, ref, finding, entries, evidence, status, record, computed, edit, reason
        ))

    # probe the known-open tests once per layer
    probed = False
    if probe and settings.known_open == "strict-xfail":
        wanted: dict[str, list[str]] = {}
        for rf in built:
            if rf.ref.state != "open":
                continue
            for ev in rf.evidence:
                if ev.counts:
                    layer = pytest_layer(config, ev.entry)
                    assert layer is not None
                    ref_text = pr.entry_ref(config, layer, ev.entry)
                    bucket = wanted.setdefault(layer.name, [])
                    if ref_text not in bucket:
                        bucket.append(ref_text)
        runs: dict[str, pr.PytestRun] = {}
        for layer in config.layers:
            if layer.name in wanted:
                runs[layer.name] = pr.run_refs(config, layer, wanted[layer.name])
                probed = True
        updated: list[RowFinding] = []
        for rf in built:
            new_evidence: list[Evidence] = []
            for ev in rf.evidence:
                layer = pytest_layer(config, ev.entry)
                if (
                    ev.counts and layer is not None and layer.name in runs
                    and rf.ref.state == "open"
                ):
                    status_, detail, _n = pr.outcome_for(
                        pr.entry_ref(config, layer, ev.entry), runs[layer.name].nodes
                    )
                    ev = Evidence(ev.entry, ev.file, ev.status, ev.counts, ev.reason,
                                  detail if status_ == pr.NOT_RUN else "", status_)
                new_evidence.append(ev)
            updated.append(RowFinding(
                rf.row, rf.ref, rf.finding, rf.entries, tuple(new_evidence), rf.verification,
                rf.record, rf.computed_state, rf.register_edit, rf.reason,
            ))
        built = updated

    gaps: list[tuple[tuple[int, int, int], Gap]] = []
    order = {f.key(): i for i, f in enumerate(data.findings)}
    kind_pos = {k: i for i, k in enumerate(GAP_KINDS)}
    min_rank = SEVERITIES.index(settings.min_severity)
    cited = {(rf.finding.key()) for rf in built if rf.finding is not None}
    skipped: list[str] = []

    for finding in data.findings:
        if finding.key() in cited:
            continue
        needs = (finding.severity is None or SEVERITIES.index(finding.severity) >= min_rank) and (
            finding.kind == "confirmed" or settings.include_suspected
        )
        if not needs:
            skipped.append(f"{finding.id} ({finding.severity or 'no severity'}, {finding.kind})")
            continue
        gaps.append(((order[finding.key()], kind_pos[GAP_REVIEW_FINDING_WITHOUT_ROW], 0), Gap(
            GAP_REVIEW_FINDING_WITHOUT_ROW, finding.id, finding.title, finding.severity,
            f"no register row cites finding {finding.id} (report {finding.source_report}"
            f":{finding.source_line})",
            f"add a register row with `finding: {{id: {finding.id}, "
            f"source_report: {finding.source_report}}}` and a covering test "
            f"(a strict-xfail test while the finding is open)",
            finding.source_report, None,
        )))

    for rf in built:
        f = rf.finding
        pos = order.get(f.key(), len(order)) if f else len(order)
        title = f.title if f else ""
        sev = f.severity if f else None
        report = f.source_report if f else rf.ref.source_report

        def add(kind: str, detail: str, next_step: str, rf: RowFinding = rf, pos: int = pos,
                title: str = title, sev: str | None = sev, report: str | None = report) -> None:
            gaps.append(((pos, kind_pos[kind], rf.row.line), Gap(
                kind, rf.ref.id, title, sev, detail, next_step, report, rf.row.id,
            )))

        if rf.ref.state == "open" and settings.known_open != "off":
            if settings.known_open == "any-test":
                if not rf.entries:
                    add(GAP_OPEN_WITHOUT_EVIDENCE,
                        f"row {rf.row.id} says {rf.ref.id} is open but cites no pytest test",
                        "cite the test that shows the finding in covering_tests")
            elif not any(e.counts for e in rf.evidence):
                why = (
                    "; ".join(f"{e.entry}: {e.note or e.status}" for e in rf.evidence)
                    or "the row cites no pytest test"
                )
                add(GAP_OPEN_WITHOUT_EVIDENCE,
                    f"row {rf.row.id} says {rf.ref.id} is open, but no covering test is a "
                    f"strict xfail ({why})",
                    f"write the test with `@pytest.mark.xfail(strict=True, "
                    f"reason=\"{rf.ref.id}: ...\")` and cite it in covering_tests, or set the "
                    f"state to accepted-risk / false-positive")
            for e in rf.evidence:
                if e.probe == pr.XPASS_STRICT:
                    add(GAP_XFAIL_NOW_PASSING,
                        f"{e.entry} is marked strict xfail but now PASSES (XPASS): the fix "
                        f"seems to have landed",
                        f"xfail-now-passing: remove the marker and run rr verify-fix {rf.ref.id}")
        elif rf.ref.state in CLAIMED_FIXED:
            reason = rf.reason
            still_open = [e.entry for e in rf.evidence if e.counts]
            if not rf.entries:
                add(GAP_FIXED_UNVERIFIED,
                    f"row {rf.row.id} says {rf.ref.id} is fixed but cites no pytest test, so "
                    f"nothing can be verified",
                    "cite the test that demonstrates the fix in covering_tests")
            elif rf.verification == "stale":
                add(GAP_STALE_VERIFICATION, reason, f"rerun rr verify-fix {rf.ref.id}")
            elif rf.verification in ("none", "failed"):
                add(GAP_FIXED_UNVERIFIED, reason, f"run rr verify-fix {rf.ref.id}")
            elif still_open:
                add(GAP_FIXED_UNVERIFIED,
                    f"{still_open[0]} still carries a strict xfail marker although the "
                    f"record says verified",
                    f"remove the marker and rerun rr verify-fix {rf.ref.id}")

    gaps.sort(key=lambda item: item[0])
    return Analysis(
        findings=data.findings,
        rows=tuple(built),
        gaps=tuple(g for _, g in gaps),
        warnings=tuple(warnings),
        skipped_below_threshold=tuple(skipped),
        probed=probed,
    )
