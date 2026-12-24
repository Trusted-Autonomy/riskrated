"""The project's scan records, judged once per plan: the input of the `scan_evidence` collector.

The judging is `riskrated.scans.check.assess_record`, the same function `rr check scans` uses
(expiry, stale subject, tool and database version, incomplete scan, findings above the
baseline). This module only groups the results by scan kind. It reads the records, the baseline
and git state; it runs no scanner and says nothing about whether a scan was a good one.
"""

from __future__ import annotations

from dataclasses import dataclass

from riskrated.scans.baseline import load_baseline
from riskrated.scans.check import RecordAssessment, assess_record
from riskrated.scans.model import ScanError, ScanRecord, load_records
from riskrated.scans.subject import current_subject
from riskrated.standards.yamlio import canonical_json

from .facts import ProjectFacts, sha256_bytes

# gap code of `rr check scans` -> the short reason the plan shows
REASONS = {
    "scan-expired": "expired",
    "scan-stale-subject": "stale-subject",
    "scan-db-unversioned": "unversioned",
    "scan-incomplete": "incomplete",
    "scan-findings-above-baseline": "findings-above-baseline",
}
KIND_MISMATCH = "kind-mismatch"


@dataclass(frozen=True)
class ScanJudged:
    record: ScanRecord
    kind: str  # the kind the project counts it under (a declared kind wins over the record's)
    reasons: tuple[str, ...]  # short reasons it does not count; empty: it counts
    detail: tuple[str, ...]  # the full `rr check scans` gap texts, for the suggestion
    assessment: RecordAssessment

    @property
    def counts(self) -> bool:
        return not self.reasons


@dataclass(frozen=True)
class ScanView:
    directory: str
    judged: tuple[ScanJudged, ...]
    problem: str | None  # why there is nothing to judge: `[scans]` is off, or a record is bad
    unreadable: bool = False  # True: the records exist but could not be read (not "no table")

    def of_kind(self, kind: str) -> tuple[ScanJudged, ...]:
        return tuple(j for j in self.judged if j.kind == kind)


def scan_view(facts: ProjectFacts) -> ScanView:
    cached = facts.scan_cache.get("view")
    if isinstance(cached, ScanView):
        return cached
    view = _build(facts)
    facts.scan_cache["view"] = view
    return view


def _build(facts: ProjectFacts) -> ScanView:
    config = facts.config
    settings = config.scans
    if settings is None:
        return ScanView("", (), "no [scans] table in riskrated.toml, so scan records are not read")
    try:
        records = load_records(config.resolve(settings.dir))
        baseline = load_baseline(config.resolve(settings.baseline))
    except ScanError as exc:
        return ScanView(settings.dir, (), f"the scan records could not be read: {exc}", True)
    probe = current_subject(config)
    judged: list[ScanJudged] = []
    for name in sorted(records):
        record = records[name]
        decl = settings.decl(name)
        kind = decl.kind if decl is not None else record.kind
        assessed = assess_record(config, settings, record, baseline, facts.as_of, probe)
        reasons = [REASONS[g.code] for g in assessed.gaps]
        detail = [g.message for g in assessed.gaps]
        if kind != record.kind:
            reasons.insert(0, KIND_MISMATCH)
            detail.insert(
                0, f"declared as kind {kind!r} but the record says {record.kind!r}; re-record it "
                   f"with --kind {kind} or fix [[scans.scan]]"
            )
        judged.append(ScanJudged(record, kind, tuple(reasons), tuple(detail), assessed))
    return ScanView(settings.dir, tuple(judged), None)


def scan_records_fingerprint(facts: ProjectFacts) -> str | None:
    """A hash of what the scan records said and how each was judged (None: no record at all),
    so `rr plan check` reports a changed or expired record as stale, not as a forged plan."""
    view = scan_view(facts)
    if not view.judged:
        return None
    payload = canonical_json([
        [j.record.name, j.kind, j.record.report_sha256, j.record.ran_at, j.record.expires,
         list(j.reasons)]
        for j in view.judged
    ])
    return sha256_bytes(payload.encode("utf-8"))
