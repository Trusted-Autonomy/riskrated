"""The scan-evidence gaps (`rr scans check`, `rr check scans`, and the `rr report` section).

For every scan the project expects (cited as `scan:<name>` by a register row, or declared in
`[[scans.scan]]`) the check looks at the record under `[scans].dir` and reports:

- `scan-missing`      no record
- `scan-expired`      past its expiry (the record's own `expires`, capped by `max_age_days`)
- `scan-stale-subject`  scanned code changed since the recorded commit (severity: `stale_subject`)
- `scan-db-unversioned` the tool version or the advisory/rule database version is not recorded
- `scan-incomplete`   the tool said it could not scan some inputs
- `scan-record-mismatch` the record's kind differs from the declared kind
- `scan-findings-above-baseline` findings at or above `fail_on_severity` that no accepted
  baseline entry covers

The check is a function of the files on disk, the register, the git state and `as_of`; it does
not run any scanner, and it says nothing about whether the scan was a good one.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, timedelta

from ..config import Config
from ..register import Row
from .baseline import Baseline, load_baseline
from .model import SEVERITY_RANK, UNKNOWN, ScanRecord, load_records
from .settings import SCAN_PREFIX, ScansSettings, valid_scan_name
from .subject import Subject, changed_files, current_subject, relevant_changes

MAX_LISTED = 5


@dataclass(frozen=True)
class Gap:
    code: str
    scan: str
    message: str
    level: str = "gap"  # "gap" fails the gate; "warning" is reported only

    def render(self) -> str:
        tag = "" if self.level == "gap" else " (warning)"
        return f"{self.code}{tag}: {self.scan}: {self.message}"


@dataclass(frozen=True)
class ScanStatus:
    name: str
    record: ScanRecord | None
    expected: bool
    cited_by: tuple[str, ...]
    expires_effective: date | None
    age_days: int | None
    days_to_expiry: int | None
    state: str  # "ok" | "MISSING" | "EXPIRED" | "STALE" | "UNVERSIONED" | "FINDINGS" | ...
    findings_above: int = 0  # unbaselined findings at or above the scan's threshold


@dataclass(frozen=True)
class ScanCheck:
    as_of: date
    gaps: tuple[Gap, ...]
    statuses: tuple[ScanStatus, ...]
    baseline_expired: tuple[str, ...] = ()

    @property
    def failing(self) -> tuple[Gap, ...]:
        return tuple(g for g in self.gaps if g.level == "gap")

    @property
    def passed(self) -> bool:
        return not self.failing

    @property
    def not_expected(self) -> tuple[ScanStatus, ...]:
        """Recorded scans that no register row cites and `[[scans.scan]]` does not declare: the
        gate does not look at them."""
        return tuple(s for s in self.statuses if not s.expected)


def citations(rows: Iterable[Row]) -> dict[str, list[str]]:
    """`scan:<name>` citations by name -> ids of the rows citing them (register order)."""
    cited: dict[str, list[str]] = {}
    for row in rows:
        for entry in row.covering_tests:
            if entry.startswith(SCAN_PREFIX):
                ids = cited.setdefault(entry[len(SCAN_PREFIX):], [])
                if row.id not in ids:
                    ids.append(row.id)
    return cited


def effective_expiry(record: ScanRecord, settings: ScansSettings) -> date:
    """The record's `expires`, never later than `ran_at + max_age_days`."""
    ceiling = record.ran_on + timedelta(days=settings.max_age_for(record.name))
    return min(record.expires_on, ceiling)


def _names(ids: Iterable[str]) -> str:
    listed = sorted(ids)
    text = ", ".join(listed[:MAX_LISTED])
    return text + (f" and {len(listed) - MAX_LISTED} more" if len(listed) > MAX_LISTED else "")


def _record_hint(name: str, settings: ScansSettings) -> str:
    decl = settings.decl(name)
    parts = [f"--name {name}"]
    parts.append(f"--kind {decl.kind}" if decl else "--kind <kind>")
    parts.append(f"--tool {decl.tool}" if decl and decl.tool else "--tool <tool>")
    parts.append(f"--report {decl.report}" if decl and decl.report else "--report <file>")
    return "`rr scans record " + " ".join(parts) + "`"


def _stale_gap(
    config: Config, record: ScanRecord, settings: ScansSettings, subject: Subject
) -> Gap | None:
    mode = settings.stale_mode_for(record.name)
    if mode == "off":
        return None
    level = "gap" if mode == "gap" else "warning"
    name = record.name
    if not record.subject_sha:
        return Gap("scan-stale-subject", name,
                   "the record carries no subject commit (it was made outside a git checkout), "
                   "so it cannot be tied to this code; re-record from a checkout", level)
    if not subject.git_sha:
        return Gap("scan-stale-subject", name,
                   "this directory is not a git checkout, so the record's subject commit "
                   f"{record.subject_sha[:12]} cannot be compared with the code", level)
    short = record.subject_sha[:12]
    if record.subject_sha == subject.git_sha:
        changed_tree = (
            record.subject_tree and subject.tree_sha256
            and record.subject_tree != subject.tree_sha256
        )
        if changed_tree:
            return Gap("scan-stale-subject", name,
                       f"scanned at {short}, but files were modified, added or deleted in the "
                       f"working tree since; re-run the scan and `rr scans record`", level)
        return None
    changed = changed_files(config.root, record.subject_sha)
    if changed is None:
        return Gap("scan-stale-subject", name,
                   f"recorded at commit {short}, which this checkout cannot compare with HEAD "
                   f"{subject.git_sha[:12]} (unknown commit or shallow clone); fetch full "
                   f"history or re-record", level)
    relevant = relevant_changes(config, changed, settings.paths_for(name))
    if not relevant:
        return None
    return Gap("scan-stale-subject", name,
               f"recorded at commit {short}, HEAD is {subject.git_sha[:12]}: {len(relevant)} "
               f"file(s) changed since ({_names(relevant)}); re-run the scan and "
               f"`rr scans record`", level)


def _unversioned(record: ScanRecord) -> list[str]:
    missing = []
    if not record.tool_version:
        missing.append("tool version")
    if not record.db_version:
        missing.append("advisory/rule database version")
    return missing


def above_threshold(severity: str, threshold: str) -> bool:
    if severity == UNKNOWN:
        return True  # cannot be shown to be below the threshold
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold]


@dataclass(frozen=True)
class RecordAssessment:
    """What is wrong with one record, whoever asks (`rr check scans`, `rr plan recommend`)."""

    gaps: tuple[Gap, ...]
    state: str  # "ok" | "EXPIRED" | "STALE" | "UNVERSIONED" | "INCOMPLETE" | "FINDINGS"
    expires: date
    age_days: int
    days_to_expiry: int
    findings_above: int = 0


def assess_record(
    config: Config,
    settings: ScansSettings,
    record: ScanRecord,
    baseline: Baseline,
    as_of: date,
    subject: Subject,
) -> RecordAssessment:
    """The gaps of one record as of `as_of`: expiry, stale subject, missing tool or database
    version, incomplete scan, findings at or above the threshold that no baseline entry covers.
    The one place these rules live; the kind and declaration checks stay with the caller."""
    name = record.name
    gaps: list[Gap] = []
    state = "ok"
    expires = effective_expiry(record, settings)
    age = (as_of - record.ran_on).days
    to_expiry = (expires - as_of).days
    if to_expiry < 0:
        capped = expires < record.expires_on
        why = (f"ran {record.ran_on}; max_age_days {settings.max_age_for(name)} caps the "
               f"expiry at {expires}" if capped
               else f"ran {record.ran_on}; the record's expiry was {expires}")
        gaps.append(Gap(
            "scan-expired", name,
            f"expired {-to_expiry} day(s) ago ({why}); re-run the scan and "
            f"{_record_hint(name, settings)}",
        ))
        state = "EXPIRED"
    stale = _stale_gap(config, record, settings, subject)
    if stale is not None:
        gaps.append(stale)
        if state == "ok":
            state = "STALE"
    missing = _unversioned(record)
    if missing:
        gaps.append(Gap(
            "scan-db-unversioned", name,
            f"the record has no {' and no '.join(missing)}; re-record with "
            f"--tool-version / --db-version (a record that cannot say which tool and "
            f"advisory data it used cannot be reproduced)",
        ))
        if state == "ok":
            state = "UNVERSIONED"
    if record.errors:
        gaps.append(Gap(
            "scan-incomplete", name,
            f"the tool reported {record.errors} error(s) (inputs it could not scan); fix "
            f"the scan and re-record",
        ))
        if state == "ok":
            state = "INCOMPLETE"
    threshold = settings.threshold_for(name)
    accepted = baseline.active_ids(name, as_of)
    new = [f for f in record.findings
           if f.id not in accepted and above_threshold(f.severity, threshold)]
    if new:
        listed = "; ".join(f"{f.id} [{f.severity}]" for f in new[:MAX_LISTED])
        more = f" and {len(new) - MAX_LISTED} more" if len(new) > MAX_LISTED else ""
        gaps.append(Gap(
            "scan-findings-above-baseline", name,
            f"{len(new)} finding(s) at or above {threshold!r} are not in the baseline "
            f"({settings.baseline}): {listed}{more}; fix them, or accept them with "
            f"`rr scans baseline --name {name} --reason TEXT --accepted-by NAME`",
        ))
        if state == "ok":
            state = "FINDINGS"
    return RecordAssessment(tuple(gaps), state, expires, age, to_expiry, len(new))


def evaluate(
    config: Config,
    rows: Iterable[Row],
    *,
    as_of: date,
    subject: Subject | None = None,
) -> ScanCheck:
    """All scan gaps for the project as of `as_of` (inject the date for deterministic runs)."""
    settings = config.scans
    if settings is None:
        raise ValueError("evaluate() needs [scans] to be configured")
    records = load_records(config.resolve(settings.dir))
    baseline = load_baseline(config.resolve(settings.baseline))
    cited = citations(rows)
    probe = subject if subject is not None else current_subject(config)
    expected = sorted(set(cited) | {d.name for d in settings.scans})

    gaps: list[Gap] = []
    statuses: list[ScanStatus] = []
    directory = settings.dir
    for name in expected:
        by = tuple(cited.get(name, ()))
        where = (f"cited by {_names(by)}" if by else "declared in [[scans.scan]]")
        record = records.get(name)
        if not valid_scan_name(name):
            gaps.append(Gap("scan-missing", name,
                            f"{SCAN_PREFIX}{name!r} is not a valid scan name (letters, digits, "
                            f"'.', '_', '-'); fix the citation ({where})"))
            statuses.append(ScanStatus(name, None, True, by, None, None, None, "MISSING"))
            continue
        if record is None:
            gaps.append(Gap(
                "scan-missing", name,
                f"{where}, but there is no scan record {directory}/{name}.json; "
                f"run the scanner, then {_record_hint(name, settings)}",
            ))
            statuses.append(ScanStatus(name, None, True, by, None, None, None, "MISSING"))
            continue
        decl = settings.decl(name)
        mismatch: Gap | None = None
        if decl is not None and decl.kind != record.kind:
            mismatch = Gap("scan-record-mismatch", name,
                           f"declared as kind {decl.kind!r} but the record says {record.kind!r}; "
                           f"re-record it with --kind {decl.kind} or fix [[scans.scan]]")
            gaps.append(mismatch)
        assessed = assess_record(config, settings, record, baseline, as_of, probe)
        gaps.extend(assessed.gaps)
        state = "MISMATCH" if mismatch else assessed.state
        expires, age, to_expiry = assessed.expires, assessed.age_days, assessed.days_to_expiry
        statuses.append(ScanStatus(name, record, True, by, expires, age, to_expiry, state,
                                   assessed.findings_above))

    listed_names = {s.name for s in statuses}
    for name, record in records.items():
        if name in listed_names:
            continue
        expires = effective_expiry(record, settings)
        accepted = baseline.active_ids(name, as_of)
        threshold = settings.threshold_for(name)
        unbaselined = sum(1 for f in record.findings
                          if f.id not in accepted and above_threshold(f.severity, threshold))
        statuses.append(ScanStatus(
            name, record, False, (), expires, (as_of - record.ran_on).days,
            (expires - as_of).days, "uncited", unbaselined,
        ))
    statuses.sort(key=lambda s: s.name)
    return ScanCheck(
        as_of=as_of,
        gaps=tuple(gaps),
        statuses=tuple(statuses),
        baseline_expired=tuple(
            f"{a.scan}: {a.id} (expired {a.expires})" for a in baseline.expired(as_of)
        ),
    )


def render_check(result: ScanCheck, settings: ScansSettings) -> str:
    """The text of `rr scans check` / `rr check scans` (without the final newline)."""
    expected = [s for s in result.statuses if s.expected]
    header = (
        f"Scan evidence check (as of {result.as_of}): {len(expected)} expected scan(s)"
    )
    failing = result.failing
    if result.passed:
        lines = [f"{header}: PASS -- every expected scan has a current, versioned record and no "
                 f"new findings above the baseline."]
    else:
        lines = [f"{header}: FAIL -- {len(failing)} gap(s)"]
    for gap in result.gaps:
        lines.append(f"  - {gap.render()}")
    for item in result.baseline_expired:
        lines.append(f"  - note: accepted baseline entry has expired: {item}")
    lines.extend(f"  - {text}" for text in unexpected_lines(result))
    lines.append(
        "  (this checks that scans were recorded, are current and have no new findings; it does "
        "not judge the scanner, its configuration, or whether the findings were triaged well)"
    )
    return "\n".join(lines)


def unexpected_lines(result: ScanCheck) -> list[str]:
    """One line saying which recorded scans are not gated, or none when all are expected."""
    loose = result.not_expected
    if not loose:
        return []
    names = ", ".join(f"{s.name} ({s.findings_above} finding(s) above threshold)" for s in loose)
    cite = ", ".join(f"scan:{s.name}" for s in loose)
    return [
        f"note: {len(loose)} recorded scan(s) not cited or declared (not gated): {names}; "
        f"cite {cite} in a register row or declare [[scans.scan]]"
    ]


def check_json(result: ScanCheck) -> dict[str, object]:
    """The result of `rr scans check --json`: gaps, per-scan state, and recorded scans that no
    row cites and no `[[scans.scan]]` declares (those are not gated)."""
    return {
        "as_of": result.as_of.isoformat(),
        "passed": result.passed,
        "gaps": [{"code": g.code, "scan": g.scan, "level": g.level, "message": g.message}
                 for g in result.gaps],
        "scans": [{"name": s.name, "expected": s.expected, "state": s.state,
                   "cited_by": list(s.cited_by), "findings_above_threshold": s.findings_above}
                  for s in result.statuses],
        "recorded_not_expected": [
            {"name": s.name, "findings_above_threshold": s.findings_above}
            for s in result.not_expected
        ],
        "baseline_expired": list(result.baseline_expired),
    }


def render_table(result: ScanCheck) -> str:
    """The `rr scans list` table."""
    header = ("scan", "kind", "tool", "version", "database", "ran", "age", "expires", "left",
              "findings", "status")
    rows: list[tuple[str, ...]] = [header]
    for s in result.statuses:
        rec = s.record
        if rec is None:
            rows.append((s.name, "-", "-", "-", "-", "-", "-", "-", "-", "-", s.state))
            continue
        left = "-" if s.days_to_expiry is None else f"{s.days_to_expiry}d"
        rows.append((
            s.name, rec.kind, rec.tool_name, rec.tool_version or "?", rec.db_version or "?",
            str(rec.ran_on), f"{s.age_days}d", str(s.expires_effective), left,
            str(len(rec.findings)), s.state,
        ))
    widths = [max(len(r[i]) for r in rows) for i in range(len(header))]
    return "\n".join("  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip()
                     for r in rows)
