"""Data model of imported review findings (schema `riskrated.findings/1`)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..errors import RiskratedError

SCHEMA = "riskrated.findings/1"
SEVERITIES = ("info", "low", "medium", "high", "critical")  # ascending
KINDS = ("confirmed", "suspected")

# gap types `rr check findings` can report (docs/how-it-handles-findings.md)
GAP_REVIEW_FINDING_WITHOUT_ROW = "review-finding-without-register-row"
GAP_FIXED_UNVERIFIED = "fixed-unverified"
GAP_OPEN_WITHOUT_EVIDENCE = "open-finding-without-known-open-evidence"
GAP_STALE_VERIFICATION = "stale-verification"
GAP_XFAIL_NOW_PASSING = "xfail-now-passing"
GAP_KINDS = (
    GAP_REVIEW_FINDING_WITHOUT_ROW,
    GAP_OPEN_WITHOUT_EVIDENCE,
    GAP_FIXED_UNVERIFIED,
    GAP_STALE_VERIFICATION,
    GAP_XFAIL_NOW_PASSING,
)

TITLE_MAX = 160
TEXT_MAX = 600


class ReportError(RiskratedError):
    """A review report (or the normalised findings file) cannot be read. Names file and line."""

    def __init__(self, path: Path | str, line: int | None, message: str) -> None:
        self.path = str(path)
        self.line = line
        where = f"{path}:{line}" if line is not None else f"{path}"
        super().__init__(f"{where}: {message}")


@dataclass(frozen=True)
class Location:
    path: str
    line: int | None = None
    end_line: int | None = None

    def text(self) -> str:
        if self.line is None:
            return self.path
        if self.end_line is not None and self.end_line != self.line:
            return f"{self.path}:{self.line}-{self.end_line}"
        return f"{self.path}:{self.line}"


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    kind: str = "confirmed"
    severity: str | None = None  # one of SEVERITIES, None when the report's cell had none
    severity_note: str = ""
    file_line: str = ""  # the report's File:line cell, as written
    locations: tuple[Location, ...] = ()
    summary: str = ""
    fix: str = ""
    source_report: str = ""
    source_line: int = 0

    def severity_rank(self) -> int:
        return SEVERITIES.index(self.severity) if self.severity in SEVERITIES else len(SEVERITIES)

    def key(self) -> tuple[str, str]:
        return (self.source_report, self.id)


@dataclass(frozen=True)
class GapTest:
    """One row of a gap list: a test the reviewer (or `rr gaps`) asks to be written."""

    test: str
    isolates: tuple[str, ...]
    setup: str = ""
    expected: str = ""
    id: str = ""  # the report's own label, e.g. T-SEC-2; may be empty
    source_report: str = ""
    source_line: int = 0


@dataclass(frozen=True)
class ReportSource:
    path: str
    sha256: str


@dataclass(frozen=True)
class FindingsData:
    sources: tuple[ReportSource, ...] = ()
    findings: tuple[Finding, ...] = ()
    gap_tests: tuple[GapTest, ...] = ()
    warnings: tuple[str, ...] = field(default=())

    def by_id(self, finding_id: str, source_report: str | None = None) -> list[Finding]:
        return [
            f for f in self.findings
            if f.id == finding_id and (source_report is None or f.source_report == source_report)
        ]


def bound(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"
