"""The scan record: what `rr scans record` writes and every scan check reads.

One JSON file per scan, `<[scans].dir>/<name>.json`, deterministic (sorted keys, no "recorded
at" timestamp: `ran_at` comes from the report, the `--ran-at` flag or the report file's mtime).
Schema `rr-scan-record` version 1 (provisional). Records are strict: an unknown key, a wrong
type or a bad date is an error naming the file (exit 2), not something to guess around.

A record says what a tool printed and when; it does not say the tool was run correctly, that
its rules were any good, or that the report was not edited before it was recorded. The report's
SHA-256 is kept so a reviewer can compare the file they are given with the one that was imported.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from ..errors import RiskratedError
from .settings import KINDS, valid_scan_name

RECORD_SCHEMA = "rr-scan-record"
RECORD_SCHEMA_VERSION = 1
UNKNOWN = "unknown"
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
RAN_AT_SOURCES = ("report", "flag", "file-mtime")
MAX_RECORD_BYTES = 64 * 1024 * 1024
MAX_FINDINGS = 50_000

_SHA_RE = re.compile(r"[0-9a-f]{64}\Z")


class ScanError(RiskratedError):
    """A scan report, record or baseline could not be read. Maps to exit code 2."""


def show(value: object, limit: int = 80) -> str:
    """repr() of a value from a file, bounded so an error message cannot balloon."""
    text = repr(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def parse_timestamp(value: object, where: str) -> datetime:
    """An ISO-8601 timestamp as an aware UTC datetime (a naive one is read as UTC)."""
    if not isinstance(value, str) or not value.strip():
        raise ScanError(f"{where} must be an ISO-8601 timestamp string, got {show(value)}")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ScanError(
            f"{where} is not an ISO-8601 timestamp: {show(value)} (e.g. 2026-11-10T09:00:00Z)"
        ) from exc
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def format_timestamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_date(value: object, where: str) -> date:
    if not isinstance(value, str):
        raise ScanError(f"{where} must be a YYYY-MM-DD date string, got {show(value)}")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ScanError(f"{where} is not a YYYY-MM-DD date: {show(value)}") from exc


@dataclass(frozen=True)
class Finding:
    """One finding. `id`, `severity` and `title` are the original three keys. `rule`, `path` and
    `tags` are optional and written only when set (a record without them is byte-identical to one
    made before they existed, and loads the same): the rule that fired, the project-relative
    file, and the CWE ids the tool attached (`CWE-89`). `rr scans propose` reads them."""

    id: str
    severity: str
    title: str = ""
    rule: str | None = None
    path: str | None = None
    tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"id": self.id, "severity": self.severity, "title": self.title}
        if self.rule:
            out["rule"] = self.rule
        if self.path:
            out["path"] = self.path
        if self.tags:
            out["tags"] = list(self.tags)
        return out


@dataclass(frozen=True)
class ScanRecord:
    name: str
    kind: str
    tool_name: str
    tool_version: str | None
    tool_config: dict[str, str] | None
    db_name: str | None
    db_version: str | None
    db_inferred: bool
    ran_at: str
    ran_at_source: str
    expires: str
    subject_sha: str | None
    subject_tree: str | None
    subject_dirty: bool
    report_path: str
    report_sha256: str
    report_format: str
    ignored: int
    baselined: int
    errors: int
    findings: tuple[Finding, ...]
    inputs: dict[str, str] = field(default_factory=dict)

    @property
    def ran_at_dt(self) -> datetime:
        return parse_timestamp(self.ran_at, "ran_at")

    @property
    def ran_on(self) -> date:
        return self.ran_at_dt.date()

    @property
    def expires_on(self) -> date:
        return date.fromisoformat(self.expires)

    def by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": RECORD_SCHEMA,
            "schema_version": RECORD_SCHEMA_VERSION,
            "name": self.name,
            "kind": self.kind,
            "tool": {
                "name": self.tool_name,
                "version": self.tool_version,
                "config": self.tool_config,
            },
            "database": {
                "name": self.db_name,
                "version": self.db_version,
                "inferred": self.db_inferred,
            },
            "ran_at": self.ran_at,
            "ran_at_source": self.ran_at_source,
            "expires": self.expires,
            "subject": {
                "git_sha": self.subject_sha,
                "tree_sha256": self.subject_tree,
                "dirty": self.subject_dirty,
            },
            "report": {
                "path": self.report_path,
                "sha256": self.report_sha256,
                "format": self.report_format,
            },
            "inputs": dict(sorted(self.inputs.items())),
            "summary": {
                "findings": len(self.findings),
                "by_severity": self.by_severity(),
                "baselined": self.baselined,
                "ignored": self.ignored,
                "errors": self.errors,
            },
            "findings": [f.to_dict() for f in self.findings],
        }


def render_record(record: ScanRecord) -> str:
    return json.dumps(record.to_dict(), indent=2, sort_keys=True) + "\n"


def record_file(directory: Path, name: str) -> Path:
    return directory / f"{name}.json"


# ------------------------------------------------------------------------------------------
# strict reader


def _obj(value: object, where: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ScanError(f"{where} must be an object, got {type(value).__name__}")
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise ScanError(f"{where} has unknown key(s): {', '.join(unknown)}")
    return value


def _opt_str(value: object, where: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ScanError(f"{where} must be a non-empty string or null, got {show(value)}")
    return value


def _count(value: object, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ScanError(f"{where} must be a non-negative integer, got {show(value)}")
    return value


def parse_record(path: Path, raw: bytes) -> ScanRecord:
    """Parse and validate one record file. Every error names the file."""
    label = str(path)
    if len(raw) > MAX_RECORD_BYTES:
        raise ScanError(f"{label}: larger than {MAX_RECORD_BYTES} bytes")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ScanError(f"{label}: not valid JSON: {exc}") from exc

    def fail(message: str) -> ScanError:
        return ScanError(f"{label}: {message}")

    try:
        return _parse_record_data(data, path)
    except ScanError as exc:
        if str(exc).startswith(label):
            raise
        raise fail(str(exc)) from exc


def _parse_record_data(data: object, path: Path) -> ScanRecord:
    top = _obj(
        data, "record",
        {"schema", "schema_version", "name", "kind", "tool", "database", "ran_at",
         "ran_at_source", "expires", "subject", "report", "inputs", "summary", "findings"},
    )
    if top.get("schema") != RECORD_SCHEMA:
        raise ScanError(f"`schema` must be {RECORD_SCHEMA!r}, got {show(top.get('schema'))}")
    version = top.get("schema_version")
    if isinstance(version, bool) or version != RECORD_SCHEMA_VERSION:
        raise ScanError(f"`schema_version` must be {RECORD_SCHEMA_VERSION}, got {show(version)}")
    for key in ("name", "kind", "tool", "database", "ran_at", "expires", "subject", "report",
                "summary", "findings"):
        if key not in top:
            raise ScanError(f"missing `{key}`")
    name = top["name"]
    if not isinstance(name, str) or not valid_scan_name(name):
        raise ScanError(f"`name` is not a valid scan name: {show(name)}")
    if name != path.stem:
        raise ScanError(f"`name` is {name!r} but the file is called {path.name!r}")
    kind = top["kind"]
    if kind not in KINDS:
        raise ScanError(f"`kind` must be one of {', '.join(KINDS)}, got {show(kind)}")
    tool = _obj(top["tool"], "`tool`", {"name", "version", "config"})
    tool_name = _opt_str(tool.get("name"), "`tool.name`")
    if tool_name is None:
        raise ScanError("`tool.name` is required")
    config = tool.get("config")
    if config is not None:
        cfg = _obj(config, "`tool.config`", {"path", "sha256"})
        config = {k: str(v) for k, v in cfg.items()}
    db = _obj(top["database"], "`database`", {"name", "version", "inferred"})
    inferred = db.get("inferred", False)
    if not isinstance(inferred, bool):
        raise ScanError("`database.inferred` must be true or false")
    ran_at = top["ran_at"]
    parse_timestamp(ran_at, "`ran_at`")
    source = top.get("ran_at_source", "report")
    if source not in RAN_AT_SOURCES:
        raise ScanError(f"`ran_at_source` must be one of {', '.join(RAN_AT_SOURCES)}")
    expires = top["expires"]
    parse_date(expires, "`expires`")
    subject = _obj(top["subject"], "`subject`", {"git_sha", "tree_sha256", "dirty"})
    dirty = subject.get("dirty", False)
    if not isinstance(dirty, bool):
        raise ScanError("`subject.dirty` must be true or false")
    report = _obj(top["report"], "`report`", {"path", "sha256", "format"})
    sha = report.get("sha256")
    if not isinstance(sha, str) or not _SHA_RE.match(sha):
        raise ScanError(f"`report.sha256` must be 64 lowercase hex characters, got {show(sha)}")
    report_path = _opt_str(report.get("path"), "`report.path`")
    report_format = _opt_str(report.get("format"), "`report.format`")
    if report_path is None or report_format is None:
        raise ScanError("`report.path` and `report.format` are required")
    inputs_raw = top.get("inputs", {})
    allowed = set(inputs_raw) if isinstance(inputs_raw, dict) else set()
    inputs = _obj(inputs_raw, "`inputs`", allowed)
    if not all(isinstance(v, str) for v in inputs.values()):
        raise ScanError("`inputs` values must be strings")
    summary = _obj(
        top["summary"], "`summary`", {"findings", "by_severity", "baselined", "ignored", "errors"}
    )
    raw_findings = top["findings"]
    if not isinstance(raw_findings, list):
        raise ScanError("`findings` must be a list")
    if len(raw_findings) > MAX_FINDINGS:
        raise ScanError(f"`findings` lists more than {MAX_FINDINGS} entries")
    findings: list[Finding] = []
    seen: set[str] = set()
    for i, item in enumerate(raw_findings):
        entry = _obj(item, f"`findings[{i}]`", {"id", "severity", "title", "rule", "path", "tags"})
        fid = entry.get("id")
        sev = entry.get("severity")
        if not isinstance(fid, str) or not fid:
            raise ScanError(f"`findings[{i}].id` must be a non-empty string")
        if fid in seen:
            raise ScanError(f"`findings[{i}].id` {show(fid)} is listed twice")
        seen.add(fid)
        if sev != UNKNOWN and sev not in SEVERITY_RANK:
            raise ScanError(f"`findings[{i}].severity` must be one of "
                            f"{', '.join([*SEVERITY_RANK, UNKNOWN])}, got {show(sev)}")
        title = entry.get("title", "")
        if not isinstance(title, str):
            raise ScanError(f"`findings[{i}].title` must be a string")
        tags = entry.get("tags", [])
        if not isinstance(tags, list) or not all(isinstance(t, str) and t for t in tags):
            raise ScanError(f"`findings[{i}].tags` must be a list of non-empty strings")
        findings.append(Finding(
            fid, str(sev), title,
            rule=_opt_str(entry.get("rule"), f"`findings[{i}].rule`"),
            path=_opt_str(entry.get("path"), f"`findings[{i}].path`"),
            tags=tuple(tags),
        ))
    if _count(summary.get("findings"), "`summary.findings`") != len(findings):
        raise ScanError(
            f"`summary.findings` is {summary.get('findings')} but `findings` lists "
            f"{len(findings)} (the record was edited by hand?)"
        )
    return ScanRecord(
        name=name, kind=str(kind), tool_name=tool_name,
        tool_version=_opt_str(tool.get("version"), "`tool.version`"),
        tool_config=config,
        db_name=_opt_str(db.get("name"), "`database.name`"),
        db_version=_opt_str(db.get("version"), "`database.version`"),
        db_inferred=inferred, ran_at=str(ran_at), ran_at_source=str(source),
        expires=str(expires),
        subject_sha=_opt_str(subject.get("git_sha"), "`subject.git_sha`"),
        subject_tree=_opt_str(subject.get("tree_sha256"), "`subject.tree_sha256`"),
        subject_dirty=dirty, report_path=report_path, report_sha256=sha,
        report_format=report_format,
        ignored=_count(summary.get("ignored", 0), "`summary.ignored`"),
        baselined=_count(summary.get("baselined", 0), "`summary.baselined`"),
        errors=_count(summary.get("errors", 0), "`summary.errors`"),
        findings=tuple(findings),
        inputs={k: str(v) for k, v in inputs.items()},
    )


def load_record(path: Path) -> ScanRecord:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ScanError(f"{path}: cannot read scan record: {exc}") from exc
    return parse_record(path, raw)


def load_records(directory: Path) -> dict[str, ScanRecord]:
    """Every `*.json` record in `directory` by name ({} when the directory does not exist)."""
    if not directory.is_dir():
        return {}
    return {p.stem: load_record(p) for p in sorted(directory.glob("*.json"))}
