"""Report parsers for `rr scans record`: bandit JSON, pip-audit JSON, and a generic envelope.

Stdlib only, no network, no execution of the tool. A parser reads the file the tool already
wrote and returns a `ParsedReport`. They are tolerant of what real tools emit (extra keys, older
layouts) and strict about what the check needs: a field that is required but missing or of the
wrong type is a `ScanError` that names the file and the place (`report.json: results[3]: missing
"test_id"`), never a guess.

Finding ids are meant to survive an unrelated edit of the scanned file so a baseline of accepted
ids keeps matching:

- bandit:    `<test_id>:<file>:<12 hex of the flagged code, line numbers removed>`
- pip-audit: `<advisory id>:<package>==<version>`
- envelope:  whatever the producing tool/wrapper wrote in `id`

What a parser cannot know it leaves as None (tool version, advisory-database version); the
`scan-db-unversioned` check then reports it instead of the record claiming a version it was
never told.

Generic envelope (`rr-scan-report`, version 1), for secret scanners, API fuzzers and anything
else; a small wrapper script can produce it from any tool's output:

    {"schema": "rr-scan-report", "schema_version": 1,
     "tool": {"name": "gitleaks", "version": "8.18.4"},
     "database": {"name": "gitleaks default rules", "version": "8.18.4"},     # optional
     "ran_at": "2026-11-10T09:00:00Z",                                       # optional
     "inputs": {"schema_sha256": "..."},                                     # optional, strings
     "ignored": 0, "baselined": 0, "errors": 0,                              # optional counts
     "findings": [{"id": "generic-api-key:server/.env:12", "severity": "high",
                   "title": "..."}]}                                         # title optional
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .model import (
    MAX_FINDINGS,
    MAX_RECORD_BYTES,
    SEVERITY_RANK,
    UNKNOWN,
    Finding,
    ScanError,
    parse_timestamp,
    show,
)

FORMAT_BANDIT = "bandit-json"
FORMAT_PIP_AUDIT = "pip-audit-json"
FORMAT_ENVELOPE = "rr-scan-report"
FORMATS = (FORMAT_BANDIT, FORMAT_PIP_AUDIT, FORMAT_ENVELOPE)
ENVELOPE_SCHEMA = "rr-scan-report"
TITLE_LIMIT = 160
MAX_REPORT_BYTES = MAX_RECORD_BYTES

_LINE_NO = re.compile(r"^\s*\d+\s?", re.MULTILINE)


@dataclass(frozen=True)
class ParsedReport:
    format: str
    tool_name: str | None
    tool_version: str | None
    db_name: str | None
    db_version: str | None
    ran_at: datetime | None
    findings: tuple[Finding, ...]
    ignored: int = 0
    baselined: int = 0
    errors: int = 0
    inputs: dict[str, str] = field(default_factory=dict)
    notes: tuple[str, ...] = ()


def default_format(tool: str | None) -> str:
    """The parser a tool name selects: bandit and pip-audit are built in, else the envelope."""
    name = (tool or "").strip().lower()
    if name == "bandit":
        return FORMAT_BANDIT
    if name == "pip-audit":
        return FORMAT_PIP_AUDIT
    return FORMAT_ENVELOPE


def load_json(path: Path) -> tuple[Any, str]:
    """(parsed JSON, sha256 of the exact bytes). Errors name the file."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ScanError(f"{path}: cannot read scan report: {exc}") from exc
    if len(raw) > MAX_REPORT_BYTES:
        raise ScanError(f"{path}: report is larger than {MAX_REPORT_BYTES} bytes")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ScanError(
            f"{path}: not valid JSON ({exc}); bandit needs `-f json`, pip-audit `-f json`"
        ) from exc
    return data, hashlib.sha256(raw).hexdigest()


def parse_report(path: Path, data: Any, fmt: str) -> ParsedReport:
    if fmt == FORMAT_BANDIT:
        return parse_bandit(path, data)
    if fmt == FORMAT_PIP_AUDIT:
        return parse_pip_audit(path, data)
    if fmt == FORMAT_ENVELOPE:
        return parse_envelope(path, data)
    raise ScanError(f"unknown report format {fmt!r} (known: {', '.join(FORMATS)})")


def _title(text: str) -> str:
    one_line = " ".join(text.split())
    return one_line if len(one_line) <= TITLE_LIMIT else one_line[: TITLE_LIMIT - 1] + "…"


def _unique(findings: list[Finding]) -> tuple[Finding, ...]:
    """Sorted by id; a repeated id gets `#2`, `#3` so two real findings are never merged."""
    seen: dict[str, int] = {}
    out: list[Finding] = []
    for finding in sorted(findings, key=lambda f: (f.id, f.severity, f.title)):
        count = seen.get(finding.id, 0) + 1
        seen[finding.id] = count
        out.append(finding if count == 1 else Finding(f"{finding.id}#{count}", finding.severity,
                                                      finding.title))
    if len(out) > MAX_FINDINGS:
        raise ScanError(f"report lists {len(out)} findings (limit {MAX_FINDINGS}); split the scan")
    return tuple(out)


def _where(path: Path, place: str) -> str:
    return f"{path}: {place}"


def _need_str(path: Path, item: dict[str, Any], key: str, place: str) -> str:
    value = item.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ScanError(_where(path, f'{place}: missing or non-string "{key}" (got {show(value)})'))
    return value


def _opt_count(path: Path, data: dict[str, Any], key: str) -> int:
    value = data.get(key, 0)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ScanError(_where(path, f'"{key}" must be a non-negative integer, got {show(value)}'))
    return value


# ------------------------------------------------------------------------------------------
# bandit


def _severity(value: object) -> str:
    text = str(value).strip().lower() if isinstance(value, str) else ""
    return text if text in SEVERITY_RANK else UNKNOWN


def parse_bandit(path: Path, data: Any) -> ParsedReport:
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ScanError(
            f"{path}: not a bandit JSON report: expected an object with a `results` list "
            f"(run `bandit -r SRC -f json -o report.json`)"
        )
    findings: list[Finding] = []
    for i, item in enumerate(data["results"]):
        place = f"results[{i}]"
        if not isinstance(item, dict):
            raise ScanError(_where(path, f"{place} is not an object"))
        test_id = _need_str(path, item, "test_id", place)
        filename = _need_str(path, item, "filename", place).replace("\\", "/")
        severity = _severity(item.get("issue_severity"))
        code = item.get("code")
        if isinstance(code, str) and code.strip():
            normalized = "\n".join(
                line.strip() for line in _LINE_NO.sub("", code).splitlines() if line.strip()
            )
            anchor = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:12]
        else:
            anchor = f"L{item.get('line_number', '?')}"
        text = item.get("issue_text")
        name = item.get("test_name")
        findings.append(Finding(
            f"{test_id}:{filename}:{anchor}", severity,
            _title(f"{test_id} {name or ''}: {text or ''}".replace(" :", ":")),
        ))
    errors = data.get("errors", [])
    metrics = data.get("metrics")
    totals = metrics.get("_totals", {}) if isinstance(metrics, dict) else {}
    ignored = 0
    if isinstance(totals, dict):
        for key in ("nosec", "skipped_tests"):
            value = totals.get(key, 0)
            if isinstance(value, int | float) and not isinstance(value, bool):
                ignored += int(value)
    ran_at = None
    if "generated_at" in data:
        ran_at = parse_timestamp(data["generated_at"], f"{path}: generated_at")
    notes: tuple[str, ...] = ()
    if isinstance(errors, list) and errors:
        notes = (f"bandit reported {len(errors)} file(s) it could not scan (see its `errors`)",)
    return ParsedReport(
        format=FORMAT_BANDIT, tool_name="bandit", tool_version=None, db_name=None,
        db_version=None, ran_at=ran_at, findings=_unique(findings), ignored=ignored,
        errors=len(errors) if isinstance(errors, list) else 0, notes=notes,
    )


# ------------------------------------------------------------------------------------------
# pip-audit


def parse_pip_audit(path: Path, data: Any) -> ParsedReport:
    deps: object
    if isinstance(data, dict) and isinstance(data.get("dependencies"), list):
        deps = data["dependencies"]
    elif isinstance(data, list):
        deps = data  # the older layout: a bare list of dependencies
    else:
        raise ScanError(
            f"{path}: not a pip-audit JSON report: expected an object with a `dependencies` "
            f"list (run `pip-audit -f json -o report.json`)"
        )
    assert isinstance(deps, list)
    findings: list[Finding] = []
    skipped = 0
    for i, dep in enumerate(deps):
        place = f"dependencies[{i}]"
        if not isinstance(dep, dict):
            raise ScanError(_where(path, f"{place} is not an object"))
        name = _need_str(path, dep, "name", place)
        if dep.get("skip_reason"):
            skipped += 1
            continue
        version = _need_str(path, dep, "version", place)
        vulns = dep.get("vulns", [])
        if not isinstance(vulns, list):
            raise ScanError(_where(path, f"{place}.vulns is not a list"))
        for j, vuln in enumerate(vulns):
            vplace = f"{place}.vulns[{j}]"
            if not isinstance(vuln, dict):
                raise ScanError(_where(path, f"{vplace} is not an object"))
            vid = _need_str(path, vuln, "id", vplace)
            fixes = vuln.get("fix_versions")
            fix = f"; fixed in {', '.join(map(str, fixes))}" if isinstance(fixes, list) and fixes \
                else "; no fix version listed"
            findings.append(Finding(f"{vid}:{name}=={version}", UNKNOWN,
                                    _title(f"{name} {version}: {vid}{fix}")))
    return ParsedReport(
        format=FORMAT_PIP_AUDIT, tool_name="pip-audit", tool_version=None, db_name=None,
        db_version=None, ran_at=None, findings=_unique(findings), ignored=skipped,
        notes=(
            "pip-audit's JSON carries no severity: every finding is recorded as `unknown`, which "
            "counts at any `fail_on_severity` threshold",
        ),
    )


# ------------------------------------------------------------------------------------------
# generic envelope


def parse_envelope(path: Path, data: Any) -> ParsedReport:
    if not isinstance(data, dict) or data.get("schema") != ENVELOPE_SCHEMA:
        raise ScanError(
            f"{path}: not a {ENVELOPE_SCHEMA!r} envelope (top-level `schema` is "
            f"{show(data.get('schema') if isinstance(data, dict) else type(data).__name__)}); "
            f"for bandit or pip-audit output pass --tool bandit / --tool pip-audit, otherwise "
            f"see docs/how-it-handles-scans.md for the envelope"
        )
    version = data.get("schema_version")
    if isinstance(version, bool) or version != 1:
        raise ScanError(_where(path, f"`schema_version` must be 1, got {show(version)}"))
    tool = data.get("tool")
    if not isinstance(tool, dict):
        raise ScanError(_where(path, "missing `tool` object with `name` (and ideally `version`)"))
    tool_name = _need_str(path, tool, "name", "tool")
    tool_version = tool.get("version")
    if tool_version is not None and (not isinstance(tool_version, str) or not tool_version.strip()):
        raise ScanError(_where(path, f"tool.version must be a string, got {show(tool_version)}"))
    db = data.get("database")
    db_name = db_version = None
    if db is not None:
        if not isinstance(db, dict):
            raise ScanError(_where(path, "`database` must be an object"))
        db_name = db.get("name")
        db_version = db.get("version")
        for label, value in (("name", db_name), ("version", db_version)):
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ScanError(
                    _where(path, f"database.{label} must be a string, got {show(value)}")
                )
    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list):
        raise ScanError(_where(path, "missing `findings` list (an empty list means a clean scan)"))
    findings: list[Finding] = []
    for i, item in enumerate(raw_findings):
        place = f"findings[{i}]"
        if not isinstance(item, dict):
            raise ScanError(_where(path, f"{place} is not an object"))
        fid = _need_str(path, item, "id", place)
        severity = item.get("severity")
        if not isinstance(severity, str):
            raise ScanError(_where(path, f'{place}: missing "severity" (got {show(severity)})'))
        title = item.get("title", "")
        if not isinstance(title, str):
            raise ScanError(_where(path, f'{place}: "title" must be a string'))
        if severity.strip().lower() not in (*SEVERITY_RANK, UNKNOWN):
            raise ScanError(_where(
                path,
                f'{place}: "severity" must be one of {", ".join([*SEVERITY_RANK, UNKNOWN])}, '
                f"got {show(severity)}",
            ))
        findings.append(Finding(fid, _severity(severity), _title(title)))
    inputs = data.get("inputs", {})
    if not isinstance(inputs, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in inputs.items()
    ):
        raise ScanError(_where(path, "`inputs` must map names to string values"))
    ran_at = parse_timestamp(data["ran_at"], f"{path}: ran_at") if "ran_at" in data else None
    return ParsedReport(
        format=FORMAT_ENVELOPE, tool_name=tool_name, tool_version=tool_version,
        db_name=db_name, db_version=db_version, ran_at=ran_at, findings=_unique(findings),
        ignored=_opt_count(path, data, "ignored"), baselined=_opt_count(path, data, "baselined"),
        errors=_opt_count(path, data, "errors"), inputs=dict(inputs),
    )
