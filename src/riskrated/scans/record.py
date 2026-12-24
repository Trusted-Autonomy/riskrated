"""`rr scans record`: import a scanner's report and write the scan record.

Reads one report file (never runs the tool, never touches the network), parses it, adds what the
report cannot say (tool version, database version, expiry) from flags and settings, binds it to
the git commit and the uncommitted state, and returns a `ScanRecord`. The caller writes it.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from ..config import Config
from .baseline import load_baseline
from .model import (
    Finding,
    ScanError,
    ScanRecord,
    format_timestamp,
    parse_date,
    parse_timestamp,
)
from .parsers import (
    FORMAT_BANDIT,
    FORMAT_PIP_AUDIT,
    FORMAT_SARIF,
    FORMATS,
    default_format,
    load_json,
    looks_like_sarif,
    parse_report,
)
from .settings import KINDS, ScansSettings, valid_scan_name
from .subject import current_subject

_EXPIRES_IN = re.compile(r"(\d{1,4})([dw])\Z")
_BUILTIN_KIND = {FORMAT_BANDIT: "sast", FORMAT_PIP_AUDIT: "dependency-audit"}


@dataclass(frozen=True)
class RecordRequest:
    name: str
    kind: str | None = None
    tool: str | None = None
    report: str | None = None
    format: str | None = None
    tool_version: str | None = None
    tool_config: str | None = None
    db_name: str | None = None
    db_version: str | None = None
    schema: str | None = None
    ran_at: str | None = None
    expires: str | None = None
    expires_in: str | None = None


def parse_expires_in(value: str) -> timedelta:
    match = _EXPIRES_IN.match(value.strip().lower())
    if not match or int(match.group(1)) < 1:
        raise ScanError(f"--expires-in {value!r} must look like 30d or 4w (a positive number)")
    return timedelta(days=int(match.group(1)) * (7 if match.group(2) == "w" else 1))


def _file_sha256(path: Path, what: str) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        raise ScanError(f"cannot read {what} {path}: {exc}") from exc


def find_report(config: Config, rel_or_glob: str) -> Path:
    """The report file: a path as given, or the newest match of a project-relative glob."""
    direct = Path(rel_or_glob)
    candidate = direct if direct.is_absolute() else Path.cwd() / direct
    if candidate.is_file():
        return candidate
    in_root = config.root / rel_or_glob
    if in_root.is_file():
        return in_root
    matches = [p for p in config.root.glob(rel_or_glob) if p.is_file()] \
        if not direct.is_absolute() else []
    if matches:
        return max(matches, key=lambda p: (p.stat().st_mtime, str(p)))
    raise ScanError(
        f"no scan report found at {rel_or_glob!r} (looked in the current directory and under "
        f"{config.root}); run the scanner first, e.g. `bandit -r src -f json -o report.json`"
    )


def _display_path(config: Config, path: Path) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(config.root.resolve()).as_posix()
    except ValueError:
        # outside the project: an absolute path would tie the record to this machine; the
        # SHA-256 identifies the file, the name tells a reader which one it was
        return resolved.name


def build_scan_record(
    config: Config, request: RecordRequest, *, now: datetime | None = None
) -> tuple[ScanRecord, list[str]]:
    """(record, notes). `notes` are things the operator should read (printed to stderr)."""
    settings: ScansSettings | None = config.scans
    if settings is None:
        raise ScanError("[scans] is not configured in riskrated.toml")
    name = request.name
    if not valid_scan_name(name):
        raise ScanError(
            f"scan name {name!r} must be 1-64 characters of letters, digits, '.', '_' or '-' "
            f"and start with a letter or digit"
        )
    decl = settings.decl(name)
    kind = request.kind or (decl.kind if decl else None)
    if kind is None:
        raise ScanError(
            f"scan {name!r} is not declared in [[scans.scan]]; pass --kind "
            f"({'|'.join(KINDS)})"
        )
    if kind not in KINDS:
        raise ScanError(f"--kind must be one of {', '.join(KINDS)}, got {kind!r}")
    if decl is not None and request.kind and request.kind != decl.kind:
        raise ScanError(
            f"--kind {request.kind} contradicts [[scans.scan]] {name!r} (kind {decl.kind}); "
            f"change one of them"
        )
    tool = request.tool or (decl.tool if decl else None)
    fmt = request.format or default_format(tool)
    if fmt not in FORMATS:
        raise ScanError(f"--format must be one of {', '.join(FORMATS)}, got {fmt!r}")
    if fmt in _BUILTIN_KIND and _BUILTIN_KIND[fmt] != kind:
        raise ScanError(
            f"a {fmt} report is {_BUILTIN_KIND[fmt]} evidence, but kind {kind!r} was given; "
            f"use --kind {_BUILTIN_KIND[fmt]}"
        )
    report_ref = request.report or (decl.report if decl else None)
    if report_ref is None:
        raise ScanError(
            f"no report to import for scan {name!r}: pass --report FILE or set `report` in "
            f"[[scans.scan]]"
        )
    report_file = find_report(config, report_ref)
    data, report_sha = load_json(report_file, fmt)
    if request.format is None and fmt != FORMAT_SARIF and looks_like_sarif(data):
        fmt = FORMAT_SARIF  # SARIF is recognised by its content, whatever the tool is called
    parsed = parse_report(report_file, data, fmt, config.root)
    notes = list(parsed.notes)

    if parsed.tool_name is None:
        raise ScanError(f"{report_file}: the report does not name its tool")
    if tool and fmt == "rr-scan-report" and parsed.tool_name.lower() != tool.lower():
        raise ScanError(
            f"{report_file}: the report says tool {parsed.tool_name!r} but --tool/[[scans.scan]] "
            f"says {tool!r}"
        )
    if tool and fmt == FORMAT_SARIF and tool.lower() not in parsed.tool_name.lower() \
            and parsed.tool_name.lower() not in tool.lower():
        notes.append(f"--tool/[[scans.scan]] says {tool!r} but the SARIF file names "
                     f"{parsed.tool_name!r}; the record uses the name in the file")
    tool_name = parsed.tool_name
    tool_version = request.tool_version or parsed.tool_version

    # when the scan ran: the report's own timestamp, else the flag, else the file's mtime
    ran_source = "report"
    ran_at = parsed.ran_at
    if request.ran_at:
        ran_at = parse_timestamp(request.ran_at, "--ran-at")
        ran_source = "flag"
    elif ran_at is None:
        ran_source = "file-mtime"
        ran_at = datetime.fromtimestamp(report_file.stat().st_mtime, tz=UTC)
        notes.append(
            f"{report_file.name} carries no timestamp; using the file's modification time "
            f"{format_timestamp(ran_at)} as `ran_at` (pass --ran-at to state it)"
        )
    current = now or datetime.now(UTC)
    if ran_at > current + timedelta(minutes=5):
        raise ScanError(
            f"ran_at {format_timestamp(ran_at)} is in the future (now {format_timestamp(current)})"
        )

    inputs = dict(parsed.inputs)
    db_name, db_version, inferred = request.db_name or parsed.db_name, \
        request.db_version or parsed.db_version, False
    if request.schema:
        schema_sha = _file_sha256(Path(request.schema), "API schema")
        inputs["schema_sha256"] = schema_sha
        if db_version is None:
            db_name = db_name or "API schema"
            db_version = f"sha256:{schema_sha[:16]}"
    if db_version is None and fmt == FORMAT_BANDIT and tool_version:
        db_name, db_version, inferred = "bandit built-in tests", tool_version, True
        notes.append("database version inferred from the bandit version (its rules ship with it)")
    if db_version is None and fmt == FORMAT_PIP_AUDIT:
        db_name = db_name or "PyPI/OSV advisory data (queried live by pip-audit)"
        db_version = f"queried-{ran_at.date()}"
        inferred = True
        notes.append(
            f"pip-audit queries advisories live; database version recorded as {db_version} "
            f"(pass --db-version to name the advisory source/snapshot you used)"
        )
    if not tool_version:
        notes.append(f"no tool version known for {tool_name!r}: pass --tool-version "
                     f"(the check will report `scan-db-unversioned`)")
    if not db_version:
        notes.append("no advisory/rule database version known: pass --db-version "
                     "(the check will report `scan-db-unversioned`)")

    tool_config: dict[str, str] | None = None
    if request.tool_config:
        config_file = Path(request.tool_config)
        if not config_file.is_absolute() and not config_file.is_file():
            config_file = config.root / request.tool_config
        tool_config = {
            "path": _display_path(config, config_file),
            "sha256": _file_sha256(config_file, "tool config"),
        }

    ran_on = ran_at.date()
    if request.expires and request.expires_in:
        raise ScanError("give either --expires or --expires-in, not both")
    cap = ran_on + timedelta(days=settings.max_age_for(name))
    if request.expires:
        expires = parse_date(request.expires, "--expires")
    elif request.expires_in:
        expires = ran_on + parse_expires_in(request.expires_in)
    else:
        expires = cap
    if expires < ran_on:
        raise ScanError(f"expiry {expires} is before the scan ran ({ran_on})")
    if expires > cap:
        notes.append(
            f"expiry {expires} is later than ran_at + max_age_days ({cap}); the check will cap "
            f"it at {cap} (raise `max_age_days` in [scans] if that is intended)"
        )

    subject = current_subject(config)
    if subject.dirty:
        notes.append(
            "the working tree has uncommitted changes: the record is bound to the commit AND to "
            "this uncommitted state; record from a clean checkout of the commit you assess"
        )
    if not subject.git_sha:
        notes.append("not a git checkout: the record has no subject commit and will be "
                     "reported by scan-stale-subject")

    accepted = load_baseline(config.resolve(settings.baseline)).active_ids(name, _as_date(current))
    baselined = parsed.baselined + sum(1 for f in parsed.findings if f.id in accepted)
    findings: tuple[Finding, ...] = parsed.findings
    record = ScanRecord(
        name=name, kind=kind, tool_name=tool_name, tool_version=tool_version,
        tool_config=tool_config, db_name=db_name, db_version=db_version, db_inferred=inferred,
        ran_at=format_timestamp(ran_at), ran_at_source=ran_source, expires=expires.isoformat(),
        subject_sha=subject.git_sha, subject_tree=subject.tree_sha256,
        subject_dirty=subject.dirty, report_path=_display_path(config, report_file),
        report_sha256=report_sha, report_format=fmt, ignored=parsed.ignored,
        baselined=baselined, errors=parsed.errors, findings=findings, inputs=inputs,
    )
    return record, notes


def _as_date(moment: datetime) -> date:
    return moment.astimezone(UTC).date()
