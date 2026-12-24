"""Report parsers for `rr scans record`: bandit JSON, pip-audit JSON, SARIF 2.1.0, and a generic
envelope.

Stdlib only, no network, no execution of the tool. A parser reads the file the tool already
wrote and returns a `ParsedReport`. They are tolerant of what real tools emit (extra keys, older
layouts) and strict about what the check needs: a field that is required but missing or of the
wrong type is a `ScanError` that names the file and the place (`report.json: results[3]: missing
"test_id"`), never a guess.

Finding ids are meant to survive an unrelated edit of the scanned file so a baseline of accepted
ids keeps matching:

- bandit:    `<test_id>:<file>:<12 hex of the flagged code, line numbers removed>`
- sarif:     `<ruleId>:<file>:<12 hex of the flagged snippet, line numbers removed>`; with no
             snippet in the result, `m` + 11 hex of the message text replaces the snippet hash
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
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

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
FORMAT_SARIF = "sarif"
SARIF_VERSION = "2.1.0"
FORMATS = (FORMAT_BANDIT, FORMAT_PIP_AUDIT, FORMAT_ENVELOPE, FORMAT_SARIF)
ENVELOPE_SCHEMA = "rr-scan-report"
TITLE_LIMIT = 160
MAX_REPORT_BYTES = MAX_RECORD_BYTES

_LINE_NO = re.compile(r"^\s*\d+\s?", re.MULTILINE)
_NUMBERED_LINE = re.compile(r"^\s*\d+\s")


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


def looks_like_sarif(data: Any) -> bool:
    """A JSON object that claims to be SARIF: a `runs` list plus `version` 2.1.0 or a SARIF
    `$schema`. Used to pick the parser when the tool name does not."""
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        return False
    schema = data.get("$schema")
    return data.get("version") == SARIF_VERSION or (
        isinstance(schema, str) and "sarif" in schema.lower()
    )


_JSON_HINTS = {
    FORMAT_BANDIT: "bandit needs `-f json`",
    FORMAT_PIP_AUDIT: "pip-audit needs `-f json`",
    FORMAT_SARIF: "write SARIF 2.1.0 JSON, for example `semgrep scan --sarif -o report.sarif`",
    FORMAT_ENVELOPE: "expected JSON in the `rr-scan-report` envelope "
                     "(see docs/how-it-handles-scans.md)",
}


def load_json(path: Path, fmt: str | None = None) -> tuple[Any, str]:
    """(parsed JSON, sha256 of the exact bytes). Errors name the file; `fmt` makes the hint say
    what the chosen format needs."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ScanError(f"{path}: cannot read scan report: {exc}") from exc
    if len(raw) > MAX_REPORT_BYTES:
        raise ScanError(f"{path}: report is larger than {MAX_REPORT_BYTES} bytes")
    try:
        data = json.loads(raw.decode("utf-8"))
    except RecursionError as exc:
        raise ScanError(f"{path}: JSON nested too deeply to read") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ScanError(
            f"{path}: not valid JSON ({exc}); "
            + (_JSON_HINTS[fmt] if fmt in _JSON_HINTS else "; ".join(_JSON_HINTS.values()))
        ) from exc
    return data, hashlib.sha256(raw).hexdigest()


def parse_report(path: Path, data: Any, fmt: str, root: Path | None = None) -> ParsedReport:
    """`root` (the project root) lets the SARIF parser turn absolute file URIs into project-relative
    paths; the other parsers ignore it."""
    if fmt == FORMAT_SARIF:
        return parse_sarif(path, data, root)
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
        out.append(finding if count == 1 else replace(finding, id=f"{finding.id}#{count}"))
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
        cwe = item.get("issue_cwe")
        cwe_id = cwe.get("id") if isinstance(cwe, dict) else None
        findings.append(Finding(
            f"{test_id}:{filename}:{anchor}", severity,
            _title(f"{test_id} {name or ''}: {text or ''}".replace(" :", ":")),
            rule=test_id, path=filename,
            tags=(f"CWE-{cwe_id}",) if isinstance(cwe_id, int) and cwe_id > 0 else (),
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
# SARIF 2.1.0

_CWE_TAG = re.compile(r"(?i)(?:external/cwe/)?\bcwe[-_ :/]?0*(\d{1,5})(?!\d)")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_WIN_DRIVE = re.compile(r"^/?[A-Za-z]:/")
# Levels a SARIF result may carry (3.27.10) and what they mean here. `none` is "not a problem".
_LEVEL_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
# CVSS-style `security-severity` bands (the ones GitHub code scanning reads): 9.0 and over is
# critical, 7.0 to 8.9 high, 4.0 to 6.9 medium, 0.1 to 3.9 low, 0.0 info.
_SECURITY_BANDS = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"))
# One step down for a result the tool itself marks low confidence. `low` and below stay put.
_LOWER_ONE_STEP = {"critical": "high", "high": "medium", "medium": "low"}
_LOW_CONFIDENCE_TAG = re.compile(
    r"(?i)^\s*(?:low[\s_-]*confidence|(?:confidence|precision|issue_confidence)\s*[:=]\s*low)\s*$"
)
_LOW_CONFIDENCE_KEYS = ("confidence", "precision", "issue_confidence", "issue-confidence")
_SKIPPED_KINDS = frozenset({"pass", "notApplicable"})
_BASELINED_STATES = frozenset({"unchanged", "updated"})
MAX_RESULTS = 200_000
MAX_RUNS = 1_000
MAX_ID_PART = 256
MAX_URI = 1_024
MAX_NOTIFICATIONS_SHOWN = 3
SARIF_HINT = (
    "write SARIF 2.1.0 (a top-level `version` of \"2.1.0\" and a `runs` list), for example "
    "`semgrep scan --sarif -o report.sarif`"
)


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _message_text(message: object) -> str:
    m = _dict(message)
    return _text(m.get("text")) or _text(m.get("markdown"))


def _sha12(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _normalise_uri(raw: str, bases: list[str]) -> tuple[str, bool]:
    """(project-relative path with forward slashes, whether an absolute path stayed absolute).

    Accepts a relative reference, an absolute path, a `file://` URI and Windows slashes. An
    absolute path under one of `bases` (the project root, the run's `originalUriBaseIds`) is made
    relative to it, so the same file has the same id on a laptop and in CI."""
    text = raw.strip()
    if text.lower().startswith("file:"):
        text = urlparse(text).path
    text = unquote(text).replace("\\", "/")
    if _WIN_DRIVE.match(text) and text.startswith("/"):
        text = text[1:]
    absolute = text.startswith("/") or bool(_WIN_DRIVE.match(text))
    if absolute:
        for base in sorted(bases, key=len, reverse=True):
            if base and text.startswith(base.rstrip("/") + "/"):
                text, absolute = text[len(base.rstrip("/")) + 1:], False
                break
    while text.startswith("./"):
        text = text[2:]
    text = re.sub(r"/{2,}", "/", text)
    return text, absolute


def _base_dirs(root: Path | None, run: dict[str, Any]) -> list[str]:
    bases: list[str] = []
    if root is not None:
        bases += [root.as_posix(), root.resolve().as_posix()]
    for entry in _dict(run.get("originalUriBaseIds")).values():
        uri = _text(_dict(entry).get("uri"))
        if uri:
            path, absolute = _normalise_uri(uri, [])
            if absolute:
                bases.append(path)
    return [b for b in dict.fromkeys(bases) if b not in ("", "/")]


def _security_severity(*sources: dict[str, Any]) -> str | None:
    for props in sources:
        raw = _dict(props).get("security-severity")
        if isinstance(raw, bool) or not isinstance(raw, int | float | str):
            continue
        try:
            score = float(raw)
        except ValueError:
            continue
        if 0.0 <= score <= 10.0:
            for floor, name in _SECURITY_BANDS:
                if score >= floor:
                    return name
            return "info"
    return None


def _low_confidence(*sources: dict[str, Any]) -> bool:
    """Does the rule's or the result's `properties` say the tool is not confident? A tag
    `LOW CONFIDENCE` or `precision: low`, or a `confidence` / `precision` / `issue_confidence`
    property whose value is `low` (any case)."""
    for props in sources:
        node = _dict(props)
        if any(isinstance(t, str) and _LOW_CONFIDENCE_TAG.match(t)
               for t in _list(node.get("tags"))):
            return True
        for key in _LOW_CONFIDENCE_KEYS:
            value = node.get(key)
            if isinstance(value, str) and value.strip().lower() == "low":
                return True
    return False


def _sarif_title(rule_id: str, text: str) -> str:
    """`<rule id>: <message>`. A dotted rule id that the message already repeats (Semgrep prints
    a long dotted path) is shortened to its last segment and said once."""
    if not text:
        return rule_id
    if "." in rule_id and rule_id in text:
        short = rule_id.rsplit(".", 1)[-1]
        rest = text.replace(rule_id, short)
        if rest.startswith(short):
            rest = rest[len(short):].lstrip(" :-\u2013")
        return f"{short}: {rest}" if rest else short
    return f"{rule_id}: {text}"


def _cwe_tags(*sources: object) -> tuple[str, ...]:
    """CWE ids from `properties.tags` (`external/cwe/cwe-89`, `CWE-89: ...`) and from
    `relationships`/`taxa` entries that point into a taxonomy named CWE."""
    found: set[int] = set()
    for source in sources:
        node = _dict(source)
        props = _dict(node.get("properties"))
        for tag in _list(props.get("tags")):
            if isinstance(tag, str):
                match = _CWE_TAG.search(tag)
                if match:
                    found.add(int(match.group(1)))
        refs = [_dict(r).get("target") for r in _list(node.get("relationships"))]
        refs += _list(node.get("taxa"))
        for ref in refs:
            ref_d = _dict(ref)
            component = _dict(ref_d.get("toolComponent"))
            if _text(component.get("name")).lower() == "cwe":
                raw = ref_d.get("id")
                digits = re.sub(r"(?i)^cwe[-_ ]?", "", raw.strip()) if isinstance(raw, str) \
                    else str(raw)
                if digits.isdigit() and 0 < int(digits) < 100_000:
                    found.add(int(digits))
    return tuple(f"CWE-{n}" for n in sorted(found)[:8])


def _flagged_snippet(region: dict[str, Any], context: dict[str, Any]) -> str:
    """The code the result points at: the region's own snippet, else the same lines cut out of
    the context region's snippet. Context lines around it are NOT used: they change when
    neighbouring code changes, which would change the id of an untouched finding."""
    own = _text(_dict(region.get("snippet")).get("text"))
    if own:
        return own
    text = _dict(context.get("snippet")).get("text")
    first, ctx_first = region.get("startLine"), context.get("startLine")
    if not isinstance(text, str) or isinstance(first, bool) or isinstance(ctx_first, bool) \
            or not isinstance(first, int) or not isinstance(ctx_first, int):
        return ""
    last = region.get("endLine")
    count = (last - first + 1) if isinstance(last, int) and not isinstance(last, bool) \
        and last >= first else 1
    lines = text.splitlines()
    offset = first - ctx_first
    return "\n".join(lines[offset:offset + count]) if 0 <= offset < len(lines) else ""


def _normal_snippet(text: str) -> str:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if lines and all(_NUMBERED_LINE.match(ln) for ln in lines):
        lines = [_LINE_NO.sub("", ln, count=1) for ln in lines]  # a producer that numbers lines
    return "\n".join(ln.strip() for ln in lines if ln.strip())


def _fingerprint(result: dict[str, Any]) -> str:
    items = _dict(result.get("partialFingerprints"))
    parts = sorted(f"{k}={v}" for k, v in items.items() if isinstance(v, str) and v)
    return _sha12("\n".join(parts)) if parts else ""


@dataclass
class _SarifRun:
    path: Path
    index: int
    bases: list[str]
    rules_by_id: dict[str, dict[str, Any]]
    rules_by_index: list[dict[str, Any]]
    artifacts: list[Any]

    def place(self, j: int) -> str:
        return f"runs[{self.index}].results[{j}]"

    def rule_of(self, result: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        """(rule id, rule object). The id is `ruleId`, else `rule.id`, else the id of the rule at
        `ruleIndex`; a result that names none of them cannot be given a stable id."""
        ref = _dict(result.get("rule"))
        rule_id = _text(result.get("ruleId")) or _text(ref.get("id"))
        index = result.get("ruleIndex", ref.get("index"))
        by_index: dict[str, Any] = {}
        if isinstance(index, int) and not isinstance(index, bool) \
                and 0 <= index < len(self.rules_by_index):
            by_index = self.rules_by_index[index]
            rule_id = rule_id or _text(by_index.get("id"))
        return rule_id, self.rules_by_id.get(rule_id) or by_index

    def uri_of(self, location: dict[str, Any]) -> str:
        art = _dict(_dict(location.get("physicalLocation")).get("artifactLocation"))
        uri = _text(art.get("uri"))
        index = art.get("index")
        if not uri and isinstance(index, int) and not isinstance(index, bool) \
                and 0 <= index < len(self.artifacts):
            uri = _text(_dict(_dict(self.artifacts[index]).get("location")).get("uri"))
        return uri


def parse_sarif(path: Path, data: Any, root: Path | None = None) -> ParsedReport:
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise ScanError(
            f"{path}: not a SARIF file: expected an object with a `runs` list; {SARIF_HINT}"
        )
    if data.get("version") != SARIF_VERSION:
        raise ScanError(
            f"{path}: SARIF `version` is {show(data.get('version'))}; only {SARIF_VERSION} is "
            f"read; {SARIF_HINT}"
        )
    runs = data["runs"]
    if len(runs) > MAX_RUNS:
        raise ScanError(f"{path}: {len(runs)} runs (limit {MAX_RUNS}); split the report")
    pending: list[tuple[str, str, Finding]] = []  # (base id, fingerprint, finding)
    tools: list[tuple[str, str | None]] = []
    packs: list[tuple[str, str]] = []
    stamps: list[datetime] = []
    ignored = baselined = errors = skipped = dropped = unplaced = no_snippet = 0
    no_message = absolute = no_results = total = lowered = 0
    bandit_run = False
    notes: list[str] = []

    for i, run_raw in enumerate(runs):
        if not isinstance(run_raw, dict):
            raise ScanError(_where(path, f"runs[{i}] is not an object"))
        run: dict[str, Any] = run_raw
        driver = _dict(_dict(run.get("tool")).get("driver"))
        name = _text(driver.get("name")) or _text(driver.get("fullName"))
        if not name:
            raise ScanError(_where(path, f"runs[{i}]: missing tool.driver.name"))
        version = _text(driver.get("semanticVersion")) or _text(driver.get("version")) or None
        tools.append((name, version))
        is_bandit = name.lower() == "bandit"
        bandit_run = bandit_run or is_bandit
        for ext in _list(_dict(run.get("tool")).get("extensions")):
            ext_name = _text(_dict(ext).get("name"))
            ext_ver = _text(_dict(ext).get("semanticVersion")) or _text(_dict(ext).get("version"))
            if ext_name and ext_ver:
                packs.append((ext_name, ext_ver))

        rule_list = [_dict(r) for r in _list(driver.get("rules"))]
        rules_by_id: dict[str, dict[str, Any]] = {}
        for ext in _list(_dict(run.get("tool")).get("extensions")):
            for r in _list(_dict(ext).get("rules")):
                rules_by_id.setdefault(_text(_dict(r).get("id")), _dict(r))
        rules_by_id.update({_text(r.get("id")): r for r in rule_list if _text(r.get("id"))})
        ctx = _SarifRun(path, i, _base_dirs(root, run), rules_by_id, rule_list,
                        _list(run.get("artifacts")))

        for inv in _list(run.get("invocations")):
            inv_d = _dict(inv)
            if inv_d.get("executionSuccessful") is False:
                errors += 1
                notes.append(f"runs[{i}]: {name} reports executionSuccessful=false")
            for key in ("toolExecutionNotifications", "toolConfigurationNotifications"):
                for note in _list(inv_d.get(key)):
                    note_d = _dict(note)
                    if note_d.get("level") == "error":
                        errors += 1
                        if errors <= MAX_NOTIFICATIONS_SHOWN:
                            notes.append(
                                f"runs[{i}]: {name} error notification: "
                                f"{_title(_message_text(note_d.get('message')) or '(no text)')}"
                            )
            for key in ("endTimeUtc", "startTimeUtc"):
                raw_time = inv_d.get(key)
                if isinstance(raw_time, str) and raw_time.strip():
                    try:
                        stamps.append(parse_timestamp(raw_time, key))
                    except ScanError:
                        notes.append(f"runs[{i}]: ignored an unreadable {key} {show(raw_time)}")
                    break

        raw_results = run.get("results")
        if raw_results is None:
            no_results += 1
            raw_results = []
        if not isinstance(raw_results, list):
            raise ScanError(_where(path, f"runs[{i}].results is not a list"))
        total += len(raw_results)
        if total > MAX_RESULTS:
            raise ScanError(f"{path}: more than {MAX_RESULTS} results; split the report")

        for j, result_raw in enumerate(raw_results):
            place = ctx.place(j)
            if not isinstance(result_raw, dict):
                raise ScanError(_where(path, f"{place} is not an object"))
            result: dict[str, Any] = result_raw
            if result.get("kind") in _SKIPPED_KINDS:
                skipped += 1
                continue
            state = result.get("baselineState")
            if state == "absent":
                dropped += 1
                continue
            if state in _BASELINED_STATES:
                baselined += 1
                continue
            suppressions = [_dict(s) for s in _list(result.get("suppressions"))]
            if any(s.get("status", "accepted") == "accepted" for s in suppressions):
                ignored += 1
                continue

            rule_id, rule = ctx.rule_of(result)
            if not rule_id:
                raise ScanError(_where(
                    path, f"{place}: no ruleId (and no rule.id or ruleIndex that names a rule), "
                          f"so the finding cannot be given a stable id"))
            if len(rule_id) > MAX_ID_PART or _CONTROL.search(rule_id):
                raise ScanError(_where(path, f"{place}: ruleId is longer than {MAX_ID_PART} "
                                             f"characters or holds control characters"))
            message = _message_text(result.get("message"))
            if not message:
                no_message += 1
            title_text = message or _message_text(rule.get("shortDescription")) \
                or _text(rule.get("name")) or ""

            locations = _list(result.get("locations"))
            location = _dict(locations[0]) if locations else {}
            uri = ctx.uri_of(location)
            if not uri:
                logical = _dict(_list(location.get("logicalLocations"))[0]) \
                    if _list(location.get("logicalLocations")) else {}
                uri = _text(logical.get("fullyQualifiedName")) or _text(logical.get("name"))
            if len(uri) > MAX_URI or _CONTROL.search(uri):
                raise ScanError(_where(path, f"{place}: a location URI is longer than {MAX_URI} "
                                             f"characters or holds control characters"))
            rel, stayed_absolute = _normalise_uri(uri, ctx.bases) if uri else ("", False)
            absolute += 1 if stayed_absolute else 0
            if not rel:
                unplaced += 1
            phys = _dict(location.get("physicalLocation"))
            snippet = _normal_snippet(_flagged_snippet(
                _dict(phys.get("region")), _dict(phys.get("contextRegion"))
            ))
            if is_bandit:
                # bandit-json hashes the whole code context bandit prints; its SARIF carries the
                # same lines in contextRegion, so hash those the same way and the ids agree
                ctx_text = _text(_dict(_dict(phys.get("contextRegion")).get("snippet")).get("text"))
                lines = [ln.strip() for ln in ctx_text.splitlines() if ln.strip()]
                if lines:
                    snippet = "\n".join(lines)
            if snippet:
                anchor = _sha12(snippet)
            else:
                no_snippet += 1
                anchor = "m" + _sha12(" ".join(message.split()))[:11]
            base_id = f"{rule_id}:{rel or 'unlocated'}:{anchor}"

            level_raw = result.get("level", _dict(rule.get("defaultConfiguration")).get("level"))
            severity = _security_severity(_dict(result.get("properties")),
                                          _dict(rule.get("properties")))
            if severity is None:
                severity = _LEVEL_SEVERITY.get(level_raw, UNKNOWN) if level_raw is not None \
                    else "medium"  # SARIF's default level is `warning`
            tags = _cwe_tags(rule, result)
            title = _title(_sarif_title(rule_id, title_text))
            if severity in _LOWER_ONE_STEP and _low_confidence(
                    _dict(rule.get("properties")), _dict(result.get("properties"))):
                title += f" [low confidence: the tool rated it {severity}]"
                severity = _LOWER_ONE_STEP[severity]
                lowered += 1
            pending.append((base_id, _fingerprint(result), Finding(
                base_id, severity, title, rule=rule_id, path=rel or None, tags=tags,
            )))

    # two results with one id are two findings; `partialFingerprints` tell them apart when every
    # one of them has a different value, else `_unique` numbers them (#2, #3)
    by_base: dict[str, list[int]] = {}
    for n, (base_id, _fp, _f) in enumerate(pending):
        by_base.setdefault(base_id, []).append(n)
    findings: list[Finding] = []
    numbered = 0
    for n, (base_id, fp, finding) in enumerate(pending):
        group = by_base[base_id]
        if len(group) > 1:
            prints = [pending[m][1] for m in group]
            if all(prints) and len(set(prints)) == len(prints):
                finding = replace(finding, id=f"{base_id}#{fp[:8]}")
            elif n != group[0]:
                numbered += 1
        findings.append(finding)

    names = sorted({n for n, _ in tools})
    versions = {v for n, v in tools}
    tool_name = " + ".join(names) if names else "unknown"
    if not tools:
        raise ScanError(_where(path, "`runs` is empty: no tool to record"))
    tool_version = next(iter(versions)) if len(versions) == 1 and len(names) == 1 else None
    if len(names) > 1:
        notes.append(f"the file holds runs of {len(names)} tools ({', '.join(names)}): no single "
                     f"tool version is recorded; record one scan per tool when you can")
    elif len(versions) > 1:
        notes.append("the runs name different tool versions: no tool version is recorded")
    db_name = db_version = None
    if packs:
        unique = sorted(dict.fromkeys(packs))
        db_name = ", ".join(n for n, _ in unique[:3]) + (" ..." if len(unique) > 3 else "")
        db_version = ", ".join(f"{n}@{v}" for n, v in unique[:3]) \
            + (" ..." if len(unique) > 3 else "")
    if lowered:
        notes.append(f"{lowered} result(s) are marked low confidence by the tool: severity "
                     f"lowered one step (the title keeps what the tool rated it)")
    if bandit_run:
        notes.append("bandit SARIF: finding ids use bandit's own scheme (a hash of the code "
                     "context bandit prints), so they equal the ids of `bandit -f json` when the "
                     "file paths are written the same way (`src/x.py`, not `./src/x.py`)")
    if no_snippet:
        notes.append(
            f"{no_snippet} result(s) carry no code snippet; their ids end in `m` plus a hash of "
            f"the message text instead of a hash of the flagged code, so rewording the message "
            f"in a new tool version renames them (run the tool with snippets on to avoid it)"
        )
    if numbered:
        notes.append(f"{numbered} result(s) share a rule, file and code with another and carry "
                     f"no distinguishing partialFingerprints; they are numbered #2, #3 in order")
    if unplaced:
        notes.append(f"{unplaced} result(s) have no file location and are recorded as `unlocated`")
    if absolute:
        notes.append(f"{absolute} result(s) have absolute paths outside the project root; their "
                     f"ids contain the machine's path")
    if no_message:
        notes.append(f"{no_message} result(s) have no message text; titled by the rule instead")
    if no_results:
        notes.append(f"{no_results} run(s) have no `results` array at all (the tool may not have "
                     f"finished)")
    if dropped:
        notes.append(f"{dropped} result(s) with baselineState `absent` (no longer present) "
                     f"left out")
    if skipped:
        notes.append(f"{skipped} result(s) of kind pass/notApplicable are not findings; left out")
    if baselined:
        notes.append(f"{baselined} result(s) with baselineState unchanged/updated counted as "
                     f"baselined by the tool and left out of the findings")
    if ignored:
        notes.append(f"{ignored} result(s) with an accepted suppression counted as ignored and "
                     f"left out of the findings")
    return ParsedReport(
        format=FORMAT_SARIF, tool_name=tool_name, tool_version=tool_version, db_name=db_name,
        db_version=db_version, ran_at=max(stamps) if stamps else None,
        findings=_unique(findings), ignored=ignored, baselined=baselined, errors=errors,
        notes=tuple(notes),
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
