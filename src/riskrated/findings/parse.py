"""Read review reports into `FindingsData`, and write/read the normalised JSON.

Accepted report forms (chosen by file suffix):

* markdown (`.md`): the tables of a review report. A *finding table* has `ID` and `Sev`
  columns (optionally `File:line`, `Fix`, and a description column such as "What an attacker
  can do" or "Scenario"); a *gap-list table* has `Test` and `Isolates` columns (optionally
  `Setup / inputs`, `Expected`). Every other table (the "checked and found safe" list, say)
  and everything outside tables is ignored. A pipe inside a backtick span does not end a cell
  and `\\|` is a literal pipe, so what `rr gaps` writes reads back unchanged;
* YAML (`.yaml`/`.yml`): `findings:` (and optionally `gap_tests:`) lists, or a bare list of
  findings;
* JSON (`.json`): the normalised file this module writes (`riskrated.findings/1`).

Malformed input is an error that names the file and line; nothing is guessed.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import yaml

from .model import (
    KINDS,
    SCHEMA,
    SEVERITIES,
    TEXT_MAX,
    TITLE_MAX,
    Finding,
    FindingsData,
    GapTest,
    Location,
    ReportError,
    ReportSource,
    bound,
)

MAX_REPORT_BYTES = 8 * 1024 * 1024
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_TOKEN_ID_RE = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*-\d+")
_TEST_NAME_RE = re.compile(r"^[A-Za-z_]\w*(\[.*\])?$", re.DOTALL)
_TEST_LABEL_RE = re.compile(r"^([A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)*-\d+)\b")
_SEV_RE = re.compile(
    r"^[\s*_`]*(critical|high|medium|moderate|low|informational|info)\b", re.IGNORECASE
)
_SEV_ALIASES = {"moderate": "medium", "informational": "info"}
_FENCE_RE = re.compile(r"^\s*(```|~~~)")
_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.*?)\s*#*\s*$")
_SEPARATOR_RE = re.compile(r"^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)*\|?\s*$")
_SPAN_RE = re.compile(r"`([^`]+)`")
_PREFIX_RE = re.compile(r"`([A-Za-z0-9_.-]+/)`\s*=\s*`([^`]+)`")
_LINES = r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*"
_LOC_RE = re.compile(rf"^(?P<path>[\w.@+/-]+?)(?::(?P<lines>{_LINES}))?$")
_CONT_RE = re.compile(rf"^:(?P<lines>{_LINES})$")
_CODE_EXTS = frozenset({
    "py", "rs", "ts", "tsx", "js", "jsx", "go", "java", "kt", "rb", "php", "cs", "c", "h", "cpp",
    "yaml", "yml", "toml", "json", "md", "sh", "cfg", "ini", "sql", "html", "css", "tf", "lock",
    "example", "env", "txt",
})
_NON_TITLE = frozenset({
    "evidence", "why unconfirmed", "gap", "gaps", "next step", "status", "fix", "remediation",
    "recommendation", "recommendations",
})


# --------------------------------------------------------------------------- reading


def read_bytes(path: Path) -> bytes:
    if not path.is_file():
        raise ReportError(path, None, "review report not found (check `[findings] reports`)")
    raw = path.read_bytes()
    if len(raw) > MAX_REPORT_BYTES:
        raise ReportError(path, None, f"report larger than {MAX_REPORT_BYTES} bytes")
    return raw


def parse_report(path: Path, label: str) -> FindingsData:
    """Parse one report. `label` is how findings name it as `source_report` (project-relative,
    posix, or the path as given when the report lies outside the project)."""
    raw = read_bytes(path)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReportError(path, None, f"not valid UTF-8: {exc}") from exc
    source = ReportSource(label, hashlib.sha256(raw).hexdigest())
    suffix = path.suffix.lower()
    if suffix in (".md", ".markdown", ".txt"):
        findings, tests, warnings = _parse_markdown(path, label, text)
        return FindingsData((source,), findings, tests, warnings)
    if suffix in (".yaml", ".yml"):
        findings, tests = _parse_yaml(path, label, text)
        return FindingsData((source,), findings, tests)
    if suffix == ".json":
        return _parse_json(path, source, text)
    raise ReportError(
        path, None,
        f"unsupported report type {suffix or '(no suffix)'!r}: use .md (review tables), "
        f".yaml/.yml (a `findings:` list) or .json (the file `rr findings import` writes)",
    )


def merge(parts: Iterable[FindingsData]) -> FindingsData:
    """Concatenate parsed reports; the same (report, id) twice is an error."""
    sources: list[ReportSource] = []
    findings: list[Finding] = []
    tests: list[GapTest] = []
    warnings: list[str] = []
    seen: dict[tuple[str, str], Finding] = {}
    for part in parts:
        for source in part.sources:
            if all(s.path != source.path for s in sources):
                sources.append(source)
        for finding in part.findings:
            first = seen.get(finding.key())
            if first is not None:
                raise ReportError(
                    finding.source_report, finding.source_line or None,
                    f"finding {finding.id} is defined twice (first at line {first.source_line}); "
                    f"a finding id must be unique within a report",
                )
            seen[finding.key()] = finding
            findings.append(finding)
        tests.extend(part.gap_tests)
        warnings.extend(part.warnings)
    return FindingsData(tuple(sources), tuple(findings), tuple(tests), tuple(warnings))


# --------------------------------------------------------------------------- markdown tables


def _split(line: str, *, code_aware: bool) -> list[str]:
    raw = line.strip()
    body = raw[1:] if raw.startswith("|") else raw
    cells: list[str] = []
    cur: list[str] = []
    in_code = False
    i = 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body) and body[i + 1] == "|":
            cur.append("|")
            i += 2
            continue
        if ch == "`" and code_aware:
            in_code = not in_code
        if ch == "|" and not in_code:
            cells.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    cells.append("".join(cur))
    if raw.endswith("|") and not raw.endswith("\\|") and cells and not cells[-1].strip():
        cells.pop()
    return cells


def _cells(line: str, width: int) -> list[str] | None:
    for code_aware in (True, False):
        cells = _split(line, code_aware=code_aware)
        if len(cells) == width:
            return cells
    return None


def _clean(cell: str) -> str:
    return " ".join(re.sub(r"<br\s*/?>", " ", cell, flags=re.IGNORECASE).split())


def _plain(cell: str) -> str:
    return re.sub(r"[*`]", "", _clean(cell)).strip()


def _norm(header: str) -> str:
    return re.sub(r"[*`_]", "", header).strip().lower()


def _tables(lines: list[str]) -> Iterator[tuple[str, int, list[str], list[tuple[int, str]]]]:
    """(nearest heading, header line number, header line, [(line number, line)]) per table."""
    heading = ""
    in_fence = False
    i = 0
    while i < len(lines):
        line = lines[i]
        if _FENCE_RE.match(line):
            in_fence = not in_fence
        elif not in_fence:
            m = _HEADING_RE.match(line)
            if m:
                heading = m.group(1)
            elif (
                line.lstrip().startswith("|")
                and i + 1 < len(lines)
                and "-" in lines[i + 1]
                and _SEPARATOR_RE.match(lines[i + 1])
            ):
                start = i
                i += 2
                body: list[tuple[int, str]] = []
                while i < len(lines) and lines[i].lstrip().startswith("|"):
                    body.append((i + 1, lines[i]))
                    i += 1
                yield heading, start + 1, [lines[start]], body
                continue
        i += 1


def _prefix_map(lines: list[str]) -> dict[str, str]:
    prefixes: dict[str, str] = {}
    for line in lines:
        if "prefix" in line.lower():
            for m in _PREFIX_RE.finditer(line):
                prefixes[m.group(1)] = m.group(2)
    return prefixes


def _expand(path: str, prefixes: dict[str, str]) -> str:
    for key, value in prefixes.items():
        if path.startswith(key):
            return value + path[len(key):]
    return path


def _line_ranges(spec: str) -> list[tuple[int, int | None]]:
    out: list[tuple[int, int | None]] = []
    for part in spec.split(","):
        a, _, b = part.partition("-")
        out.append((int(a), int(b) if b else None))
    return out


def _is_path(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    if "." not in name.strip("."):
        return False
    ext = name.rsplit(".", 1)[-1].lower()
    return "/" in path or ext in _CODE_EXTS


def locations_of(cell: str, prefixes: dict[str, str]) -> tuple[Location, ...]:
    """Paths (and line ranges) named by the backtick spans of a File:line cell."""
    out: list[Location] = []
    last: str | None = None
    for span in _SPAN_RE.findall(cell):
        span = span.strip()
        cont = _CONT_RE.match(span)
        if cont and last is not None:
            out.extend(Location(last, a, b) for a, b in _line_ranges(cont.group("lines")))
            continue
        m = _LOC_RE.match(span)
        if not m or not _is_path(m.group("path")):
            continue
        last = _expand(m.group("path"), prefixes)
        if m.group("lines"):
            out.extend(Location(last, a, b) for a, b in _line_ranges(m.group("lines")))
        else:
            out.append(Location(last))
    seen: set[Location] = set()
    unique = [loc for loc in out if not (loc in seen or seen.add(loc))]  # type: ignore[func-returns-value]
    return tuple(unique)


def severity_of(cell: str) -> tuple[str | None, str]:
    m = _SEV_RE.match(cell)
    if not m:
        return None, bound(_plain(cell), 200)
    word = m.group(1).lower()
    return _SEV_ALIASES.get(word, word), bound(_plain(cell[m.end():]), 200)


def split_title(cell: str) -> tuple[str, str]:
    """A leading **bold** phrase is the title and the rest the summary; else the whole cell."""
    text = _clean(cell)
    m = re.match(r"^\*\*(.+?)\*\*\s*(.*)$", text)
    if m:
        return bound(m.group(1).strip().rstrip(".").strip(), TITLE_MAX), bound(m.group(2), TEXT_MAX)
    if len(text) <= TITLE_MAX:
        return text, ""
    cut = text.find(". ", 20, TITLE_MAX)
    head = text[: cut + 1] if cut != -1 else text
    return bound(head, TITLE_MAX), bound(text, TEXT_MAX)


def _parse_markdown(
    path: Path, label: str, text: str
) -> tuple[tuple[Finding, ...], tuple[GapTest, ...], tuple[str, ...]]:
    lines = text.splitlines()
    prefixes = _prefix_map(lines)
    findings: list[Finding] = []
    tests: list[GapTest] = []
    for heading, header_line, header_lines, body in _tables(lines):
        header = [_norm(h) for h in _split(header_lines[0], code_aware=True)]
        if "id" in header and ("sev" in header or "severity" in header):
            findings.extend(
                _finding_rows(path, label, heading, header_line, header, body, prefixes)
            )
        elif header and header[0].startswith("test") and "isolates" in header:
            tests.extend(_gap_rows(path, label, header_line, header, body))
    return tuple(findings), tuple(tests), ()


def _finding_rows(
    path: Path, label: str, heading: str, header_line: int, header: list[str],
    body: list[tuple[int, str]], prefixes: dict[str, str],
) -> list[Finding]:
    i_id = header.index("id")
    i_sev = header.index("sev") if "sev" in header else header.index("severity")
    i_loc = next(
        (i for i, h in enumerate(header) if h.startswith("file") or h in ("location", "where")),
        None,
    )
    i_fix = next((i for i, h in enumerate(header) if h in ("fix", "remediation")), None)
    used = {i_id, i_sev, i_loc, i_fix}
    i_title = next(
        (i for i, h in enumerate(header) if i not in used and h not in _NON_TITLE), None
    )
    suspected = "suspected" in heading.lower() or any(
        "unconfirmed" in h or "suspected" in h for h in header
    )
    out: list[Finding] = []
    seen: dict[str, int] = {}
    for number, line in body:
        cells = _cells(line, len(header))
        if cells is None:
            raise ReportError(
                path, number,
                f"finding table row has {len(_split(line, code_aware=True))} cells but the "
                f"header (line {header_line}) has {len(header)}; escape a literal `|` as `\\|`",
            )
        fid = _plain(cells[i_id])
        if not _ID_RE.match(fid):
            raise ReportError(
                path, number,
                f"finding id {bound(fid, 40)!r} is not an id like F-01 (letters, digits, "
                f"`.`, `_`, `-`; at most 64 characters, no spaces)",
            )
        if fid in seen:
            raise ReportError(
                path, number, f"finding {fid} is defined twice (first at line {seen[fid]})"
            )
        seen[fid] = number
        severity, note = severity_of(cells[i_sev])
        loc_cell = cells[i_loc] if i_loc is not None else ""
        title, summary = split_title(cells[i_title]) if i_title is not None else (fid, "")
        out.append(Finding(
            id=fid,
            title=title or fid,
            kind="suspected" if suspected else "confirmed",
            severity=severity,
            severity_note=note,
            file_line=bound(_clean(loc_cell), 300),
            locations=locations_of(loc_cell, prefixes),
            summary=summary,
            fix=bound(_clean(cells[i_fix]), TEXT_MAX) if i_fix is not None else "",
            source_report=label,
            source_line=number,
        ))
    return out


def _gap_rows(
    path: Path, label: str, header_line: int, header: list[str], body: list[tuple[int, str]]
) -> list[GapTest]:
    i_iso = header.index("isolates")
    i_setup = next((i for i, h in enumerate(header) if h.startswith("setup") or "input" in h), None)
    i_exp = next((i for i, h in enumerate(header) if h.startswith("expected")), None)
    out: list[GapTest] = []
    for number, line in body:
        cells = _cells(line, len(header))
        if cells is None:
            raise ReportError(
                path, number,
                f"gap-list row has {len(_split(line, code_aware=True))} cells but the header "
                f"(line {header_line}) has {len(header)}; escape a literal `|` as `\\|`",
            )
        label_id, name = _test_cell(path, number, cells[0])
        out.append(GapTest(
            test=name,
            isolates=_isolates(cells[i_iso]),
            setup=bound(_clean(cells[i_setup]), TEXT_MAX) if i_setup is not None else "",
            expected=bound(_clean(cells[i_exp]), TEXT_MAX) if i_exp is not None else "",
            id=label_id,
            source_report=label,
            source_line=number,
        ))
    return out


def _test_cell(path: Path, number: int, cell: str) -> tuple[str, str]:
    text = _clean(cell)
    label_id = ""
    m = _TEST_LABEL_RE.match(text.lstrip("*` "))
    if m:
        label_id = m.group(1)
    spans = _SPAN_RE.findall(text)
    name = spans[-1].strip() if spans else text[len(label_id):].strip(" *`")
    if not _TEST_NAME_RE.match(name):
        raise ReportError(
            path, number,
            f"gap-list test cell {bound(text, 60)!r} has no test name; write it like "
            f"`T-SEC-1 \\`test_something\\`` (a python identifier, optionally with [params])",
        )
    return label_id, name


def _isolates(cell: str) -> tuple[str, ...]:
    ids: list[str] = []
    for token in _TOKEN_ID_RE.findall(re.sub(r"[*`]", " ", cell)):
        if token not in ids:
            ids.append(token)
    return tuple(ids)


# --------------------------------------------------------------------------- YAML


def _plain_yaml(path: Path, text: str) -> Any:
    loader = yaml.SafeLoader(text)
    try:
        node = loader.get_single_node()
        if node is None:
            raise ReportError(path, None, "report is empty")
        seen: set[int] = set()
        stack: list[yaml.Node] = [node]
        while stack:
            current = stack.pop()
            if id(current) in seen:
                raise ReportError(
                    path, current.start_mark.line + 1, "YAML anchors and aliases are not supported"
                )
            seen.add(id(current))
            if isinstance(current, yaml.MappingNode):
                keys: set[tuple[str, str]] = set()
                for key_node, value_node in current.value:
                    if isinstance(key_node, yaml.ScalarNode):
                        marker = (key_node.tag, key_node.value)
                        if marker in keys:
                            raise ReportError(
                                path, key_node.start_mark.line + 1,
                                f"duplicate key {key_node.value!r}",
                            )
                        keys.add(marker)
                    stack.append(value_node)
            elif isinstance(current, yaml.SequenceNode):
                stack.extend(current.value)
        return loader.construct_document(node), node
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        raise ReportError(
            path, mark.line + 1 if mark is not None else None,
            f"invalid YAML: {getattr(exc, 'problem', None) or exc}",
        ) from exc
    finally:
        loader.dispose()


def _item_lines(node: yaml.Node, key: str | None) -> list[int]:
    target = node
    if key is not None and isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            if isinstance(k, yaml.ScalarNode) and k.value == key:
                target = v
                break
        else:
            return []
    if isinstance(target, yaml.SequenceNode):
        return [item.start_mark.line + 1 for item in target.value]
    return []


def _str_field(path: Path, line: int, where: str, obj: dict[str, Any], key: str,
               *, required: bool = False, limit: int = TEXT_MAX) -> str:
    value = obj.get(key)
    if value is None:
        if required:
            raise ReportError(path, line, f"{where} needs `{key}`")
        return ""
    if not isinstance(value, str) or (required and not value.strip()):
        raise ReportError(
            path, line, f"{where}: `{key}` must be a string, got {bound(repr(value), 60)}"
        )
    return bound(value, limit)


def _check_keys(
    path: Path, line: int, where: str, obj: object, allowed: set[str]
) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ReportError(path, line, f"{where} must be a mapping")
    unknown = sorted(str(k) for k in obj if k not in allowed)
    if unknown:
        raise ReportError(
            path, line,
            f"{where}: unknown key(s) {', '.join(unknown)} (allowed: {', '.join(sorted(allowed))})",
        )
    return obj


def _yaml_location(path: Path, line: int, where: str, value: object) -> tuple[Location, ...]:
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list) or not all(isinstance(i, str) for i in items):
        raise ReportError(path, line, f"{where}: `location` must be a string or a list of strings")
    out: list[Location] = []
    for item in items:
        m = _LOC_RE.match(item.strip())
        if not m or not _is_path(m.group("path")):
            raise ReportError(
                path, line,
                f"{where}: location {bound(item, 60)!r} is not `path` or `path:line[-end]`",
            )
        if m.group("lines"):
            out.extend(Location(m.group("path"), a, b) for a, b in _line_ranges(m.group("lines")))
        else:
            out.append(Location(m.group("path")))
    return tuple(out)


def _parse_yaml(
    path: Path, label: str, text: str
) -> tuple[tuple[Finding, ...], tuple[GapTest, ...]]:
    data, node = _plain_yaml(path, text)
    tests_raw: object = []
    if isinstance(data, dict):
        _check_keys(path, node.start_mark.line + 1, "report", data, {"findings", "gap_tests"})
        findings_raw = data.get("findings", [])
        tests_raw = data.get("gap_tests", [])
        finding_lines = _item_lines(node, "findings")
        test_lines = _item_lines(node, "gap_tests")
    else:
        findings_raw = data
        finding_lines = _item_lines(node, None)
        test_lines = []
    if not isinstance(findings_raw, list) or not isinstance(tests_raw, list):
        raise ReportError(path, node.start_mark.line + 1,
                          "`findings` and `gap_tests` must be lists")
    findings: list[Finding] = []
    seen: dict[str, int] = {}
    for index, raw in enumerate(findings_raw):
        line = finding_lines[index] if index < len(finding_lines) else 1
        where = f"findings[{index}]"
        obj = _check_keys(path, line, where, raw, {
            "id", "title", "summary", "severity", "kind", "location", "fix",
        })
        fid = _str_field(path, line, where, obj, "id", required=True, limit=64)
        if not _ID_RE.match(fid):
            raise ReportError(
                path, line, f"{where}: id {bound(fid, 40)!r} is not an id like F-01"
            )
        if fid in seen:
            raise ReportError(
                path, line, f"finding {fid} is defined twice (first at line {seen[fid]})"
            )
        seen[fid] = line
        kind = obj.get("kind", "confirmed")
        if kind not in KINDS:
            raise ReportError(path, line, f"{where}: `kind` must be one of {', '.join(KINDS)}")
        severity = obj.get("severity")
        note = ""
        if severity is not None:
            if not isinstance(severity, str):
                raise ReportError(path, line, f"{where}: `severity` must be a string")
            severity, note = severity_of(severity)
            if severity is None:
                raise ReportError(
                    path, line,
                    f"{where}: `severity` must start with one of {', '.join(SEVERITIES)}",
                )
        locations = (
            _yaml_location(path, line, where, obj["location"]) if "location" in obj else ()
        )
        findings.append(Finding(
            id=fid,
            title=_str_field(path, line, where, obj, "title", required=True, limit=TITLE_MAX),
            kind=str(kind),
            severity=severity,
            severity_note=note,
            file_line=", ".join(loc.text() for loc in locations),
            locations=locations,
            summary=_str_field(path, line, where, obj, "summary"),
            fix=_str_field(path, line, where, obj, "fix"),
            source_report=label,
            source_line=line,
        ))
    tests: list[GapTest] = []
    for index, raw in enumerate(tests_raw):
        line = test_lines[index] if index < len(test_lines) else 1
        where = f"gap_tests[{index}]"
        obj = _check_keys(path, line, where, raw, {"id", "test", "isolates", "setup", "expected"})
        name = _str_field(path, line, where, obj, "test", required=True)
        if not _TEST_NAME_RE.match(name):
            raise ReportError(path, line, f"{where}: `test` {bound(name, 40)!r} is not a test name")
        isolates = obj.get("isolates", [])
        if isinstance(isolates, str):
            isolates = [isolates]
        if not isinstance(isolates, list) or not all(isinstance(i, str) for i in isolates):
            raise ReportError(
                path, line, f"{where}: `isolates` must be a string or list of strings"
            )
        tests.append(GapTest(
            test=name,
            isolates=tuple(dict.fromkeys(str(i).strip() for i in isolates)),
            setup=_str_field(path, line, where, obj, "setup"),
            expected=_str_field(path, line, where, obj, "expected"),
            id=_str_field(path, line, where, obj, "id", limit=64),
            source_report=label,
            source_line=line,
        ))
    return tuple(findings), tuple(tests)


# --------------------------------------------------------------------------- normalised JSON


def _finding_json(f: Finding) -> dict[str, Any]:
    return {
        "id": f.id,
        "kind": f.kind,
        "severity": f.severity,
        "severity_note": f.severity_note,
        "title": f.title,
        "summary": f.summary,
        "file_line": f.file_line,
        "locations": [
            {"path": loc.path, "line": loc.line, "end_line": loc.end_line} for loc in f.locations
        ],
        "fix": f.fix,
        "source_report": f.source_report,
        "source_line": f.source_line,
    }


def _test_json(t: GapTest) -> dict[str, Any]:
    return {
        "id": t.id,
        "test": t.test,
        "isolates": list(t.isolates),
        "setup": t.setup,
        "expected": t.expected,
        "source_report": t.source_report,
        "source_line": t.source_line,
    }


def to_json(data: FindingsData) -> str:
    """Deterministic: no timestamps, no absolute paths of this machine for in-project reports."""
    payload = {
        "schema": SCHEMA,
        "reports": [{"path": s.path, "sha256": s.sha256} for s in data.sources],
        "findings": [_finding_json(f) for f in data.findings],
        "gap_tests": [_test_json(t) for t in data.gap_tests],
    }
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _parse_json(path: Path, source: ReportSource, text: str) -> FindingsData:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ReportError(path, exc.lineno, f"invalid JSON: {exc.msg}") from exc
    if not isinstance(payload, dict) or payload.get("schema") != SCHEMA:
        raise ReportError(
            path, None,
            f"not a normalised findings file (expected schema {SCHEMA!r}; "
            f"write one with `rr findings import`)",
        )
    _check_keys(path, 1, "findings file", payload, {"schema", "reports", "findings", "gap_tests"})
    sources: list[ReportSource] = []
    for index, r in enumerate(payload.get("reports", [])):
        obj = _check_keys(path, 1, f"reports[{index}]", r, {"path", "sha256"})
        sources.append(ReportSource(
            _str_field(path, 1, f"reports[{index}]", obj, "path", required=True, limit=500),
            _str_field(path, 1, f"reports[{index}]", obj, "sha256", required=True, limit=64),
        ))
    findings: list[Finding] = []
    for index, raw in enumerate(payload.get("findings", [])):
        where = f"findings[{index}]"
        obj = _check_keys(path, 1, where, raw, {
            "id", "kind", "severity", "severity_note", "title", "summary", "file_line",
            "locations", "fix", "source_report", "source_line",
        })
        severity = obj.get("severity")
        if severity is not None and severity not in SEVERITIES:
            raise ReportError(
                path, 1, f"{where}: `severity` must be one of {', '.join(SEVERITIES)}"
            )
        if obj.get("kind", "confirmed") not in KINDS:
            raise ReportError(path, 1, f"{where}: `kind` must be one of {', '.join(KINDS)}")
        locs: list[Location] = []
        for loc in obj.get("locations", []):
            lo = _check_keys(path, 1, f"{where}.locations", loc, {"path", "line", "end_line"})
            locs.append(Location(
                _str_field(path, 1, where, lo, "path", required=True, limit=500),
                lo.get("line"), lo.get("end_line"),
            ))
        line_no = obj.get("source_line", 0)
        findings.append(Finding(
            id=_str_field(path, 1, where, obj, "id", required=True, limit=64),
            title=_str_field(path, 1, where, obj, "title", required=True, limit=TITLE_MAX),
            kind=obj.get("kind", "confirmed"),
            severity=severity,
            severity_note=_str_field(path, 1, where, obj, "severity_note", limit=200),
            file_line=_str_field(path, 1, where, obj, "file_line", limit=300),
            locations=tuple(locs),
            summary=_str_field(path, 1, where, obj, "summary"),
            fix=_str_field(path, 1, where, obj, "fix"),
            source_report=_str_field(
                path, 1, where, obj, "source_report", required=True, limit=500
            ),
            source_line=line_no if isinstance(line_no, int) else 0,
        ))
    tests: list[GapTest] = []
    for index, raw in enumerate(payload.get("gap_tests", [])):
        where = f"gap_tests[{index}]"
        obj = _check_keys(path, 1, where, raw, {
            "id", "test", "isolates", "setup", "expected", "source_report", "source_line",
        })
        isolates = obj.get("isolates", [])
        if not isinstance(isolates, list) or not all(isinstance(i, str) for i in isolates):
            raise ReportError(path, 1, f"{where}: `isolates` must be a list of strings")
        line_no = obj.get("source_line", 0)
        tests.append(GapTest(
            test=_str_field(path, 1, where, obj, "test", required=True),
            isolates=tuple(isolates),
            setup=_str_field(path, 1, where, obj, "setup"),
            expected=_str_field(path, 1, where, obj, "expected"),
            id=_str_field(path, 1, where, obj, "id", limit=64),
            source_report=_str_field(path, 1, where, obj, "source_report", limit=500),
            source_line=line_no if isinstance(line_no, int) else 0,
        ))
    return FindingsData(tuple(sources) or (source,), tuple(findings), tuple(tests))
