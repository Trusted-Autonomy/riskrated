"""Write a CiReport as Markdown, JUnit XML, SARIF 2.1.0, GitLab Code Quality and JSON."""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import quote
from xml.etree import ElementTree as ET

from .model import CiReport, Finding

MARKER = "<!-- riskrated-ci -->"
DISCLAIMER = (
    "riskrated reports what its checks found in this repository. It is evidence for a reviewer, "
    "not a compliance, certification or legal-advice statement."
)
FILENAMES = {
    "json": "ci-result.json",
    "md": "summary.md",
    "junit": "junit.xml",
    "sarif": "results.sarif",
    "gitlab-codequality": "gl-code-quality-report.json",
}
_MAX_LISTED = 30


def _code(text: str) -> str:
    """`text` inside a code span: a backtick cannot be escaped there, so it is swapped for `'`."""
    return "`" + _esc_lines(text).replace("`", "'") + "`"


def _loc(f: Finding) -> str:
    if f.file is None:
        return ""
    return _code(f"{f.file}:{f.line}" if f.line else f.file)


def _esc_lines(text: str) -> str:
    return " ".join(text.splitlines()) if text else text


_MD_SPECIAL = {c: "\\" + c for c in "\\|`[]<>&"}
# A backslash before `@` is not known to stop GitHub's mention filter, so a zero-width space
# follows it: `@name` no longer parses as a mention and still reads the same. [UNVERIFIED]
_MD_SPECIAL["@"] = "\\@\u200b"
_MD_TABLE = str.maketrans(_MD_SPECIAL)


def _esc(text: str) -> str:
    """Text a check took from the repository (a failing test's name, a message, a path) shown as
    plain Markdown: no code span, link, image, HTML tag, entity, table cell break or @mention can
    be made from it. Only the Markdown rendering uses this; JSON, JUnit and SARIF stay raw."""
    return _esc_lines(text).translate(_MD_TABLE)


_XML_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _xml(text: str) -> str:
    """Text for JUnit: the C0 control characters XML 1.0 cannot carry are dropped (JSON and SARIF
    keep the text as it is)."""
    return _XML_ILLEGAL.sub("", text)


def render_markdown(r: CiReport) -> str:
    title = {"pr": "pull request", "gate": "publish gate"}[r.mode]
    lines = [MARKER, f"## riskrated {title}: {r.verdict}", ""]
    counts = r.to_dict()["counts"]
    scope = (
        f"{r.changed_files} file(s) changed against {_code(r.base or '')}; "
        if r.mode == "pr"
        else "whole repository; "
    )
    lines.append(
        f"{scope}{counts['blocking']} blocking, {counts['other']} other, "
        f"{counts['accepted']} accepted by the ratchet. Commit `{r.sha[:12]}`, "
        f"stage `{r.stage}`, rule `fail_on = {r.fail_on}`."
    )
    if r.new_waivers is not None:
        lines += ["", f"new waivers: {len(r.new_waivers)}"]
        for w in r.new_waivers[:_MAX_LISTED]:
            lines.append(
                f"- {_code(w['gap'])} until {_esc(w['expires'])}, by {_esc(w['reviewer'])} "
                f"({_code(w['file'])}): {_esc(w['reason'])}"
            )
        if len(r.new_waivers) > _MAX_LISTED:
            lines.append(f"- ... and {len(r.new_waivers) - _MAX_LISTED} more in `ci-result.json`")
    if not r.enforced and r.blocking:
        lines += ["", "> The stage is `report-only`: findings are reported, the build passes."]
    lines += ["", "| step | result | findings | seconds |", "|---|---|---|---|"]
    for s in r.steps:
        state = "tool error" if s.errored else ("findings" if any(
            not f.accepted for f in s.findings) else "ok")
        lines.append(f"| {_esc(s.name)} | {state} | {len(s.findings)} | {s.seconds} |")
    for s in r.steps:
        for n in s.notes:
            if n.startswith("tool error"):
                lines += ["", f"**{_esc(s.name)}**: {_esc(n)}"]
    blocking = r.blocking
    if blocking:
        lines += ["", f"### Blocking ({len(blocking)})", ""]
        for f in blocking[:_MAX_LISTED]:
            where = f" {_loc(f)}" if f.file else ""
            lines.append(f"- **{_esc(f.gate)}**{where}: {_esc(f.message)}")
            lines += [f"  - {_esc(d)}" for d in f.detail]
        if len(blocking) > _MAX_LISTED:
            lines.append(f"- ... and {len(blocking) - _MAX_LISTED} more in `ci-result.json`")
    rest = [f for f in r.findings if not f.blocking]
    if rest:
        lines += ["", "<details>", f"<summary>Not blocking ({len(rest)})</summary>", ""]
        for f in rest[:_MAX_LISTED]:
            tag = "accepted" if f.accepted else "existing, not touched by this change"
            lines.append(f"- {_esc(f.gate)} ({tag}): {_esc(f.message)}")
            lines += [f"  - {_esc(d)}" for d in f.detail]
        if len(rest) > _MAX_LISTED:
            lines.append(f"- ... and {len(rest) - _MAX_LISTED} more in `ci-result.json`")
        lines += ["", "</details>"]
    lines += ["", f"<sub>{DISCLAIMER} riskrated {r.version}.</sub>", ""]
    return "\n".join(lines)


def render_junit(r: CiReport) -> str:
    root = ET.Element("testsuites", name="riskrated")
    for s in r.steps:
        suite = ET.SubElement(
            root, "testsuite", name=_xml(f"riskrated.{s.name}"), time=str(s.seconds),
            tests=str(max(len(s.findings), 1)),
            failures=str(sum(1 for f in s.findings if f.blocking)),
            errors=str(1 if s.errored else 0),
        )
        classname = _xml(f"riskrated.{s.name}")
        if s.errored:
            case = ET.SubElement(suite, "testcase", classname=classname, name="step")
            note = _xml(next((n for n in s.notes if n.startswith("tool error")), "tool error"))
            ET.SubElement(case, "error", message=note).text = note
            continue
        if not s.findings:
            ET.SubElement(suite, "testcase", classname=classname, name="no findings")
        for f in s.findings:
            case = ET.SubElement(suite, "testcase", classname=_xml(f"riskrated.{f.gate}"),
                                 name=_xml(f.message[:200]))
            if f.blocking:
                ET.SubElement(case, "failure", message=_xml(f.message[:200])).text = _xml(
                    f"{f.key}\n{f.file or ''}{':' + str(f.line) if f.line else ''}"
                )
            elif f.accepted:
                ET.SubElement(case, "skipped", message="accepted by the ratchet")
    ET.indent(root)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


def render_sarif(r: CiReport, fallback_file: str) -> str:
    gates = sorted({f.gate for f in r.findings})
    results = []
    for f in r.findings:
        results.append({
            "ruleId": f"riskrated/{f.gate}",
            "level": f.level,
            "message": {"text": f.message},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": quote(f.file or fallback_file, safe="/")},
                "region": {"startLine": max(f.line or 1, 1)},
            }}],
            "partialFingerprints": {"riskratedKey/v1": f.fingerprint},
            "properties": {"step": f.step, "row": f.row, "accepted": f.accepted,
                           "touched": f.touched, "blocking": f.blocking},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "riskrated", "version": r.version,
                "rules": [{"id": f"riskrated/{g}", "name": g,
                           "shortDescription": {"text": f"riskrated {g} check"}} for g in gates],
            }},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2) + "\n"


def render_codequality(r: CiReport, fallback_file: str) -> str:
    sev = {"error": "blocker", "warning": "minor", "note": "info"}
    items = [{
        "description": f.message,
        "check_name": f"riskrated/{f.gate}",
        "fingerprint": f.fingerprint,
        "severity": sev[f.level],
        "location": {"path": f.file or fallback_file, "lines": {"begin": f.line or 1}},
    } for f in r.findings]
    return json.dumps(items, indent=2) + "\n"


def write_all(
    r: CiReport, out_dir: Path, formats: tuple[str, ...], register_rel: str
) -> list[Path]:
    """Write `ci-result.json` (always) and each requested format. Returns the paths written."""
    out_dir.mkdir(parents=True, exist_ok=True)
    texts = {"json": json.dumps(r.to_dict(), indent=2) + "\n"}
    for fmt in formats:
        if fmt == "md":
            texts[fmt] = render_markdown(r)
        elif fmt == "junit":
            texts[fmt] = render_junit(r)
        elif fmt == "sarif":
            texts[fmt] = render_sarif(r, register_rel)
        elif fmt == "gitlab-codequality":
            texts[fmt] = render_codequality(r, register_rel)
    paths = []
    for fmt, text in texts.items():
        path = out_dir / FILENAMES[fmt]
        path.write_text(text, encoding="utf-8")
        paths.append(path)
    return paths
