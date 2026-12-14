"""Text, Markdown and JSON renderers for `rr vv check` and `rr vv compare`.

Deterministic: findings are sorted, no timestamps, no absolute paths.
"""

from __future__ import annotations

import json
from typing import Any

from riskrated.vvtags import SCHEMA_STATUS
from riskrated.vvtags.exchange import CompareReport
from riskrated.vvtags.model import (
    ERROR,
    INFO,
    SCHEMA,
    SCHEMA_VERSION,
    SEVERITIES,
    WARN,
    CheckResult,
    Finding,
)

NOTICE = (
    "riskrated is an aid for software and operations auditors. This is a static cross-check of "
    "tags against the register, requirements, decision lock and a static call index: it reads "
    "source, never runs it. A tag that reaches its target statically says the test appears to "
    "reach the code, not that it checks anything; an agreement report says two descriptions of a "
    "decision agree, not that either is right, and counts as independent only if the harness "
    "tables were written by someone other than the author of the code under test (plan 07; "
    "with one human on the project, O8, treat them as not independent). Analyzer extraction "
    "errors are invisible to this comparison: the lock's expressions come from riskrated's own "
    "analyzer, so a decision it mis-reads (a missed condition, a wrong operator) is compared as "
    "if it were right; only a disagreement between that extraction and the harness's separately "
    "written table can show it. Nothing here is a compliance, certification or regulatory "
    "statement."
)


def check_json(result: CheckResult) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "schema_status": SCHEMA_STATUS,
        "notice": NOTICE,
        "files_scanned": result.files_scanned,
        "tags": result.tags,
        "refs": result.refs,
        "counts": {s: result.count(s) for s in SEVERITIES},
        "by_code": result.by_code(),
        "summary": result.summary,
        "findings": [f.to_json() for f in result.findings],
        "claims": [c.to_json() for c in result.claims],
        "reach": [
            {"test": r.test, "target": r.target, "verdict": r.verdict, "detail": r.detail}
            for r in result.reaches
        ],
    }


def dumps(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent=2, sort_keys=False) + "\n"


def _line(f: Finding) -> str:
    return f"{f.severity.upper():5} {f.code:24} {f.location()}  {f.message}"


def check_text(result: CheckResult, limit: int = 0, quiet_info: bool = True) -> str:
    out = [
        f"rr vv check: {result.files_scanned} file(s), {result.tags} tag(s), {result.refs} id(s); "
        f"{result.count(ERROR)} error(s), {result.count(WARN)} warning(s), "
        f"{result.count(INFO)} note(s)",
        f"note: {NOTICE}",
    ]
    shown = [f for f in result.findings if not (quiet_info and f.severity == INFO)]
    for f in shown[: limit or None]:
        out.append(_line(f))
    if limit and len(shown) > limit:
        out.append(f"... {len(shown) - limit} more (use --format json or --out for all)")
    if quiet_info and result.count(INFO):
        out.append(f"({result.count(INFO)} informational note(s) hidden; --verbose shows them)")
    s = result.summary
    out.append(f"claims: {s.get('claims_by_status', {})}")
    out.append(f"static reach: {s.get('reach_verdicts', {})}")
    return "\n".join(out)


def check_markdown(result: CheckResult, title: str = "vv tag cross-check") -> str:
    s = result.summary
    lines = [
        f"# {title}",
        "",
        f"> {NOTICE}",
        "",
        f"* files scanned: {result.files_scanned}",
        f"* tags: {result.tags} (ids: {result.refs})",
        f"* findings: {result.count(ERROR)} error, {result.count(WARN)} warn, "
        f"{result.count(INFO)} info",
        f"* claims by status: `{json.dumps(s.get('claims_by_status', {}))}`",
        f"* static reach verdicts: `{json.dumps(s.get('reach_verdicts', {}))}`",
        "",
        "## Findings by code",
        "",
        "| code | count |",
        "| --- | ---: |",
    ]
    for code, n in result.by_code().items():
        lines.append(f"| `{code}` | {n} |")
    for sev in SEVERITIES:
        items = [f for f in result.findings if f.severity == sev]
        if not items:
            continue
        lines += ["", f"## {sev} ({len(items)})", ""]
        lines += ["| code | location | message |", "| --- | --- | --- |"]
        for f in items[:200]:
            msg = f.message.replace("|", "\\|").replace("\n", " ")
            lines.append(f"| `{f.code}` | {f.location()} | {msg} |")
        if len(items) > 200:
            lines.append(f"| | | ... {len(items) - 200} more in the JSON report |")
    return "\n".join(lines) + "\n"


# ---- compare ---------------------------------------------------------------------------------


def compare_json(report: CompareReport) -> dict[str, Any]:
    doc = report.to_json()
    return {
        "format": doc["format"],
        "notice": NOTICE,
        **{k: v for k, v in doc.items() if k != "format"},
    }


def compare_text(report: CompareReport, verbose: bool = False) -> str:
    c = report.counts()
    out = [
        f"rr vv compare: {len(report.comparisons)} harness decision(s) against "
        f"{report.lock_decisions} lock decision(s): {c['agree']} agree, "
        f"{c['agree-with-notes']} agree with notes, {c['disagree']} disagree, "
        f"{c['unmatched']} unmatched",
        f"note: {NOTICE}",
        f"emitter: {json.dumps(report.emitter, sort_keys=True)}",
    ]
    for d in report.comparisons:
        out.append(
            f"{d.status.upper():17} {d.harness_id} <-> {d.rr_id or '-'} (matched by {d.matched_by})"
        )
        for f in d.findings:
            if f.severity == INFO and not verbose:
                continue
            out.append(f"    {f.severity:5} {f.code}: {f.message}")
    return "\n".join(out)


def compare_markdown(report: CompareReport, title: str = "harness agreement report") -> str:
    c = report.counts()
    lines = [
        f"# {title}",
        "",
        f"> {NOTICE}",
        "",
        f"* harness decisions: {len(report.comparisons)}; lock decisions: {report.lock_decisions}",
        f"* agree: {c['agree']}; agree with notes: {c['agree-with-notes']}; "
        f"disagree: {c['disagree']}; unmatched: {c['unmatched']}",
        f"* emitter: `{json.dumps(report.emitter, sort_keys=True)}`",
        "",
        "| harness id | lock decision | matched by | status |",
        "| --- | --- | --- | --- |",
    ]
    for d in report.comparisons:
        lines.append(f"| {d.harness_id} | `{d.rr_id or '-'}` | {d.matched_by} | **{d.status}** |")
    for d in report.comparisons:
        lines += ["", f"## {d.harness_id} -> `{d.rr_id or 'no match'}` ({d.status})", ""]
        lines.append(f"* harness table hash: `{d.harness_hash}`")
        if d.rr_id:
            lines.append(f"* lock table hash (lock condition order): `{d.rr_table_hash}`")
            lines.append(f"* lock source hash (`rr-expr-v1`, not comparable): `{d.rr_source_hash}`")
            lines.append(
                "* condition alignment (lock -> harness): "
                + ", ".join(f"{k}->{v}" for k, v in d.alignment.items())
                + f" ({d.alignments_found} consistent order(s))"
            )
        if d.row_vectors:
            lines += ["", "| row | tag | values | realises |", "| --- | --- | --- | --- |"]
            for r in d.row_vectors:
                realised = r["vector"] or (
                    f"non-feasible ({r['non_feasible_vector']})"
                    if r["non_feasible_vector"]
                    else "(feasible, not selected)"
                )
                lines.append(f"| {r['label']} | {r['tag'] or ''} | `{r['values']}` | {realised} |")
        if d.pairs:
            lines += [
                "",
                "| condition | true vector | false vector | both realised by harness |",
                "| --- | --- | --- | --- |",
            ]
            for p in d.pairs:
                lines.append(
                    f"| {p['condition']} | {p['true_vector']} "
                    f"({', '.join(p['harness_rows_true']) or '-'}) "
                    f"| {p['false_vector']} ({', '.join(p['harness_rows_false']) or '-'}) "
                    f"| {'yes' if p['both_realised'] else 'no'} |"
                )
        if d.findings:
            lines.append("")
            for f in d.findings:
                lines.append(f"* **{f.severity}** `{f.code}`: {f.message}")
    return "\n".join(lines) + "\n"
