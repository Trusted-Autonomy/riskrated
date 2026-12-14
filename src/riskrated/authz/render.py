"""Text and JSON output of `rr authz` / `rr check authz`. Sorted, no timestamps."""

from __future__ import annotations

import json
from typing import Any

from riskrated.authz.check import CheckResult, DecisionResult, Finding, vector_text
from riskrated.decisions.ir import render as render_expr

SCHEMA = "rr-authz"
SCHEMA_VERSION = 1
_MAX_TESTS = 3


def _tests(names: list[str]) -> str:
    shown = ", ".join(names[:_MAX_TESTS])
    return shown + (f" (+{len(names) - _MAX_TESTS} more)" if len(names) > _MAX_TESTS else "")


def _finding_line(f: Finding) -> str:
    if f.disposed:
        d = f.disposition or {}
        until = f", expires {d['expires']}" if "expires" in d else ""
        return (
            f"  DISPOSED {f.code}: {f.message}\n"
            f"      by {d.get('kind')} ({d.get('reviewer')}, {d.get('date')}, row "
            f"{d.get('register_row')}{until}) key `{f.key}`"
        )
    hint = f"  [disposition key `{f.key}`]" if f.key else ""
    return f"  FINDING {f.code}: {f.message}{hint}"


def _decision_text(res: DecisionResult, vectors: bool) -> list[str]:
    d = res.ident.decision
    ids = d.condition_ids
    lines = [f"authz decision {d.id}  {res.status}"]
    lines.append(f"  expression: {render_expr(d.expression, d.texts)}")
    lines.append(f"  identified by: {'; '.join(res.ident.reasons)}")
    result = res.analysis.result
    if result is None:
        lines.append(f"  not analyzable: {res.analysis.skipped_reason}")
    else:
        lines.append(
            f"  criterion {result.criterion_applied.value}, model {result.model.value}, "
            f"{len(result.selected)} required vector(s), "
            f"{sum(1 for r in res.required if r[3])} declared"
        )
    if vectors or res.status != "PASS":
        for cid, text in zip(ids, (c.normalized for c in d.conditions), strict=True):
            lines.append(f"  {cid} = {text}")
        if res.required:
            lines.append("  required vs declared:")
            for label, vec, feas, who in res.required:
                tail = f"declared by {_tests(who)}" if who else "MISSING"
                note = "" if feas == "feasible" else f" [{feas}]"
                lines.append(f"    {label}  {vector_text(vec, ids)}{note}  {tail}")
        if res.extra:
            lines.append("  declared, not in the required set (still count toward pairs):")
            for vec, who in res.extra:
                lines.append(f"    {vector_text(vec, ids)}  by {_tests(who)}")
        bad = [r for r in res.claims if not r.counts and r.status != "decision-level"]
        if bad:
            lines.append("  declared claims that do not count:")
            for r in bad:
                why = r.message or r.test_message
                lines.append(f"    {r.claim.where}  {why}")
        if res.conditions:
            lines.append("  independence pairs among the declared vectors:")
            for cond in res.conditions:
                if cond.covered and cond.pair is not None:
                    lines.append(
                        f"    {cond.condition}  covered  {cond.pair[0]}  /  {cond.pair[1]}"
                    )
                else:
                    lines.append(f"    {cond.condition}  UNCOVERED  {cond.reason}")
    for f in res.findings:
        lines.append(_finding_line(f))
    return lines


def render_text(result: CheckResult, *, vectors: bool = True) -> str:
    lines: list[str] = []
    for res in result.decisions:
        lines.extend(_decision_text(res, vectors))
        lines.append("")
    for f in result.global_findings:
        lines.append(_finding_line(f))
    findings = result.findings
    disposed = sum(1 for f in findings if f.disposed)
    open_ = len(findings) - disposed
    lines.append(
        f"authz: {len(result.decisions)} decision(s) identified, {open_} finding(s), "
        f"{disposed} disposed; test inventory: {result.inventory_kind}"
    )
    lines.append(
        "not proved: that the declared tests pass or assert the vector; that the list of "
        "authorization decisions is complete"
    )
    return "\n".join(lines)


def _vec_json(vec: Any, ids: list[str]) -> dict[str, Any]:
    return {
        "values": dict(zip(ids, vec.values, strict=True)),
        "outcome": vec.outcome,
        "text": vector_text(vec, ids),
    }


def to_json(result: CheckResult) -> dict[str, Any]:
    decisions: list[dict[str, Any]] = []
    for res in result.decisions:
        d = res.ident.decision
        ids = d.condition_ids
        r = res.analysis.result
        decisions.append(
            {
                "id": d.id,
                "path": d.path,
                "function": d.function,
                "source_hash": d.source_hash,
                "expression": render_expr(d.expression, d.texts),
                "conditions": {c.id: c.normalized for c in d.conditions},
                "identified_by": list(res.ident.reasons),
                "status": res.status,
                "criterion": r.criterion_applied.value if r else None,
                "model": r.model.value if r else None,
                "required": [
                    {
                        "label": label,
                        **_vec_json(vec, ids),
                        "feasibility": feas,
                        "declared_by": who,
                        "missing": not who,
                    }
                    for label, vec, feas, who in res.required
                ],
                "declared_extra": [
                    {**_vec_json(vec, ids), "declared_by": who} for vec, who in res.extra
                ],
                "claims": [
                    {
                        "source": c.claim.source,
                        "where": c.claim.where,
                        "text": c.claim.text,
                        "test": c.claim.test,
                        "status": c.status,
                        "counts": c.counts,
                        "required_vector": c.label,
                        "message": c.message or c.test_message,
                    }
                    for c in res.claims
                ],
                "independence": [
                    {
                        "condition": c.condition,
                        "covered": c.covered,
                        "pair": list(c.pair) if c.pair else None,
                        "reason": c.reason,
                    }
                    for c in res.conditions
                ],
                "findings": [finding_json(f) for f in res.findings],
            }
        )
    return {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "schema_status": "provisional",
        "passed": result.passed,
        "stage": result.settings.stage,
        "criterion": result.settings.criterion.value,
        "model": result.settings.model.value,
        "test_inventory": result.inventory_kind,
        "warnings": result.warnings,
        "decisions": decisions,
        "findings": [finding_json(f) for f in result.global_findings],
        "summary": {
            "decisions": len(result.decisions),
            "open_findings": len(result.open_findings),
            "disposed_findings": sum(1 for f in result.findings if f.disposed),
        },
    }


def finding_json(f: Finding) -> dict[str, Any]:
    return {
        "code": f.code,
        "decision": f.decision_id,
        "message": f.message,
        "gap_key": f.key,
        "disposition": f.disposition,
        "status": "disposed" if f.disposed else "open",
    }


def dumps(obj: object) -> str:
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"
