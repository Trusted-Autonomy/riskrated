"""Text and JSON output of `rr mutation list` / `rr check mutation`."""

from __future__ import annotations

from typing import Any

from riskrated.authz.render import finding_json
from riskrated.mutation.check import MutationDecision, MutationResult

SCHEMA = "rr-mutation"
SCHEMA_VERSION = 1


def _freshness(md: MutationDecision) -> str:
    if md.stored is None:
        return "not run"
    if md.stored.payload is None:
        return "unusable result"
    return "STALE" if md.stale else "fresh"


def _counts(md: MutationDecision) -> str:
    return (
        f"killed {md.count('killed')}, survived {md.count('survived', 'tolerated')}, "
        f"equivalent {md.count('equivalent')}, waived {md.count('waived')}, "
        f"error {md.count('error')}"
    )


def render_text(result: MutationResult, *, detail: bool) -> str:
    lines: list[str] = []
    for md in result.decisions:
        lines.append(f"mutation decision {md.decision_id}  {md.status}")
        run = f"run {md.stored.run_id}, " if md.stored else ""
        lines.append(f"  required by: {'; '.join(md.why)}")
        lines.append(f"  {run}{_freshness(md)}; {_counts(md) if md.mutants else 'no mutants'}")
        if md.stale:
            for reason in md.stale:
                lines.append(f"  stale: {reason}")
        if detail or md.status != "PASS" or md.count("tolerated", "equivalent", "waived"):
            for m in md.mutants:
                lines.append(f"  {m.condition}  {m.status.upper():<10} {m.detail}".rstrip())
            if md.ratio is not None:
                lines.append(f"  kill ratio {md.ratio:.2f} (required {md.required_ratio:.2f})")
        for f in md.findings:
            lines.append(_finding(f))
        lines.append("")
    for f in result.global_findings:
        lines.append(_finding(f))
    findings = result.findings
    disposed = sum(1 for f in findings if f.disposed)
    lines.append(
        f"mutation: {len(result.decisions)} decision(s) checked, "
        f"{len(findings) - disposed} finding(s), {disposed} disposed"
    )
    lines.append(
        "not proved: that the mutants cover every way the decision can be wrong (one condition "
        "negated at a time); that tests outside the exercising set are adequate"
    )
    return "\n".join(lines)


def _finding(f: Any) -> str:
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


def to_json(result: MutationResult) -> dict[str, Any]:
    decisions = []
    for md in result.decisions:
        decisions.append(
            {
                "id": md.decision_id,
                "required_by": md.why,
                "status": md.status,
                "freshness": _freshness(md),
                "stale_reasons": md.stale,
                "run_id": md.stored.run_id if md.stored else None,
                "kill_ratio": md.ratio,
                "required_kill_ratio": md.required_ratio,
                "mutants": [
                    {
                        "condition": m.condition,
                        "status": m.status,
                        "detail": m.detail,
                        "gap_key": m.key,
                    }
                    for m in md.mutants
                ],
                "findings": [finding_json(f) for f in md.findings],
            }
        )
    return {
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "schema_status": "provisional",
        "passed": result.passed,
        "stage": result.settings.stage,
        "operator": "negate-condition",
        "warnings": result.warnings,
        "decisions": decisions,
        "findings": [finding_json(f) for f in result.global_findings],
        "summary": {
            "decisions": len(result.decisions),
            "open_findings": len(result.open_findings),
            "disposed_findings": sum(1 for f in result.findings if f.disposed),
        },
    }
