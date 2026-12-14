"""Compare the vectors the engine REQUIRES for each authorization decision with the vectors
tests DECLARE, and say what is missing (docs/how-it-checks-authz.md).

Finding codes (a finding exits the gate with 1; a gap with an accepted disposition is listed
as `disposed`, never silently dropped):

    authz-decision-not-found      a configured rule names no decision (renamed? removed?)
    authz-decision-unanalyzable   the engine cannot derive vectors (too many conditions, ...)
    no-declared-vectors           no test declares any vector for the decision
    uncovered-condition           no declared vectors form an independence pair for a condition
    declared-vector-not-feasible  a declared vector cannot occur (or is malformed)
    declared-vector-unvalued      an outcome-only vector that several reachable vectors give
    declared-vector-stale         a tag pinned to a different version of the decision
    declared-test-missing         the test a declared vector names does not resolve
    declared-table-orphaned       an `rr authz:` header names no identified decision
    source-parse-failure          a source file could not be parsed (identification incomplete)
    invalid-disposition / expired-waiver / orphaned-disposition   as for `rr scan`
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from typing import Any

from riskrated.authz.declared import Declared, DeclaredProblem
from riskrated.authz.identify import Identification, Identified
from riskrated.authz.inventory import TestInventory
from riskrated.authz.settings import AuthzSettings
from riskrated.decisions.dispositions import (
    AUTHZ_KEY_FRAGMENT,
    KINDS,
    SCAN_FIELDS,
    Gap,
    evaluate_records,
)
from riskrated.decisions.engine import Config, DecisionAnalysis, analyze_decision
from riskrated.decisions.solver import Feasibility, Vector, independence_pairs
from riskrated.register import Row

OK, STALE, MALFORMED, INFEASIBLE, UNVALUED, DECISION_LEVEL = (
    "ok",
    "stale",
    "malformed",
    "infeasible",
    "unvalued",
    "decision-level",
)


@dataclass
class ClaimResult:
    claim: Declared
    status: str
    message: str = ""
    index: int | None = None  # universe index of the vector the claim resolved to
    label: str | None = None  # "v2" when that vector is in the required set
    test_ok: bool = True
    test_message: str = ""

    @property
    def counts(self) -> bool:
        return self.status == OK and self.test_ok


@dataclass
class Finding:
    code: str
    decision_id: str
    message: str
    key: str | None = None  # gap key a disposition may answer; None = fix the cause
    disposition: dict[str, str] | None = None

    @property
    def disposed(self) -> bool:
        return self.disposition is not None


@dataclass
class ConditionResult:
    condition: str
    text: str
    covered: bool
    pair: tuple[str, str] | None = None  # (true-side vector, false-side vector) as text
    reason: str = ""


@dataclass
class DecisionResult:
    ident: Identified
    analysis: DecisionAnalysis
    required: list[tuple[str, Vector, str, list[str]]] = field(default_factory=list)
    claims: list[ClaimResult] = field(default_factory=list)
    extra: list[tuple[Vector, list[str]]] = field(default_factory=list)
    conditions: list[ConditionResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def status(self) -> str:
        open_ = [f for f in self.findings if not f.disposed]
        if open_:
            return "FAIL"
        return "DISPOSED" if self.findings else "PASS"


@dataclass
class CheckResult:
    settings: AuthzSettings
    inventory_kind: str
    decisions: list[DecisionResult]
    global_findings: list[Finding]
    problems: list[DeclaredProblem]
    warnings: list[str]

    @property
    def findings(self) -> list[Finding]:
        out = list(self.global_findings)
        for d in self.decisions:
            out.extend(d.findings)
        return out

    @property
    def open_findings(self) -> list[Finding]:
        return [f for f in self.findings if not f.disposed]

    @property
    def passed(self) -> bool:
        return not self.open_findings


def vector_text(vector: Vector, condition_ids: Sequence[str]) -> str:
    cells = " ".join(f"{cid}={v}" for cid, v in zip(condition_ids, vector.values, strict=True))
    return f"{cells} -> {'T' if vector.outcome else 'F'}"


def _evaluate_claim(
    claim: Declared,
    analysis: DecisionAnalysis,
    inventory: TestInventory,
) -> ClaimResult:
    d = analysis.decision
    result = analysis.result
    assert result is not None
    n = len(d.condition_ids)
    if claim.error:
        return ClaimResult(claim, MALFORMED, claim.error)
    if claim.pin and not d.source_hash.startswith(claim.pin):
        return ClaimResult(
            claim,
            STALE,
            f"written against source hash {claim.pin} but the decision is now "
            f"{d.source_hash[: max(len(claim.pin), 8)]}: re-check the claim and re-pin it",
        )
    universe = result.universe
    index: int | None
    if claim.source in ("vv-tag", "mcdc-tag"):
        if claim.label is None:
            return ClaimResult(claim, DECISION_LEVEL, "names the decision but no vector (#vN)")
        number = int(claim.label[1:])
        if not 1 <= number <= len(result.selected):
            return ClaimResult(
                claim,
                INFEASIBLE,
                f"claims {claim.label} but the required set has {len(result.selected)} vectors "
                f"(v1..v{len(result.selected)}) under {result.criterion_applied.value}/"
                f"{result.model.value}",
            )
        index = result.selected[number - 1]
    elif claim.values is None:
        assert claim.outcome is not None
        matching = [
            k
            for k, info in enumerate(universe)
            if info.vector.outcome == claim.outcome and info.feasibility != Feasibility.INFEASIBLE
        ]
        if len(matching) != 1:
            return ClaimResult(
                claim,
                UNVALUED,
                f"gives only the outcome {'T' if claim.outcome else 'F'}, and {len(matching)} "
                f"reachable vectors have it: write the condition values "
                f"({', '.join(d.condition_ids)}), for example `T,F`",
            )
        index = matching[0]
    else:
        if len(claim.values) != n:
            return ClaimResult(
                claim,
                MALFORMED,
                f"gives {len(claim.values)} condition value(s) but the decision has {n} "
                f"({', '.join(d.condition_ids)})",
            )
        values = claim.values
        if "U" in values:
            found = [k for k, i in enumerate(universe) if i.vector.values == values]
        else:  # a full assignment: the vector short-circuit evaluation makes of it
            found = [
                k
                for k, i in enumerate(universe)
                if all(a in ("U", b) for a, b in zip(i.vector.values, values, strict=True))
            ]
        if len(found) != 1:
            return ClaimResult(
                claim,
                INFEASIBLE,
                f"values {','.join(values)} are not a reachable vector of "
                f"`{vector_expression(analysis)}` under {result.model.value} evaluation "
                f"(`U` = not evaluated; spell values the way the expression is evaluated)",
            )
        index = found[0]
        if claim.outcome is not None and universe[index].vector.outcome != claim.outcome:
            return ClaimResult(
                claim,
                INFEASIBLE,
                f"declares outcome {'T' if claim.outcome else 'F'} but those values give "
                f"{'T' if universe[index].vector.outcome else 'F'}",
            )
    info = universe[index]
    if info.feasibility is Feasibility.INFEASIBLE:
        return ClaimResult(
            claim,
            INFEASIBLE,
            f"{vector_text(info.vector, d.condition_ids)} is infeasible by coupling: {info.note}",
            index=index,
        )
    out = ClaimResult(claim, OK, index=index, label=result.vector_label(index))
    if claim.resolved_by_source:
        return out
    if claim.test is None:
        out.test_ok, out.test_message = False, "names no test"
        return out
    resolution = inventory.resolve(claim.test, claim.home)
    if not resolution.found:
        out.test_ok = False
        out.test_message = f"`{claim.test}`: {resolution.note}"
    return out


def vector_expression(analysis: DecisionAnalysis) -> str:
    from riskrated.decisions.ir import render

    d = analysis.decision
    return render(d.expression, d.texts)


def _short(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def _owned(key: str, idents: Mapping[str, Identified]) -> bool:
    did, _, fragment = key.partition("#")
    ident = idents.get(did)
    return ident is not None and (
        fragment == "decision"
        or fragment.startswith(AUTHZ_KEY_FRAGMENT[1:])
        or fragment in ident.decision.condition_ids
    )


def evaluate(
    identification: Identification,
    settings: AuthzSettings,
    claims: Sequence[Declared],
    problems: Sequence[DeclaredProblem],
    inventory: TestInventory,
    *,
    records: Sequence[Mapping[str, Any]] = (),
    rows: Sequence[Row] | None = None,
    path_prefix: str = "",
    today: date | None = None,
    cap: int = 12,
) -> CheckResult:
    config = Config(settings.criterion, cap, settings.model)
    by_decision: dict[str, list[Declared]] = {}
    for c in claims:
        by_decision.setdefault(c.decision_id, []).append(c)
    results: list[DecisionResult] = []
    global_findings = [
        Finding("authz-decision-not-found", "-", message) for message in identification.not_found
    ]
    for rel, reason in identification.scan.failures:
        global_findings.append(
            Finding(
                "source-parse-failure",
                "-",
                f"{rel}: {_short(reason)[:200]}; decisions in this file cannot be identified "
                f"(fix the syntax error, or exclude the file from [authz].source_root)",
            )
        )
    for problem in problems:
        global_findings.append(
            Finding(problem.code, "-", f"{problem.where}: {_short(problem.message)[:300]}")
        )
    for ident in identification.items:
        d = ident.decision
        analysis = analyze_decision(d, config)
        res = DecisionResult(ident, analysis)
        results.append(res)
        if analysis.result is None:
            res.findings.append(
                Finding(
                    "authz-decision-unanalyzable",
                    d.id,
                    f"{d.id}: the engine cannot derive vectors for this decision "
                    f"({_short(analysis.skipped_reason or 'unknown reason')[:200]}); simplify it "
                    f"or record a disposition for `{d.id}#decision`",
                    key=f"{d.id}#decision",
                )
            )
            continue
        _evaluate_decision(res, by_decision.get(d.id, []), inventory)
    idents = identification.by_id
    findings_by_key: dict[str, list[Finding]] = {}
    gaps: dict[str, Gap] = {}
    for res in results:
        for f in res.findings:
            if f.key is not None:
                findings_by_key.setdefault(f.key, []).append(f)
                gaps[f.key] = Gap(
                    f.key,
                    f.decision_id,
                    f.code,
                    f.message,
                    res.ident.decision.path,
                    res.ident.decision.function,
                )
    owned = [r for r in records if _owned(str(r.get("gap", "")), idents)]
    disposition_findings, accepted, _ = evaluate_records(
        owned,
        gaps,
        KINDS,
        SCAN_FIELDS,
        rows,
        path_prefix,
        today,
        orphan_hint="no such authorization gap now (decision changed, vectors declared, or the "
        "decision is no longer identified)",
    )
    by_key = {str(r.get("gap")): r for r in owned}
    for key in accepted:
        rec = by_key[key]
        for f in findings_by_key.get(key, []):
            f.disposition = {
                "kind": str(rec.get("kind")),
                "reviewer": str(rec.get("reviewer")),
                "register_row": str(rec.get("register_row")),
                "date": str(rec.get("date")),
                **({"expires": str(rec["expires"])} if rec.get("kind") == "waived" else {}),
            }
    for df in disposition_findings:
        target = next((r for r in results if r.ident.decision.id == df.decision_id), None)
        finding = Finding(df.kind, df.decision_id, df.message)
        (target.findings if target is not None else global_findings).append(finding)
    return CheckResult(
        settings, inventory.kind, results, global_findings, list(problems), inventory.warnings
    )


def _evaluate_decision(
    res: DecisionResult, claims: list[Declared], inventory: TestInventory
) -> None:
    analysis = res.analysis
    d = analysis.decision
    result = analysis.result
    assert result is not None
    ids = d.condition_ids
    res.claims = [_evaluate_claim(c, analysis, inventory) for c in claims]
    res.claims.sort(key=lambda r: (r.claim.where, r.claim.text))
    for r in res.claims:
        c = r.claim
        if r.status == STALE:
            code = "declared-vector-stale"
        elif r.status in (MALFORMED, INFEASIBLE):
            code = "declared-vector-not-feasible"
        elif r.status == UNVALUED:
            code = "declared-vector-unvalued"
        elif not r.test_ok:
            code = "declared-test-missing"
        else:
            continue
        message = r.message or f"{c.source} claim: {r.test_message}"
        res.findings.append(
            Finding(code, d.id, f"{c.where}: {_short(c.text)[:120]} -> {_short(message)[:300]}")
        )
    counted = [r for r in res.claims if r.counts]
    distinct: dict[int, list[ClaimResult]] = {}
    for r in counted:
        assert r.index is not None
        distinct.setdefault(r.index, []).append(r)

    def who(rs: list[ClaimResult]) -> list[str]:
        return [f"{r.claim.test or '-'} ({r.claim.source} {r.claim.where})" for r in rs]

    for number, k in enumerate(result.selected, start=1):
        info = result.universe[k]
        res.required.append(
            (f"v{number}", info.vector, info.feasibility.value, who(distinct.get(k, [])))
        )
    selected = set(result.selected)
    res.extra = [
        (result.universe[k].vector, who(rs))
        for k, rs in sorted(distinct.items())
        if k not in selected
    ]
    real = [r for r in res.claims if r.status != DECISION_LEVEL]
    pool = sorted(distinct)
    found = independence_pairs(
        d.expression,
        ids,
        [result.universe[k].vector for k in pool],
        criterion=result.criterion_applied,
        model=result.model,
    )
    static = {u.condition: u.reason for u in result.uncovered}
    texts = {c.id: c.normalized for c in d.conditions}
    for cid in ids:
        pairs = found.get(cid)
        if pairs:
            a, b = pairs[0]
            va, vb = result.universe[pool[a]].vector, result.universe[pool[b]].vector
            res.conditions.append(
                ConditionResult(cid, texts[cid], True, (vector_text(va, ids), vector_text(vb, ids)))
            )
            continue
        reason = static.get(
            cid, "no two declared vectors differ only in this condition and in outcome"
        )
        res.conditions.append(ConditionResult(cid, texts[cid], False, None, reason))
    if not real:
        res.findings.append(
            Finding(
                "no-declared-vectors",
                d.id,
                f"{d.id}: no test declares any vector for this decision "
                f"({len(result.selected)} required); tag tests `# vv: dec:{d.id}#v1`, write a "
                f"docstring table, or record a disposition for `{d.id}#authz:decision`",
                key=f"{d.id}#authz:decision",
            )
        )
        return
    for cond in res.conditions:
        if cond.covered:
            continue
        key = (
            f"{d.id}#{cond.condition}"
            if cond.condition in static
            else (f"{d.id}#authz:{cond.condition}")
        )
        res.findings.append(
            Finding(
                "uncovered-condition",
                d.id,
                f"{d.id}: condition {cond.condition} (`{_short(cond.text)[:80]}`) has no "
                f"independence pair among the declared vectors: {cond.reason}",
                key=key,
            )
        )
