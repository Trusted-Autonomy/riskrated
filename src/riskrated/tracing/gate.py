"""The structural gap gate (plan 04 sections 3 and 7), no-waivers mode.

`evaluate` turns verified evidence into per-decision verdicts and a trace-evidence document. The
rules, all fail-closed:

* **Pairs come from traces.** A condition passes only with an independence pair of observed vectors,
  each from a single evaluation by a test that passed traced *and* uninstrumented, is not a scaffold
  stub (marker or sentinel), carries a ``req`` tag for the decision's requirement (unless the run
  was explicitly started with the requirement check off, which the report then states), and was
  stable across the flake reruns. Citation in a comment or a tag never satisfies anything.
* **Two runs.** The suite must pass uninstrumented, and every test must have the same outcome in the
  traced run; any difference, a missing test, or a missing or foreign trace file is a gate failure.
  (The comparison is the tracer's `compare_runs`, normally `seam.compare_outcomes`.)
* **No waivers.** A missing pair fails its decision. A gap-disposition record, when present, is
  shown next to the gap but does not turn the failure into a pass in this wave.
* **Mutation** is mandatory only for decisions the settings select; a surviving mutant or a missing
  result then fails the decision.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from riskrated.decisions.ir import Decision, expr_from_json
from riskrated.decisions.solver import Vector
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.evidence import RunData
from riskrated.tracing.gap import DecisionTrace, analyze_decision, vector_text
from riskrated.tracing.plan import DecisionPlan
from riskrated.tracing.seam import TracerSupport

COVERAGE_LEVEL = "source-level"
DISPOSITION_KINDS = ("requirement-test-added", "dead-or-deactivated-code", "derived-requirement")
EVIDENCE_SCHEMA = "rr-trace-evidence"
EVIDENCE_SCHEMA_VERSION = 1


class DispositionError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Target:
    decision_id: str
    entry: dict[str, Any]
    decision: Decision | None = None
    problem: str | None = None


@dataclass(slots=True)
class FlakeData:
    reruns: int = 0
    # nodeid -> {"outcomes": [...], "mixed": bool, "reproduced": {str(k): [event text, ...]}}
    checked: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Reruns whose runner never ran the tests: {"role", "exit_code", "first_line"}.
    not_run: list[dict[str, Any]] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {"reruns": self.reruns, "checked": self.checked, "not_run": self.not_run}

    @staticmethod
    def from_json(data: Mapping[str, Any]) -> FlakeData:
        return FlakeData(
            int(data.get("reruns", 0)), dict(data.get("checked", {})), list(data.get("not_run", []))
        )


@dataclass(slots=True)
class GateContext:
    tracer: TracerSupport
    settings: TraceSettings
    record: dict[str, Any]
    targets: list[Target]
    plans: dict[str, DecisionPlan]
    untraceable: dict[str, str]
    source_root: str
    plain: RunData | None
    traced: RunData | None
    problems: list[str]
    flake: FlakeData
    mutation: dict[str, dict[str, Any]] = field(default_factory=dict)
    dispositions: dict[tuple[str, str], list[dict[str, Any]]] = field(default_factory=dict)
    staleness: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # reported, never a failure


@dataclass(slots=True)
class DecisionResult:
    decision_id: str
    status: str  # "PASS" | "FAIL"
    reasons: list[str]
    trace: DecisionTrace | None
    plan: DecisionPlan | None
    entry: dict[str, Any]
    mutation: dict[str, Any] | None = None
    mutation_mandatory: bool = False
    dispositions: dict[str, list[dict[str, Any]]] = field(default_factory=dict)


@dataclass(slots=True)
class GateResult:
    passed: bool
    findings: list[str]
    decisions: list[DecisionResult]
    notes: list[str] = field(default_factory=list)

    def witness_tests(self) -> set[str]:
        """The tests each satisfied pair currently rests on (first qualifying test per vector)."""
        found: set[str] = set()
        for d in self.decisions:
            if d.trace is None:
                continue
            for c in d.trace.conditions:
                if c.status == "PAIR":
                    found.add(c.true_tests[0])
                    found.add(c.false_tests[0])
        return found


# --------------------------------------------------------------------------------------------
# Dispositions (optional in this wave)
# --------------------------------------------------------------------------------------------


def load_dispositions(path: Path) -> dict[tuple[str, str], list[dict[str, Any]]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DispositionError(f"{path}: cannot read dispositions ({exc})") from exc
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise DispositionError(f"{path}: expected an object with schema_version 1 (provisional)")
    records = data.get("records")
    if not isinstance(records, list):
        raise DispositionError(f"{path}: 'records' must be a list")
    found: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for rec in records:
        if not isinstance(rec, dict):
            raise DispositionError(f"{path}: malformed record {rec!r}")
        kind = rec.get("kind")
        if kind == "waived":
            raise DispositionError(
                f"{path}: kind 'waived' is not available: this wave has no waiver concept "
                "(no-waivers mode)"
            )
        if kind not in DISPOSITION_KINDS:
            raise DispositionError(f"{path}: kind must be one of {DISPOSITION_KINDS}, got {kind!r}")
        for key in ("decision", "condition", "reviewer", "date", "independence_statement"):
            if not isinstance(rec.get(key), str) or not rec[key].strip():
                raise DispositionError(f"{path}: record {rec!r} needs a non-empty {key!r}")
        found.setdefault((rec["decision"], rec["condition"]), []).append(rec)
    return found


# --------------------------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------------------------


def _required_vectors(
    entry: Mapping[str, Any], ids: Sequence[str]
) -> list[tuple[str, Vector, str]]:
    out: list[tuple[str, Vector, str]] = []
    for v in entry.get("vectors", []):
        values = tuple(v["values"][cid] for cid in ids)
        out.append((v["id"], Vector(values, bool(v["outcome"])), str(v["feasibility"])))
    return out


def _mutation_mandatory(settings: TraceSettings, decision_id: str) -> bool:
    return settings.mutation == "all" or (
        settings.mutation == "listed" and decision_id in settings.mutation_decisions
    )


def evaluate(ctx: GateContext) -> GateResult:
    findings: list[str] = list(ctx.problems) + list(ctx.staleness)
    if ctx.plain is None or ctx.traced is None:
        findings.append("evidence incomplete: the uninstrumented or the traced run is missing")
        return GateResult(False, findings, [], list(ctx.notes))
    findings.extend(ctx.tracer.compare_runs(ctx.plain, ctx.traced))
    findings.extend(ctx.tracer.isolation_findings(ctx.traced, ctx.settings))
    for rerun in ctx.flake.not_run:
        findings.append(
            f"flake control did not run: {rerun['role']} is rerun-not-run "
            f"({ctx.tracer.runner_label} exit {rerun['exit_code']}: {rerun['first_line']}); the "
            "witness tests were not rerun, so their stability is unchecked"
        )
    for rel in sorted(ctx.traced.modified_after_load):
        findings.append(f"instrumented file {rel} changed on disk while the traced run executed")
    for name in ("probe-without-start", "outcome-without-start"):
        if ctx.traced.anomalies.get(name):
            findings.append(
                f"probe runtime anomaly {name} x{ctx.traced.anomalies[name]}: some evaluations "
                "were not recorded (they can only remove pairs, never add them)"
            )
    forged = ctx.traced.anomalies.get("probe-from-unexpected-site", 0)
    if forged:
        findings.append(
            f"{forged} probe call(s) came from code that is not the instrumented decision "
            "(for example a test calling the probe runtime directly); they were dropped, and "
            "the run is not trusted"
        )
    results = [_evaluate_decision(ctx, target) for target in ctx.targets]
    for r in results:
        if r.trace is not None and r.trace.faults:
            findings.append(
                f"INTERNAL FAULT in {r.decision_id}: {len(r.trace.faults)} observation(s) "
                f"contradict the literal operands the scan folded out ({r.trace.faults[0]}); "
                "the lock and the tracer disagree about this decision"
            )
    passed = not findings and all(r.status == "PASS" for r in results)
    return GateResult(passed, findings, results, list(ctx.notes))


def _evaluate_decision(ctx: GateContext, target: Target) -> DecisionResult:
    assert ctx.traced is not None and ctx.plain is not None
    traced = ctx.traced
    entry = target.entry
    did = target.decision_id
    mandatory = _mutation_mandatory(ctx.settings, did)
    result = DecisionResult(did, "FAIL", [], None, ctx.plans.get(did), entry, None, mandatory)

    def fail(reason: str) -> DecisionResult:
        result.reasons.append(reason)
        return result

    if target.problem is not None:
        return fail(target.problem)
    if did in ctx.untraceable:
        return fail(f"not traceable: {ctx.untraceable[did]}")
    plan = ctx.plans.get(did)
    if plan is None:
        return fail("not instrumented: no plan entry for this decision")
    if not entry.get("analyzable", False):
        return fail(f"unanalyzable in the lock: {entry.get('unanalyzable_reason')}")

    reqs = list(entry.get("requirement_ids", []))
    ids = [c["id"] for c in entry["conditions"]]
    expr = expr_from_json(entry["expression"])
    k = plan.k

    def qualify(label: str, _vector: Vector) -> list[str]:
        assert ctx.traced is not None and ctx.plain is not None
        reasons: list[str] = []
        traced_result = ctx.traced.results.get(label)
        if traced_result is None or not traced_result.passed:
            reasons.append(
                "test did not pass in the traced run"
                + (f" ({traced_result.summary})" if traced_result else "")
            )
        plain_result = ctx.plain.results.get(label)
        if plain_result is None or not plain_result.passed:
            reasons.append("test did not pass in the uninstrumented run")
        meta = ctx.traced.meta.get(label, {})
        if meta.get("scaffold_marker"):
            reasons.append("generated scaffold stub (riskrated_scaffold marker)")
        if meta.get("scaffold_sentinel"):
            reasons.append("test body carries the scaffold 'not satisfying' sentinel")
        if ctx.settings.require_req_tag:
            if not reqs:
                reasons.append("decision has no requirement link in the lock")
            elif not set(meta.get("req", [])) & set(reqs):
                reasons.append("test carries no req tag for this decision's requirement")
        return reasons

    def event_reason(label: str, text: str) -> list[str]:
        info = ctx.flake.checked.get(label)
        if info is None:
            return []
        if info["mixed"]:
            return ["flaky: mixed pass/fail across reruns"]
        if "rerun-not-run" in info["outcomes"]:
            return ["flake control did not run (rerun-not-run): stability is unchecked"]
        if text not in info["reproduced"].get(str(k), []):
            return ["observation not reproduced in every rerun"]
        return []

    uncoverable = {u["condition"]: u["reason"] for u in entry.get("uncovered_conditions", [])}
    trace = analyze_decision(
        plan=plan,
        expr=expr,
        condition_ids=ids,
        criterion=str(entry.get("criterion_applied", "masking")),
        observed={
            label: events
            for label, per_k in ctx.traced.trace.items()
            for kk, events in per_k.items()
            if kk == k
        },
        qualify=qualify,
        required_vectors=_required_vectors(entry, ids),
        uncoverable=uncoverable,
        known_tests=lambda label: label in traced.results,
        event_reason=event_reason,
    )
    result.trace = trace

    if ctx.settings.require_req_tag and not reqs:
        result.reasons.append("the decision has no requirement link, so no test can satisfy it")
    file_rel = plan.file or (Path(ctx.source_root) / plan.path).as_posix()
    if file_rel not in ctx.traced.loaded_files:
        # Required whether or not evaluations were recorded: evidence for a decision must come
        # from the instrumented file actually being loaded from the sandbox copy.
        result.reasons.append(
            f"{file_rel} was never loaded from the sandbox copy"
            + (
                f", yet {trace.evaluations} evaluation(s) were recorded for it (not trusted)"
                if trace.evaluations
                else " (not imported by any test, or shadowed by another installed copy)"
            )
        )
    if trace.faults:
        result.reasons.append(
            f"INTERNAL FAULT: {len(trace.faults)} observation(s) contradict a literal operand "
            f"folded out of this decision (first: {trace.faults[0]}); not used as evidence"
        )
    tainted = sum(n for r, n in trace.rejected.items() if r.startswith("tainted"))
    if tainted:
        result.reasons.append(
            f"{tainted} evaluation(s) were tainted (truthiness of custom objects in a value "
            "context cannot be probed without changing behavior); not used as evidence"
        )
    for c in trace.conditions:
        if c.status == "MISSING":
            recs = ctx.dispositions.get((did, c.condition), [])
            if recs:
                result.dispositions[c.condition] = recs
            result.reasons.append(
                f"condition {c.condition}: no independence pair shown by traced real runs"
                + (
                    " (a disposition record exists but no-waivers mode still fails the gap)"
                    if recs
                    else " (no gap-disposition record)"
                )
            )
    result.mutation = ctx.mutation.get(did)
    if mandatory:
        m = result.mutation
        if m is None:
            result.reasons.append("mutation check is mandatory for this decision and has not run")
        elif m.get("source_hash") != entry["source_hash"]:
            result.reasons.append("mutation result is for a different version of the expression")
        else:
            survived = [c for c, v in sorted(m["conditions"].items()) if v["status"] != "killed"]
            if survived:
                result.reasons.append(
                    "mutation check: no test failed when condition(s) "
                    + ", ".join(survived)
                    + " were negated (executed but not asserted)"
                )
    if not result.reasons:
        result.status = "PASS"
    return result


# --------------------------------------------------------------------------------------------
# Evidence document
# --------------------------------------------------------------------------------------------


def _vec(vector: Vector | None, ids: Sequence[str]) -> dict[str, Any] | None:
    if vector is None:
        return None
    return {"values": dict(zip(ids, vector.values, strict=True)), "outcome": vector.outcome}


def build_document(ctx: GateContext, gate: GateResult) -> dict[str, Any]:
    record = ctx.record
    decisions: list[dict[str, Any]] = []
    for d in gate.decisions:
        ids = [c["id"] for c in d.entry["conditions"]]
        item: dict[str, Any] = {
            "decision_id": d.decision_id,
            "status": d.status,
            "reasons": d.reasons,
            "expression": d.entry.get("expression_text"),
            "conditions": {c["id"]: c["normalized"] for c in d.entry["conditions"]},
            "criterion": d.entry.get("criterion_applied"),
            "coupling_class": d.entry.get("coupling_class"),
            "requirement_ids": d.entry.get("requirement_ids", []),
            "source_hash": d.entry.get("source_hash"),
            "mutation_mandatory": d.mutation_mandatory,
            "mutation": d.mutation,
        }
        t = d.trace
        if t is not None:
            item["evaluations_recorded"] = t.evaluations
            item["fixture_time_evaluations"] = t.fixture_time_evaluations
            item["rejected_observations"] = dict(sorted(t.rejected.items()))
            item["per_condition"] = [
                {
                    "condition": c.condition,
                    "status": c.status,
                    "true_vector": _vec(c.true_vector, ids),
                    "false_vector": _vec(c.false_vector, ids),
                    "true_tests": list(c.true_tests),
                    "false_tests": list(c.false_tests),
                    "solver_note": c.solver_note,
                    "dispositions": d.dispositions.get(c.condition, []),
                }
                for c in t.conditions
            ]
            item["required_vectors"] = [
                {
                    "label": r.label,
                    "vector": _vec(r.vector, ids),
                    "text": vector_text(r.vector, ids),
                    "feasibility": r.feasibility,
                    "status": "covered" if r.covered else "missing",
                    "tests": list(r.qualifying),
                }
                for r in t.required
            ]
            item["observed_vectors"] = [
                {
                    "vector": _vec(o.vector, ids),
                    "text": vector_text(o.vector, ids),
                    "qualifying_tests": list(o.qualifying),
                    "disqualified_tests": [
                        {"test": name, "reasons": list(reasons)} for name, reasons in o.disqualified
                    ],
                }
                for o in t.observed
            ]
        decisions.append(item)
    return {
        "schema": EVIDENCE_SCHEMA,
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "schema_status": "provisional",
        "verdict": "PASS" if gate.passed else "FAIL",
        "mode": "no-waivers",
        "coverage_level": COVERAGE_LEVEL,
        "run_id": record["run_id"],
        "tool_version": record["tool_version"],
        "hook_version": record["hook_version"],
        "git_sha": record["binding"].get("git_sha"),
        "criterion": record["criterion"],
        "settings": record["settings"],
        "findings": gate.findings,
        "notes": gate.notes,
        "flake": ctx.flake.to_json(),
        "decisions": decisions,
        "run_summary": {
            role: {
                "exit_code": entry["exit_code"],
                "command": entry["command"],
                "duration_seconds": entry["duration_seconds"],
            }
            for role, entry in record["runs"].items()
        },
        "test_counts": {
            "plain": len(ctx.plain.results) if ctx.plain else None,
            "traced": len(ctx.traced.results) if ctx.traced else None,
        },
    }
