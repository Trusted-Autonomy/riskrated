"""Deterministic mutation check (plan 04 section 3, "mutation check"; threat LIB-33).

A pair that was *traced* shows that a test executed both vectors. It does not show the test
*asserts* anything about the outcome. For each condition of a selected decision this module builds a
mutant that negates every occurrence of that one condition (`(not (<condition>))`, no probes) in a
scratch copy, runs the tests that exercised the decision, and requires at least one to fail. A
mutant
that no test kills is reported as surviving: the condition is executed but not asserted.

Fixed, tiny mutation operator on purpose: it is deterministic, easy to audit, and answers one
question. It is not a general mutation-testing tool (no operator catalogue, no equivalent-mutant
analysis). A timeout counts as killed (the mutant hangs the suite) and is labelled as such. Any
other non-test-failure outcome (collection error, no tests ran) is reported as ``error``, not a
kill.
Results are cached nowhere: every run re-executes the mutants.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from riskrated.tracing import evidence as ev
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.gate import GateContext
from riskrated.tracing.plan import Untraceable
from riskrated.tracing.runner import Log, Resolved, copy_project
from riskrated.tracing.sandbox import write_text as sandbox_write
from riskrated.tracing.seam import MutantRequest


def _slug(decision_id: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", decision_id).strip("_")[:80]
    return f"{safe}-{hashlib.sha256(decision_id.encode()).hexdigest()[:8]}"


def exercising_tests(ctx: GateContext, decision_id: str) -> list[str]:
    """Tests that passed in both runs, are not scaffold stubs, and evaluated the decision."""
    assert ctx.traced is not None and ctx.plain is not None
    plan = ctx.plans[decision_id]
    entry = next(t.entry for t in ctx.targets if t.decision_id == decision_id)
    reqs = set(entry.get("requirement_ids", []))
    tests: list[str] = []
    for label, per_k in ctx.traced.trace.items():
        if plan.k not in per_k:
            continue
        result = ctx.traced.results.get(label)
        plain = ctx.plain.results.get(label)
        meta = ctx.traced.meta.get(label, {})
        if result is None or not result.passed or plain is None or not plain.passed:
            continue
        if meta.get("scaffold_marker") or meta.get("scaffold_sentinel"):
            continue
        if ctx.settings.require_req_tag and not (set(meta.get("req", [])) & reqs):
            continue
        tests.append(label)
    return sorted(tests)


def run_mutations(
    *,
    project_root: Path,
    settings: TraceSettings,
    run_dir: Path,
    record: dict[str, Any],
    ctx: GateContext,
    resolved: Resolved,
    plain_sandbox: Path | None,
    log: Log,
    decision_ids: Sequence[str] | None = None,
    executable: str | None = None,
) -> None:
    """Mutate and run with the run's tracer (`ctx.tracer`); writes `mutation/*.json` and lists them
    in `record['mutation']`. `executable` overrides the test runtime's executable (Python: the
    interpreter), for evidence that stores only a portable name."""
    tracer = ctx.tracer
    traced = ctx.traced
    assert traced is not None
    if decision_ids is None:
        if settings.mutation == "all":
            decision_ids = [t.decision_id for t in resolved.targets]
        else:
            decision_ids = list(settings.mutation_decisions)
    by_id = {t.decision_id: t for t in resolved.targets}
    own_temp: Path | None = None
    sandbox = plain_sandbox
    if sandbox is None:
        own_temp = Path(tempfile.mkdtemp(prefix="rr-mutate-"))
        sandbox = own_temp / "project"
        exclude = list(settings.copy_exclude)
        if settings.evidence_dir:
            exclude.append(Path(settings.evidence_dir).parts[0])
        copy_project(project_root, sandbox, exclude, copy_git=settings.copy_git)
    scratch = Path(tempfile.mkdtemp(prefix="rr-mutate-out-"))
    hook_dir = run_dir / ev.HOOK_DIR
    (run_dir / ev.MUTATION_DIR).mkdir(exist_ok=True)
    try:
        for did in decision_ids:
            target = by_id.get(did)
            if target is None or target.decision is None or target.problem is not None:
                log(f"mutation: skipping {did} (not a usable lock target)")
                continue
            if did not in ctx.plans:
                log(f"mutation: skipping {did} (not instrumented, no exercising tests known)")
                continue
            tests = exercising_tests(ctx, did)
            rel = (Path(record["source_root"]) / target.decision.path).as_posix()
            if record["source_root"] == ".":
                rel = target.decision.path
            file = sandbox / rel
            original = file.read_text(encoding="utf-8")
            conditions: dict[str, dict[str, Any]] = {}
            for cond in target.entry["conditions"]:
                cid = cond["id"]
                start = time.monotonic()
                outcome: dict[str, Any] = {
                    "status": "error",
                    "killed_by": [],
                    "tests_run": len(tests),
                    "pytest_exit_code": None,
                    "note": "",
                }
                if not tests:
                    outcome["note"] = "no test that passed in both runs exercised this decision"
                else:
                    try:
                        mutant = tracer.mutate(original, target.decision, cid)
                    except Untraceable as exc:
                        mutant = original
                        outcome["note"] = f"cannot build mutant: {exc}"
                    if mutant == original:
                        outcome["note"] = outcome["note"] or "mutation did not change the source"
                    else:
                        sandbox_write(sandbox, file, mutant)
                        try:
                            result = tracer.run_mutant(
                                MutantRequest(
                                    settings=settings,
                                    project_root=project_root,
                                    sandbox=sandbox,
                                    runtime_dir=hook_dir,
                                    scratch=scratch,
                                    run_id=record["run_id"],
                                    role=f"mutant-{cid}",
                                    tests=tracer.rerun_args(traced, tests),
                                    log_path=scratch / f"{_slug(did)}-{cid}.log",
                                    executable=executable,
                                )
                            )
                        finally:
                            sandbox_write(sandbox, file, original)
                        outcome["pytest_exit_code"] = result.exit_code
                        outcome["status"] = result.status
                        outcome["killed_by"] = list(result.killed_by)
                        outcome["note"] = result.note
                outcome["seconds"] = round(time.monotonic() - start, 3)
                conditions[cid] = outcome
                log(f"mutation {did} {cid}: {outcome['status']}")
            payload: dict[str, Any] = {
                "schema": ev.MUTATION_SCHEMA,
                "schema_status": "provisional",
                "run_id": record["run_id"],
                "decision_id": did,
                "source_hash": target.entry["source_hash"],
                "operator": "negate-condition",
                "conditions": conditions,
            }
            payload["binding"] = ev.process_binding(payload)
            name = _slug(did) + ".json"
            path = run_dir / ev.MUTATION_DIR / name
            path.write_text(ev.dumps(payload), encoding="utf-8")
            record["mutation"][did] = {"file": name, "sha256": ev.sha256_file(path)}
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
        if own_temp is not None:
            shutil.rmtree(own_temp, ignore_errors=True)
