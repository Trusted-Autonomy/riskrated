"""Load a run's evidence directory into a `GateContext` (shared by `run`, `check` and `report`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from riskrated.decisions import lockfile
from riskrated.decisions.dispositions import DispositionError
from riskrated.tracing import evidence as ev
from riskrated.tracing import tracers
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.gate import (
    FlakeData,
    GateContext,
    Target,
    load_dispositions,
)
from riskrated.tracing.plan import DecisionPlan
from riskrated.tracing.seam import TracerSupport


def _first_line(log: Path) -> str:
    """First non-empty line of a runner log, trimmed; empty text when the log is unreadable."""
    try:
        with log.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.strip():
                    return line.strip()[:300]
    except OSError:
        pass
    return "(no output)"


def compute_flake(
    record: dict[str, Any],
    run_dir: Path,
    traced: ev.RunData,
    tracer: TracerSupport,
    collected: list[ev.RunData] | None = None,
) -> tuple[FlakeData, list[str]]:
    """Derive per-test stability from the verified rerun traces (never from stored summaries).

    Each rerun's `RunData` is also appended to `collected` when given."""
    flake_info = record.get("flake", {"reruns": 0, "batches": []})
    flake = FlakeData(reruns=int(flake_info["reruns"]))
    problems: list[str] = []
    for batch in flake_info["batches"]:
        reruns: list[ev.RunData | None] = []
        ran: list[bool] = []
        for role in batch["roles"]:
            data, probs = tracer.collect(run_dir, record, role)
            problems.extend(probs)
            reruns.append(data)
            if collected is not None and data is not None:
                collected.append(data)
            exit_code = int(record["runs"][role]["exit_code"])
            ran.append(tracer.rerun_executed(exit_code))
            if not ran[-1] and not any(n["role"] == role for n in flake.not_run):
                flake.not_run.append(
                    {
                        "role": role,
                        "exit_code": exit_code,
                        "first_line": _first_line(run_dir / ev.LOGS_DIR / f"{role}.log"),
                    }
                )
        for nodeid in batch["tests"]:
            base = traced.results.get(nodeid)
            outcomes = ["passed" if base is not None and base.passed else "failed"]
            reproduced: dict[int, set[str]] = {
                k: set(events) for k, events in traced.trace.get(nodeid, {}).items()
            }
            for data, executed in zip(reruns, ran, strict=True):
                if not executed:
                    outcomes.append("rerun-not-run")
                    continue
                result = data.results.get(nodeid) if data is not None else None
                if result is None:
                    outcomes.append("missing")
                    rerun_events: dict[int, dict[str, int]] = {}
                else:
                    outcomes.append("passed" if result.passed else "failed")
                    rerun_events = data.trace.get(nodeid, {}) if data is not None else {}
                for k in list(reproduced):
                    reproduced[k] &= set(rerun_events.get(k, {}))
            flake.checked[nodeid] = {
                "outcomes": outcomes,
                "mixed": "passed" in outcomes
                and any(o not in ("passed", "rerun-not-run") for o in outcomes),
                "reproduced": {str(k): sorted(v) for k, v in sorted(reproduced.items())},
            }
    return flake, problems


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def force_terminated_outcome(
    settings: TraceSettings, runs: list[ev.RunData]
) -> tuple[list[ev.IgnoredTermination], list[str], list[str]]:
    """(ignored files, notes, problems) for the run's `force_terminated` entries.

    Every entry that covered a cut-short file is a note with the reason and the counts; an entry
    that covered none is a problem (a stale entry would hide a kill nobody has looked at)."""
    ignored = [i for run in runs for i in run.ignored]
    notes: list[str] = []
    problems: list[str] = []
    for index, entry in enumerate(settings.force_terminated):
        hits = [i for i in ignored if i.flag == index]
        if not hits:
            problems.append(
                f"stale-force-terminated: `[tracing] force_terminated` entry {index + 1} "
                f"({entry.describe()}: {entry.reason}) matched no cut-short trace file in this "
                "run; remove it, or fix its pattern if the kill is still expected"
            )
            continue
        by_role: dict[str, int] = {}
        for hit in hits:
            by_role[hit.role] = by_role.get(hit.role, 0) + 1
        dropped = sum(1 for h in hits if h.partial_line_dropped)
        kept = sum(h.complete_lines for h in hits)
        roles = ", ".join(f"{role} {n}" for role, n in by_role.items())
        notes.append(
            f"ignored: force-terminated ({entry.reason}): {entry.describe()}, "
            f"{_plural(len(hits), 'trace file')} ({roles}); "
            f"{_plural(kept, 'complete line')} kept as evidence"
            + (f"; {_plural(dropped, 'half-written last line')} dropped" if dropped else "")
        )
    return ignored, notes, problems


def load_context(
    run_dir: Path,
    project_root: Path,
    *,
    check_tree: bool,
    tool_version: str,
    config_digest: str | None = None,
) -> GateContext:
    record = ev.load_record(run_dir)
    tracer = tracers.for_record(record)
    settings = TraceSettings.from_json(record["settings"])
    problems, notes = ev.record_binding_check(record)
    staleness: list[str] = []

    lock_copy = run_dir / ev.LOCK_COPY
    if not lock_copy.is_file() or ev.sha256_file(lock_copy) != record["binding"]["lock_sha256"]:
        raise ev.EvidenceError("the lock copy stored with the run is missing or was edited")
    lock = lockfile.loads(lock_copy.read_text(encoding="utf-8"))

    plan_path = run_dir / ev.PLAN_FILE
    if not plan_path.is_file():
        raise ev.EvidenceError("the run has no plan.json")
    plan_doc = json.loads(plan_path.read_text(encoding="utf-8"))
    if ev.canonical_digest(plan_doc) != record["plan_hash"]:
        raise ev.EvidenceError("plan.json does not match the plan hash in the run record")
    plans = {p["decision_id"]: DecisionPlan.from_json(p) for p in plan_doc["decisions"]}

    target_notes: dict[str, dict[str, Any]] = record["targets"]
    targets = [
        Target(entry["id"], dict(entry), None, target_notes.get(entry["id"], {}).get("problem"))
        for entry in lock.decisions
    ]
    untraceable = {
        did: note["untraceable"] for did, note in target_notes.items() if note.get("untraceable")
    }
    untraceable_codes = {
        did: note["untraceable_code"]
        for did, note in target_notes.items()
        if note.get("untraceable") and note.get("untraceable_code")
    }

    plain, probs = tracer.collect(run_dir, record, "plain")
    problems.extend(probs)
    traced, probs = tracer.collect(run_dir, record, "traced")
    problems.extend(probs)
    flake = FlakeData()
    collected = [d for d in (plain, traced) if d is not None]
    if traced is not None:
        flake, probs = compute_flake(record, run_dir, traced, tracer, collected)
        problems.extend(probs)
    ignored, forced_notes, forced_problems = force_terminated_outcome(settings, collected)
    problems.extend(forced_problems)
    notes.extend(forced_notes)
    mutation, probs = ev.load_mutation(run_dir, record)
    problems.extend(probs)

    dispositions: dict[tuple[str, str], list[dict[str, Any]]] = {}
    waiver_records: list[dict[str, Any]] = []
    if settings.dispositions:
        try:
            dispositions, waiver_records = load_dispositions(project_root / settings.dispositions)
        except DispositionError as exc:
            problems.append(str(exc))

    if check_tree:
        lock_path = project_root / record["lock"]
        staleness.extend(
            ev.verify_against_tree(
                record,
                project_root=project_root,
                lock_path=lock_path,
                config_digest=config_digest,
                tool_version=tool_version,
                run_dir=run_dir,
                runtime=tracer.runtime,
            )
        )
    staleness.extend(ev.instrumented_manifest_ok(run_dir, record))
    return GateContext(
        tracer=tracer,
        settings=settings,
        record=record,
        targets=targets,
        plans=plans,
        untraceable=untraceable,
        untraceable_codes=untraceable_codes,
        source_root=record["source_root"],
        plain=plain,
        traced=traced,
        problems=problems,
        flake=flake,
        mutation=mutation,
        dispositions=dispositions,
        waiver_records=waiver_records,
        staleness=staleness,
        notes=notes,
        ignored_terminations=ignored,
    )
