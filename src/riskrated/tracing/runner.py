"""Run the target's test suite twice (plain and instrumented) and write the evidence directory.

Flow (plan 04 sections 3 and 4):

1. Resolve the in-scope decisions from the decisions lockfile and re-derive each one from the
   current source; a decision whose expression changed since the lock, or whose lock entry differs
   from a fresh derivation, is flagged (and fails the gate) instead of being traced.
2. Copy the project twice into a temporary directory (the target tree is never written to): a plain
   copy and a copy whose in-scope modules are rewritten by the language's tracer
   (`seam.TracerSupport`; the registry is `tracers`, Python's is `langs/python.py`).
3. Run the language tracer's test runner in each copy (Python: `python -m pytest` with the hook
   plugin loaded, `-p riskrated_trace_plugin`), in a sanitized environment, under a timeout.
4. Rerun the tests that currently carry a pair (`flake_reruns` times, traced) until every witness
   test has been checked; unstable tests and unreproduced observations are excluded.
5. Optionally run the mutation check for the decisions the settings select.
6. Write the run record; the gate (`gate.evaluate`) reads only what was written.
"""

from __future__ import annotations

import shutil
import tempfile
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from riskrated.decisions import languages as langs
from riskrated.decisions import lockfile
from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.ir import Decision
from riskrated.decisions.solver import Criterion, EvalModel
from riskrated.tracing import evidence as ev
from riskrated.tracing import sandbox as sb
from riskrated.tracing import tracers
from riskrated.tracing.config import DEFAULT_LANGUAGE, TraceSettings
from riskrated.tracing.context import load_context
from riskrated.tracing.gate import GateResult, Target, evaluate
from riskrated.tracing.plan import DecisionPlan, Untraceable
from riskrated.tracing.proc import RunnerError
from riskrated.tracing.seam import MODE_PLAIN, MODE_TRACE, RunRequest

EXCLUDE_NAMES = frozenset(
    {
        ".git",
        ".hg",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".riskrated",
        ".tox",
        ".eggs",
    }
)

Log = Callable[[str], None]


@dataclass(slots=True)
class Resolved:
    lock: lockfile.Lock
    lock_path: Path
    source_root: Path
    targets: list[Target]
    by_file: dict[str, list[Decision]]


def make_run_id() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]


def copy_project(
    src: Path, dst: Path, extra_exclude: Sequence[str], *, copy_git: bool = False
) -> None:
    """Copy the project without symlinks (see `sandbox.copy_project`). `copy_git` keeps `.git` in
    the copy; it is still left out of the tree digests (`tree_names`) either way."""
    names = EXCLUDE_NAMES - {".git"} if copy_git else EXCLUDE_NAMES
    try:
        if copy_git:
            sb.refuse_linked_git(src)
        sb.copy_project(src, dst, names | set(extra_exclude))
    except sb.SandboxError as exc:
        raise RunnerError(str(exc)) from exc


# --------------------------------------------------------------------------------------------
# Decision resolution
# --------------------------------------------------------------------------------------------


def resolve_targets(lock_path: Path, language: str = DEFAULT_LANGUAGE) -> Resolved:
    """Resolve the lock's decisions against the current source. Only decisions of `language` (the
    language this run traces) can be instrumented; others get a problem that fails them."""
    try:
        lock = lockfile.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, lockfile.LockError) as exc:
        raise RunnerError(f"cannot use lockfile {lock_path}: {exc}") from exc
    source_root = lock_path.resolve().parent
    config = Config(
        criterion=Criterion(lock.config["criterion"]),
        cap=int(lock.config["condition_cap"]),
        model=EvalModel(lock.config["model"]),
    )
    targets: dict[str, Target] = {}
    by_file: dict[str, list[Decision]] = {}
    entries_by_path: dict[str, list[dict[str, Any]]] = {}
    for entry in lock.decisions:
        entries_by_path.setdefault(entry["path"], []).append(entry)
    for path, entries in sorted(entries_by_path.items()):
        support = langs.get_by_path(path)
        entry_language = support.language if support else str(entries[0].get("language", "unknown"))
        if support is None or tracers.get(support.language) is None:
            # Fail closed with a distinct finding: never covered, never a crash.
            no_tracer = (
                f"no tracer for {entry_language}: structural coverage evidence cannot be "
                "produced; this is not a pass"
            )
            for entry in entries:
                targets[entry["id"]] = Target(entry["id"], entry, None, no_tracer)
            continue
        if support.language != language:
            other_run = (
                f"not traced in this run: this run traces {language} and {entry_language} "
                f"decisions need their own run (`rr trace run --language {entry_language}`); "
                "this is not a pass"
            )
            for entry in entries:
                targets[entry["id"]] = Target(entry["id"], entry, None, other_run)
            continue
        file = source_root / path
        inside = file.resolve().is_relative_to(source_root)
        if not inside or not file.is_file():
            file_problem = (
                f"source file {path} resolves outside the source root"
                if not inside
                else f"source file {path} is missing"
            )
            for entry in entries:
                targets[entry["id"]] = Target(entry["id"], entry, None, file_problem)
            continue
        try:
            decisions = {
                d.id: d
                for d in support.extract(
                    file.read_text(encoding="utf-8"), path, condition_cap=config.cap
                )
            }
        except (
            support.parse_failure,
            SyntaxError,
            UnicodeDecodeError,
            ValueError,
            RecursionError,
        ) as exc:
            for entry in entries:
                targets[entry["id"]] = Target(
                    entry["id"], entry, None, f"source file {path} cannot be analyzed: {exc}"
                )
            continue
        for entry in entries:
            decision = decisions.get(entry["id"])
            problem: str | None = None
            if decision is None:
                problem = "the decision no longer exists in the source (lock is stale)"
            elif decision.source_hash != entry["source_hash"]:
                problem = (
                    "the expression changed since the lock "
                    f"({entry['source_hash'][:12]} -> {decision.source_hash[:12]}); lock is stale"
                )
            else:
                fresh = lockfile.build_entry(
                    analyze_decision(decision, config), entry.get("requirement_ids", ())
                )
                volatile = {"consequence", "form", "ordinal"}
                if {k: v for k, v in fresh.items() if k not in volatile} != {
                    k: v for k, v in entry.items() if k not in volatile
                }:
                    problem = (
                        "the lock entry differs from a fresh derivation (stale or hand-edited lock)"
                    )
            targets[entry["id"]] = Target(entry["id"], entry, decision, problem)
            if decision is not None and problem is None:
                by_file.setdefault(path, []).append(decision)
    return Resolved(
        lock, lock_path, source_root, [targets[e["id"]] for e in lock.decisions], by_file
    )


# --------------------------------------------------------------------------------------------
# The run
# --------------------------------------------------------------------------------------------


def _rel_posix(path: Path, base: Path) -> str:
    try:
        return path.resolve().relative_to(base.resolve()).as_posix() or "."
    except ValueError as exc:
        raise RunnerError(f"{path} is not inside the project root {base}") from exc


def trace_run(
    project_root: Path,
    settings: TraceSettings,
    *,
    lock_path: Path,
    tool_version: str,
    config_path: Path | None,
    log: Log,
    run_id: str | None = None,
    keep_sandbox: bool = False,
) -> tuple[Path, GateResult]:
    settings.validate()
    tracer = tracers.get(settings.language)
    if tracer is None:
        raise RunnerError(
            f"no tracer for {settings.language}: structural coverage evidence cannot be produced; "
            f"this is not a pass (languages with a tracer: {', '.join(tracers.known())})"
        )
    tracer.validate_settings(settings)
    project_root = project_root.resolve()
    lock_path = lock_path.resolve()
    if not lock_path.is_file():
        raise RunnerError(
            f"decisions lockfile not found: {lock_path} (run `rr scan --update` first)"
        )
    source_rel = _rel_posix(lock_path.parent, project_root)
    resolved = resolve_targets(lock_path, settings.language)
    evidence_root = (project_root / settings.evidence_dir).resolve()
    run_id = run_id or make_run_id()
    run_dir = evidence_root / run_id
    if run_dir.exists():
        raise RunnerError(f"evidence directory already exists: {run_dir}")
    run_dir.mkdir(parents=True)
    trace_dir = run_dir / ev.TRACE_DIR
    trace_dir.mkdir()
    hook_dir = run_dir / ev.HOOK_DIR
    hook_version = tracer.runtime.install(hook_dir)

    exclude = [*settings.copy_exclude, *tracer.copy_exclude]
    try:
        top = Path(settings.evidence_dir).parts[0]
        exclude.append(top)
    except IndexError:
        pass
    temp = Path(tempfile.mkdtemp(prefix="rr-trace-"))
    try:
        plain_box = temp / "plain"
        traced_box = temp / "traced"
        log(f"copying {project_root} to {temp} (the original is never modified)")
        copy_project(project_root, plain_box, exclude, copy_git=settings.copy_git)
        copy_project(project_root, traced_box, exclude, copy_git=settings.copy_git)
        tree_names = sorted(EXCLUDE_NAMES | set(exclude))
        tree_files = ev.tree_digests(plain_box, tree_names)

        # Rewrite
        plans: list[DecisionPlan] = []
        untraceable: dict[str, str] = {}
        untraceable_codes: dict[str, str] = {}
        sources: dict[str, dict[str, str]] = {}
        manifest_files: dict[str, str] = {}
        ordered_ids = sorted(t.decision_id for t in resolved.targets)
        k_of = {did: i for i, did in enumerate(ordered_ids)}
        for path, decisions in sorted(resolved.by_file.items()):
            rel = (Path(source_rel) / path).as_posix() if source_rel != "." else path
            try:
                original = sb.checked_path(traced_box, traced_box / rel).read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError, sb.SandboxError) as exc:
                raise RunnerError(
                    f"cannot read the source {rel} in the sandbox copy: {exc}"
                ) from exc
            try:
                rewritten = tracer.rewrite(original, decisions, k_of)
            except Untraceable as exc:
                for d in decisions:
                    untraceable[d.id] = str(exc)
                    if exc.code:
                        untraceable_codes[d.id] = exc.code
                continue
            plans.extend(replace(p, file=rel) for p in rewritten.plans)
            untraceable.update(rewritten.untraceable)
            untraceable_codes.update(rewritten.untraceable_codes)
            if rewritten.plans:
                sb.write_text(traced_box, traced_box / rel, rewritten.source)
                inst_dest = run_dir / ev.INSTRUMENTED_DIR / rel
                inst_dest.parent.mkdir(parents=True, exist_ok=True)
                sb.write_text(run_dir, inst_dest, rewritten.source)
                sources[rel] = {
                    "original_sha256": ev.sha256_bytes(original.encode("utf-8")),
                    "instrumented_sha256": ev.sha256_bytes(rewritten.source.encode("utf-8")),
                }
                manifest_files[rel] = sources[rel]["instrumented_sha256"]
        plans.sort(key=lambda p: p.k)
        plan_doc = {
            "schema": "rr-trace-plan",
            "schema_version": 1,
            "schema_status": "provisional",
            "decisions": [p.to_json() for p in plans],
        }
        plan_hash = ev.canonical_digest(plan_doc)
        plan_path = run_dir / ev.PLAN_FILE
        plan_path.write_text(ev.dumps(plan_doc), encoding="utf-8")
        manifest = run_dir / ev.INSTRUMENTED_DIR / ev.MANIFEST_FILE
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text(ev.dumps({"files": manifest_files}), encoding="utf-8")
        shutil.copyfile(lock_path, run_dir / ev.LOCK_COPY)
        log(
            f"instrumented {len(plans)} decision(s) in {len(sources)} file(s); "
            f"{len(untraceable)} untraceable"
        )

        runs: dict[str, dict[str, Any]] = {}

        def do_run(role: str, sandbox: Path, mode: str, args: Sequence[str]) -> None:
            result = tracer.run_tests(
                RunRequest(
                    settings=settings,
                    project_root=project_root,
                    sandbox=sandbox,
                    run_dir=run_dir,
                    runtime_dir=hook_dir,
                    trace_dir=trace_dir,
                    run_id=run_id or "",
                    role=role,
                    mode=mode,
                    plan_hash=plan_hash,
                    plan_path=plan_path if mode == MODE_TRACE else None,
                    manifest_path=manifest if mode == MODE_TRACE else None,
                    args=tuple(args),
                )
            )
            runs[role] = {
                "command": result.command,
                "exit_code": result.exit_code,
                "duration_seconds": result.seconds,
                "timed_out": result.timed_out,
                "files": tracer.trace_files(trace_dir, role),
            }
            log(f"  {role}: {tracer.runner_label} exit {result.exit_code} in {result.seconds}s")

        log("running the suite uninstrumented ...")
        do_run("plain", plain_box, MODE_PLAIN, settings.test_args)
        log("running the suite instrumented ...")
        do_run("traced", traced_box, MODE_TRACE, settings.test_args)

        traced_data, _ = tracer.collect(
            run_dir,
            {"runs": runs, "run_id": run_id, "hook_version": hook_version, "plan_hash": plan_hash},
            "traced",
        )
        test_files = tracer.test_inputs(plain_box, traced_data) if traced_data is not None else {}
        config_digest = (
            ev.sha256_file(config_path)
            if config_path is not None and config_path.is_file()
            else None
        )
        record: dict[str, Any] = {
            "schema": ev.SCHEMA,
            "schema_version": ev.SCHEMA_VERSION,
            "schema_status": ev.SCHEMA_STATUS,
            "run_id": run_id,
            "created_utc": datetime.now(UTC).isoformat(timespec="seconds"),
            "tool_version": tool_version,
            "hook_version": hook_version,
            "plan_hash": plan_hash,
            "project_root": "<project>",
            "lock": _rel_posix(lock_path, project_root),
            "source_root": source_rel,
            "criterion": resolved.lock.config["criterion"],
            "settings": tracer.portable_settings(settings, project_root),
            "environment": tracer.environment(settings, project_root),
            "coverage_level": "source-level",
            "binding": {
                "git_sha": ev.git_sha(project_root),
                "lock_sha256": ev.sha256_file(lock_path),
                "config_sha256": config_digest,
                "test_files": test_files,
                "sources": sources,
                "tree": {"excluded": tree_names, "files": tree_files},
                "control_baseline_sha256": None,
            },
            "targets": {
                t.decision_id: {
                    "problem": t.problem,
                    "untraceable": untraceable.get(t.decision_id),
                    "untraceable_code": untraceable_codes.get(t.decision_id),
                }
                for t in resolved.targets
            },
            "runs": runs,
            "flake": {"reruns": settings.flake_reruns, "batches": []},
            "mutation": {},
            **tracers.record_fields(tracer),
        }

        def save() -> GateResult:
            ev.bind_record_parts(record)
            (run_dir / ev.RECORD_FILE).write_text(ev.dumps(record), encoding="utf-8")
            ctx = load_context(run_dir, project_root, check_tree=False, tool_version=tool_version)
            return evaluate(ctx)

        gate = save()
        reruns_done = 0
        while settings.flake_reruns > 0:
            checked = {n for b in record["flake"]["batches"] for n in b["tests"]}
            needed = sorted(gate.witness_tests() - checked)
            if not needed:
                break
            log(
                f"rerunning {len(needed)} witness test(s) x{settings.flake_reruns} "
                "for flake control ..."
            )
            assert traced_data is not None
            rerun_args = tracer.rerun_args(traced_data, needed)
            roles = []
            for _ in range(settings.flake_reruns):
                reruns_done += 1
                role = f"rerun-{reruns_done}"
                do_run(role, traced_box, MODE_TRACE, rerun_args)
                roles.append(role)
            record["flake"]["batches"].append({"tests": needed, "roles": roles})
            gate = save()

        if settings.mutation != "off":
            from riskrated.tracing.mutate import run_mutations

            ctx = load_context(run_dir, project_root, check_tree=False, tool_version=tool_version)
            run_mutations(
                project_root=project_root,
                settings=settings,
                run_dir=run_dir,
                record=record,
                ctx=ctx,
                resolved=resolved,
                plain_sandbox=plain_box,
                log=log,
            )
            gate = save()
        return run_dir, gate
    finally:
        if keep_sandbox:
            log(f"kept sandbox at {temp}")
        else:
            shutil.rmtree(temp, ignore_errors=True)
