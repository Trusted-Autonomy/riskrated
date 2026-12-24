"""`rr trace ...` (plan 04). Exit codes: 0 gate green, 1 gate red, 2 configuration or tool error.

rr trace run     [options] [-- <test arguments>]     instrument, run twice, write evidence, gate
                 [--language L]                      trace L's decisions (default python)
rr trace check   [--run DIR]                         re-verify stored evidence against the tree
rr trace report  [--run DIR]                         re-render the report from stored evidence
rr trace mutate  [--run DIR] --decision ID ...       run the mutation check on stored evidence
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from riskrated import __version__
from riskrated.decisions.lockfile import LockError
from riskrated.errors import ConfigError
from riskrated.tracing import evidence as ev
from riskrated.tracing.config import TraceSettings, load_settings
from riskrated.tracing.context import load_context
from riskrated.tracing.gate import MODE, GateContext, GateResult, build_document, evaluate
from riskrated.tracing.hookpin import HookPinError
from riskrated.tracing.proc import RunnerError
from riskrated.tracing.report import render_markdown
from riskrated.tracing.runner import resolve_targets, trace_run
from riskrated.tracing.sandbox import SandboxError

EXIT_OK = 0
EXIT_GATE_FAILURE = 1
EXIT_ERROR = 2
EVIDENCE_JSON = "trace-evidence.json"
REPORT_MD = "report.md"

USAGE = __doc__ or ""


@contextmanager
def _terminate_cleanly() -> Iterator[None]:
    """Turn SIGTERM and SIGHUP into an exit, so the run's `finally` blocks still remove the sandbox
    and kill the test runner's process group (by default the signal ends rr with neither)."""

    def stop(signum: int, _frame: object) -> None:
        raise SystemExit(128 + signum)

    wanted = (signal.SIGTERM, signal.SIGHUP)
    previous = {sig: signal.signal(sig, stop) for sig in wanted}
    try:
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--project", default=".", help="project root (default: .)")
    p.add_argument("--config", help="riskrated.toml (default: PROJECT/riskrated.toml, optional)")
    p.add_argument("--evidence-dir", help="evidence root, relative to the project")


def _config_path(ns: argparse.Namespace, project: Path) -> Path | None:
    if ns.config:
        return Path(ns.config).resolve()
    default = project / "riskrated.toml"
    return default if default.is_file() else None


def _latest_run(project: Path, settings: TraceSettings, explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).resolve()
    root = project / settings.evidence_dir
    runs = (
        sorted(p for p in root.glob("*") if (p / ev.RECORD_FILE).is_file()) if root.is_dir() else []
    )
    if not runs:
        raise ev.EvidenceError(f"no run record under {root}; run `rr trace run` first")
    return runs[-1]


def _emit(run_dir: Path, ctx: GateContext, gate: GateResult) -> None:
    doc = build_document(ctx, gate)
    (run_dir / EVIDENCE_JSON).write_text(ev.dumps(doc), encoding="utf-8")
    (run_dir / REPORT_MD).write_text(render_markdown(doc, ctx.tracer), encoding="utf-8")


def _print_verdict(run_dir: Path, gate: GateResult) -> int:
    for finding in gate.findings:
        print(f"FINDING: {finding}")
    for note in gate.notes:
        print(f"NOTE: {note}")
    for d in gate.decisions:
        print(f"{d.status}  {d.decision_id}")
        if d.waived_line() is not None:
            print(f"    {d.waived_line()}")
        for reason in d.reasons:
            print(f"    - {reason}")
    print(f"decisions: {gate.summary_line()}")
    print(f"gate: {'PASS' if gate.passed else 'FAIL'} ({MODE}, source-level coverage)")
    print(f"evidence: {run_dir}")
    print(f"report:   {run_dir / REPORT_MD}")
    return EXIT_OK if gate.passed else EXIT_GATE_FAILURE


def _cmd_run(argv: list[str]) -> int:
    pytest_args: list[str] = []
    if "--" in argv:
        split = argv.index("--")
        argv, pytest_args = argv[:split], argv[split + 1 :]
    p = argparse.ArgumentParser(prog="rr trace run")
    _common(p)
    p.add_argument("--lock", help="decisions lockfile (default: [tracing].lock under the project)")
    p.add_argument(
        "--language",
        help="language whose decisions this run traces (default: [tracing].language, python)",
    )
    p.add_argument("--python", help="interpreter that runs the target's tests")
    p.add_argument(
        "--pythonpath", action="append", default=None, help="sandbox-relative PYTHONPATH entry"
    )
    p.add_argument("--flake-reruns", type=int)
    p.add_argument("--mutation", choices=["off", "all", "listed"])
    p.add_argument("--mutation-decision", action="append", default=None)
    p.add_argument(
        "--dispositions",
        help="the shared dispositions file: annotates a gap, and holds the `database-evaluated` "
        "waivers (the only waiver class)",
    )
    p.add_argument("--timeout", type=int, help="per pytest run, seconds")
    p.add_argument(
        "--allow-untagged-tests",
        action="store_true",
        help="LOOSENING: accept tests without a req marker (the report states it)",
    )
    p.add_argument("--keep-sandbox", action="store_true")
    ns = p.parse_args(argv)
    project = Path(ns.project).resolve()
    config_path = _config_path(ns, project)
    settings = load_settings(config_path).with_overrides(
        lock=ns.lock,
        language=ns.language,
        test_args=tuple(pytest_args) if pytest_args else None,
        python=ns.python,
        pythonpath=tuple(ns.pythonpath) if ns.pythonpath else None,
        flake_reruns=ns.flake_reruns,
        mutation=ns.mutation,
        mutation_decisions=tuple(ns.mutation_decision) if ns.mutation_decision else None,
        dispositions=ns.dispositions,
        timeout_seconds=ns.timeout,
        evidence_dir=ns.evidence_dir,
        require_req_tag=False if ns.allow_untagged_tests else None,
    )
    lock_path = Path(settings.lock)
    if not lock_path.is_absolute():
        lock_path = project / lock_path
    with _terminate_cleanly():
        run_dir, gate = trace_run(
            project,
            settings,
            lock_path=lock_path,
            tool_version=__version__,
            config_path=config_path,
            log=lambda m: print(m, file=sys.stderr),
            keep_sandbox=ns.keep_sandbox,
        )
    ctx = load_context(run_dir, project, check_tree=False, tool_version=__version__)
    _emit(run_dir, ctx, gate)
    return _print_verdict(run_dir, gate)


def _load(
    ns: argparse.Namespace, *, check_tree: bool
) -> tuple[Path, GateContext, GateResult, Path]:
    project = Path(ns.project).resolve()
    config_path = _config_path(ns, project)
    settings = load_settings(config_path)
    if ns.evidence_dir:
        settings = settings.with_overrides(evidence_dir=ns.evidence_dir)
    run_dir = _latest_run(project, settings, ns.run)
    digest = ev.sha256_file(config_path) if config_path is not None else None
    ctx = load_context(
        run_dir, project, check_tree=check_tree, tool_version=__version__, config_digest=digest
    )
    return run_dir, ctx, evaluate(ctx), project


def _cmd_check(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr trace check")
    _common(p)
    p.add_argument("--run", help="evidence directory of one run (default: the latest)")
    ns = p.parse_args(argv)
    run_dir, ctx, gate, _ = _load(ns, check_tree=True)
    _emit(run_dir, ctx, gate)
    return _print_verdict(run_dir, gate)


def _cmd_report(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr trace report")
    _common(p)
    p.add_argument("--run")
    ns = p.parse_args(argv)
    run_dir, ctx, gate, _ = _load(ns, check_tree=True)
    _emit(run_dir, ctx, gate)
    return _print_verdict(run_dir, gate)


def mutate_stored_run(
    ns: argparse.Namespace,
    decision_ids: Sequence[str],
    python: str | None,
    log: Callable[[str], None],
) -> tuple[Path, GateResult]:
    """Run the mutation check for `decision_ids` on a stored run and re-emit its evidence.

    `ns` carries `project`, `config`, `evidence_dir` and `run` like the `rr trace` commands.
    Shared by `rr trace mutate` and `rr mutation run`; refuses a tree that changed since the run.
    """
    from riskrated.tracing.mutate import run_mutations

    run_dir, ctx, _, project = _load(ns, check_tree=True)
    record = ev.load_record(run_dir)
    if ctx.staleness:
        raise ev.EvidenceError(
            "cannot mutate against a tree that changed since the run: " + "; ".join(ctx.staleness)
        )
    resolved = resolve_targets(project / record["lock"], ctx.settings.language)
    run_mutations(
        project_root=project,
        settings=ctx.settings,
        executable=python,
        run_dir=run_dir,
        record=record,
        ctx=ctx,
        resolved=resolved,
        plain_sandbox=None,
        log=log,
        decision_ids=list(decision_ids),
    )
    (run_dir / ev.RECORD_FILE).write_text(ev.dumps(record), encoding="utf-8")
    ctx = load_context(run_dir, project, check_tree=False, tool_version=__version__)
    gate = evaluate(ctx)
    _emit(run_dir, ctx, gate)
    return run_dir, gate


def _cmd_mutate(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr trace mutate")
    _common(p)
    p.add_argument("--run")
    p.add_argument("--decision", action="append", required=True)
    p.add_argument(
        "--python",
        help="interpreter for the mutation runs (the evidence stores only a portable name)",
    )
    ns = p.parse_args(argv)
    run_dir, gate = mutate_stored_run(
        ns, ns.decision, ns.python, lambda m: print(m, file=sys.stderr)
    )
    return _print_verdict(run_dir, gate)


def main(argv: list[str]) -> int:
    if not argv or argv[0] in {"-h", "--help"}:
        print(USAGE)
        return EXIT_OK
    command, rest = argv[0], argv[1:]
    handlers = {
        "run": _cmd_run,
        "check": _cmd_check,
        "report": _cmd_report,
        "mutate": _cmd_mutate,
    }
    handler = handlers.get(command)
    if handler is None:
        print(f"rr trace: unknown command {command!r}\n{USAGE}", file=sys.stderr)
        return EXIT_ERROR
    try:
        return handler(rest)
    except SystemExit as exc:  # argparse
        return exc.code if isinstance(exc.code, int) else EXIT_ERROR
    except (
        ConfigError,
        RunnerError,
        SandboxError,
        ev.EvidenceError,
        HookPinError,
        LockError,
        json.JSONDecodeError,
    ) as exc:
        print(f"rr trace: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
