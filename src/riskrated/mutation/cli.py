"""`rr mutation run|list` and `rr check mutation`.

    rr mutation run  [--decision ID ...] [--run DIR] [--python PY] [--evidence-dir DIR]
    rr mutation list [--json] [--evidence-dir DIR]
    rr check mutation [--dispositions FILE] [--json] [--evidence-dir DIR]

Common options: `--project DIR` (default .) and `--config FILE` (default PROJECT/riskrated.toml).
Exit codes: 0 pass (or `[mode] stage = "report-only"`), 1 gate failed, 2 configuration or tool
error. The gate is off unless riskrated.toml has a `[mutation]` table. `run` needs a stored
`rr trace run` of the CURRENT tree (the mutants are run by `rr trace mutate`'s machinery); the
check reads the stored results and never executes target code.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from riskrated.authz.cli import register_rows
from riskrated.authz.identify import identify
from riskrated.authz.render import dumps
from riskrated.authz.settings import parse_authz, read_toml, repo_root
from riskrated.decisions.cli_ext import scan_prefix
from riskrated.decisions.dispositions import DispositionError, load_dispositions
from riskrated.decisions.ir import Decision
from riskrated.decisions.lockfile import LockError
from riskrated.decisions.scan import scan_path
from riskrated.errors import ConfigError, RiskratedError
from riskrated.mutation.check import MutationResult, evaluate
from riskrated.mutation.render import render_text, to_json
from riskrated.mutation.settings import MutationSettings, parse_mutation
from riskrated.mutation.store import load_results
from riskrated.scan_settings import policy_for_config
from riskrated.tracing import evidence as ev
from riskrated.tracing.cli import mutate_stored_run
from riskrated.tracing.config import load_settings as load_trace_settings
from riskrated.tracing.hookpin import HookPinError
from riskrated.tracing.proc import RunnerError
from riskrated.tracing.sandbox import SandboxError

EXIT_OK, EXIT_GATE_FAILURE, EXIT_ERROR = 0, 1, 2
USAGE = (__doc__ or "").strip()
_TOOL_ERRORS = (
    RiskratedError,
    RunnerError,
    SandboxError,
    ev.EvidenceError,
    HookPinError,
    LockError,
    json.JSONDecodeError,
)


@dataclass
class Prepared:
    project: Path
    settings: MutationSettings
    config_path: Path
    raw: dict[str, object]
    evidence_root: Path
    decisions: dict[str, Decision]
    required: dict[str, list[str]]
    warnings: list[str]


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--project", default=".", help="project root (default: .)")
    p.add_argument("--config", help="riskrated.toml (default: PROJECT/riskrated.toml)")
    p.add_argument("--evidence-dir", help="evidence root (default: [tracing].evidence_dir)")


def prepare(ns: argparse.Namespace) -> Prepared:
    project = Path(ns.project).resolve()
    config_path = Path(ns.config).resolve() if ns.config else project / "riskrated.toml"
    if not config_path.is_file():
        raise ConfigError(
            f"{config_path}: no riskrated.toml; the mutation gate is configured by a [mutation] "
            f"table (see docs/how-it-mutates-security-decisions.md), pass --config FILE or "
            f"--project DIR"
        )
    raw = read_toml(config_path)
    settings = parse_mutation(raw, config_path)
    if settings is None:
        raise ConfigError(
            f"{config_path}: no [mutation] table, so the mutation gate is off; add one (for "
            f"example `[mutation]` with `security = true` next to an `[authz]` table, or "
            f"`decisions = [...]`) or do not run this command"
        )
    trace = load_trace_settings(config_path)
    evidence_arg = getattr(ns, "evidence_dir", None) or trace.evidence_dir
    warnings: list[str] = []
    required: dict[str, list[str]] = {}
    authz = parse_authz(raw, config_path)
    if settings.security and authz is not None:
        if authz.source_root != settings.source_root:
            raise ConfigError(
                f"{config_path}: [mutation].source_root {settings.source_root!r} differs from "
                f"[authz].source_root {authz.source_root!r}; decision ids are relative to the "
                f"source root, so set both to the lock root of your `rr trace run`"
            )
        ident = identify(project, authz, config_path=config_path)
        scan = ident.scan
        skipped = 0
        for item in ident.items:
            if not item.decision.id.rpartition("::")[2].isdigit():  # sql1, seq1: not traceable
                skipped += 1
                continue
            required.setdefault(item.decision.id, []).append("[authz]: " + "; ".join(item.reasons))
        if skipped:
            warnings.append(
                f"{skipped} authorization decision(s) are SQL or sequence forms (ids ending "
                f"sqlN, seqN): `rr trace` cannot instrument them, so they are not mutation-required"
            )
        warnings.extend(f"authz rule matched nothing: {r}" for r in ident.not_found)
    else:
        root = project / settings.source_root
        if not root.is_dir():
            raise ConfigError(
                f"{config_path}: [mutation].source_root {settings.source_root!r} is not a "
                f"directory under {project}; fix the path"
            )
        scan = scan_path(root, root, 12, policy=policy_for_config(config_path, root))
    for did in settings.decisions:
        required.setdefault(did, []).append("[mutation].decisions")
    if not required:
        raise ConfigError(
            f"{config_path}: no decision is mutation-required (no [authz] decision identified "
            f"and [mutation].decisions is empty); configure `[authz]` or list decision ids"
        )
    return Prepared(
        project,
        settings,
        config_path,
        raw,
        (project / evidence_arg),
        {d.id: d for d in scan.decisions},
        required,
        warnings,
    )


def run_check(
    prep: Prepared,
    *,
    run: Path | None = None,
    dispositions: str | None = None,
    today: date | None = None,
) -> MutationResult:
    results, warnings, _ = load_results(prep.evidence_root, run)
    records: list[dict[str, object]] = []
    path_arg = dispositions or prep.settings.dispositions
    if path_arg:
        try:
            records = [dict(r) for r in load_dispositions(prep.project / path_arg)]
        except DispositionError as exc:
            raise ConfigError(
                f'{exc}; create it (`{{"schema_version": 1, "schema_status": "provisional", '
                f'"dispositions": []}}`) or fix the path'
            ) from exc
    rows = register_rows(prep.raw, prep.config_path) if records else None
    root = prep.project / prep.settings.source_root
    prefix = scan_prefix(root, repo_root(prep.project))
    return evaluate(
        prep.project,
        prep.settings,
        prep.decisions,
        prep.required,
        results,
        records=records,
        rows=rows,
        path_prefix=prefix,
        today=today,
        warnings=[*prep.warnings, *warnings],
    )


def _warn(result: MutationResult) -> None:
    for warning in result.warnings:
        print(f"rr: warning: {warning}", file=sys.stderr)


def _check(argv: list[str], prog: str) -> int:
    p = argparse.ArgumentParser(prog=prog, description="check stored mutation results")
    _add_common(p)
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--dispositions", help="disposition file (default: [mutation].dispositions)")
    ns = p.parse_args(argv)
    prep = prepare(ns)
    result = run_check(prep, dispositions=ns.dispositions)
    _warn(result)
    if ns.json:
        sys.stdout.write(dumps(to_json(result)))
    else:
        print(render_text(result, detail=False))
    if result.passed:
        if not ns.json:
            print("gate: PASS (mutation)")
        return EXIT_OK
    if prep.settings.stage == "report-only":
        if not ns.json:
            print("stage report-only: findings reported, build not failed")
        return EXIT_OK
    if not ns.json:
        print(
            f"gate: FAIL (mutation): {len(result.open_findings)} finding(s); add the missing "
            f"assertions, re-run `rr trace run` and `rr mutation run`, or record a disposition"
        )
    return EXIT_GATE_FAILURE


def _list(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr mutation list", description="list mutation status")
    _add_common(p)
    p.add_argument("--json", action="store_true")
    ns = p.parse_args(argv)
    result = run_check(prepare(ns))
    _warn(result)
    if ns.json:
        sys.stdout.write(dumps(to_json(result)))
        return EXIT_OK
    print(render_text(result, detail=True))
    print("this is a listing, not a verdict (run `rr check mutation`)")
    return EXIT_OK


def _run(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        prog="rr mutation run", description="run the mutants of the required decisions"
    )
    _add_common(p)
    p.add_argument("--decision", action="append", help="limit to this decision id (repeatable)")
    p.add_argument("--run", help="evidence directory of the `rr trace run` to mutate")
    p.add_argument("--python", help="interpreter for the mutation runs")
    ns = p.parse_args(argv)
    prep = prepare(ns)
    for warning in prep.warnings:
        print(f"rr: warning: {warning}", file=sys.stderr)
    selected = sorted(ns.decision or prep.required)
    unknown = [d for d in selected if d not in prep.decisions]
    if unknown:
        raise ConfigError(
            f"no such decision under source_root {prep.settings.source_root!r}: "
            f"{', '.join(unknown[:5])}; see `rr mutation list` for the required ids"
        )
    log: list[str] = []
    try:
        run_dir, _ = mutate_stored_run(ns, selected, ns.python, log.append)
    except ev.EvidenceError as exc:
        raise ev.EvidenceError(
            f"{exc}. `rr mutation run` mutates a stored `rr trace run` of the current tree: "
            f"run `rr trace run` first (same source_root, lock and settings)"
        ) from exc
    for line in log:
        print(line, file=sys.stderr)
    results, _, _ = load_results(None, run_dir)
    missing = [d for d in selected if d not in results]
    bad = [d for d in selected if d in results and results[d].payload is None]
    for did in selected:
        stored = results.get(did)
        if stored is None or stored.payload is None:
            continue
        counts: dict[str, int] = {}
        for c in stored.conditions.values():
            counts[str(c.get("status"))] = counts.get(str(c.get("status")), 0) + 1
        print(
            f"{did}: "
            + ", ".join(f"{n} {k}" for k, n in sorted(counts.items()))
            + f" (run {stored.run_id})"
        )
    if missing or bad:
        names = ", ".join((missing + bad)[:5])
        print(
            f"rr mutation run: error: no usable mutation result for {names}; the decision is "
            f"probably not in the lock or not instrumented (see the messages above); add it to "
            f"the decisions lock and re-run `rr trace run`",
            file=sys.stderr,
        )
        return EXIT_ERROR
    print(f"mutation results written under {run_dir}; judge them with `rr check mutation`")
    return EXIT_OK


def _check_sub(argv: list[str]) -> int:
    return _check(argv, "rr mutation check")


def check_main(argv: list[str]) -> int:
    try:
        return _check(argv, "rr check mutation")
    except SystemExit as exc:  # argparse
        return exc.code if isinstance(exc.code, int) else EXIT_ERROR
    except _TOOL_ERRORS as exc:
        print(f"rr check mutation: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def main(argv: list[str]) -> int:
    if not argv or argv[0] in {"-h", "--help"}:
        print(USAGE)
        return EXIT_OK
    command, rest = argv[0], argv[1:]
    handlers = {"run": _run, "list": _list, "check": _check_sub}
    handler = handlers.get(command)
    if handler is None:
        print(f"rr mutation: unknown command {command!r}\n{USAGE}", file=sys.stderr)
        return EXIT_ERROR
    try:
        return handler(rest)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_ERROR
    except _TOOL_ERRORS as exc:
        print(f"rr mutation: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
