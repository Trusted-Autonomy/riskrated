"""`rr` commands added by phase 1b (plan 01, 5.3 to 5.8). Reached from `riskrated.cli.main`
through a small dispatch hook (the same pattern as `rr scan`).

    rr check scoring|profile|requirements|req-links|ratchet|all [--allow-missing-run]
    rr check baseline (--base FILE | --base-ref REF)
    rr check report FILE
    rr baseline update [--base FILE | --base-ref REF --approver NAME --reason TEXT [--date D]]
    rr baseline diff (--base FILE | --base-ref REF)
    rr ratchet init --reason TEXT --accepted-by NAME | update | check
    rr score compare A B | export --rater NAME [--out F] | map-legacy [--out F] [--report]
    rr assurance --report-version X [--skip-tests] [--base FILE | --base-ref REF] [--out F]

Exit codes as the 1a CLI: 0 pass, 1 gate failure, 2 configuration/usage/input error.
`[mode] stage = "report-only"` prints failures and exits 0 for the gates it governs; the
baseline check takes the stage from the BASE baseline, so a change cannot switch itself off.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from datetime import UTC, date, datetime
from pathlib import Path

from ..ci import detect_ci, git_info
from ..config import Config, load_config
from ..errors import ConfigError, RiskratedError
from ..pipeline.cipolicy import baseline_changes as ci_policy_changes
from ..provisional import load_register_noticed
from ..register import load_register
from ..resolvers import build_resolvers
from ..runrecord import (
    build_record,
    check_record,
    current_tree_hash,
    recorded_layer_status,
    write_record,
)
from .baseline import (
    CI_COMPONENT,
    BaselineFile,
    build_records_for,
    check_baseline,
    diff_components,
    dumps,
    live_components,
    parse_baseline,
    read_baseline,
    render_changes,
)
from .calibration import (
    LEGACY_MAP_RATER,
    RaterScoring,
    compare,
    dump_scoring,
    export_ratings,
    from_register_ratings,
    load_ratings_file,
    map_legacy,
    render_comparison,
    render_rescore,
    rescore_report,
)
from .context import Inputs, build_inputs
from .ratchet import RatchetVerdict, apply_ratchet, finding_key, load_ratchet, write_ratchet
from .ratings import read_ratings
from .report import (
    SUPPORTED,
    ReportInputs,
    assess,
    build_report,
    check_report,
    policy_digest,
)
from .runner import (
    Verdict,
    all_finding_keys,
    judge,
    profile_result,
    req_links_result,
    requirements_result,
    run_all,
    stage_exit,
)
from .scoring import GateResult, check_scoring, render_gate

EXIT_OK = 0
EXIT_GATE_FAILURE = 1
EXIT_CONFIG_ERROR = 2
DISPATCH_COMMANDS = frozenset({"score", "baseline", "ratchet", "assurance"})
DISPATCH_GATES = frozenset(
    {"scoring", "profile", "requirements", "req-links", "ratchet", "all", "baseline", "report"}
)


def handles(argv: list[str]) -> bool:
    """True when `argv` is a 1b command (the 1a CLI delegates those here)."""
    if not argv:
        return False
    if argv[0] in DISPATCH_COMMANDS:
        return True
    return argv[0] == "check" and len(argv) > 1 and argv[1] in DISPATCH_GATES


def _common() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--config", default="riskrated.toml", help="path to riskrated.toml")
    p.add_argument("--root", default=None, help="project root (default: the config's directory)")
    p.add_argument("--ci", action="store_true", help="treat this run as CI")
    p.add_argument("--run-record", default=None, help="override the run record path")
    return p


def _base_args(p: argparse.ArgumentParser, *, required: bool) -> None:
    group = p.add_mutually_exclusive_group(required=required)
    group.add_argument("--base", default=None, help="baseline file from the protected base")
    group.add_argument("--base-ref", default=None, help="git ref to read the base baseline from")


def _parser() -> argparse.ArgumentParser:
    common = _common()
    parser = argparse.ArgumentParser(prog="rr", description="riskrated 1b controls")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check")
    csub = check.add_subparsers(dest="gate", required=True)
    for name in ("scoring", "profile", "requirements", "req-links", "ratchet", "all"):
        g = csub.add_parser(name, parents=[common])
        g.add_argument("--allow-missing-run", action="store_true")
    g = csub.add_parser("baseline", parents=[common])
    _base_args(g, required=True)
    g = csub.add_parser("report", parents=[common])
    g.add_argument("file")

    baseline = sub.add_parser("baseline")
    bsub = baseline.add_subparsers(dest="baseline_command", required=True)
    up = bsub.add_parser("update", parents=[common])
    _base_args(up, required=False)
    up.add_argument("--approver", default=None)
    up.add_argument("--reason", default=None)
    up.add_argument("--date", default=None, help="YYYY-MM-DD (default: today, UTC)")
    df = bsub.add_parser("diff", parents=[common])
    _base_args(df, required=True)

    ratchet = sub.add_parser("ratchet")
    rsub = ratchet.add_subparsers(dest="ratchet_command", required=True)
    init = rsub.add_parser("init", parents=[common])
    init.add_argument("--reason", required=True)
    init.add_argument("--accepted-by", required=True)
    rsub.add_parser("update", parents=[common])
    rsub.add_parser("check", parents=[common])

    score = sub.add_parser("score")
    ssub = score.add_subparsers(dest="score_command", required=True)
    cmp = ssub.add_parser("compare", parents=[common])
    cmp.add_argument("a")
    cmp.add_argument("b")
    cmp.add_argument("--strict", action="store_true", help="exit 1 when the raters disagree")
    ex = ssub.add_parser("export", parents=[common])
    ex.add_argument("--rater", required=True)
    ex.add_argument("--out", default=None)
    ml = ssub.add_parser("map-legacy", parents=[common])
    ml.add_argument("--out", default=None, help="write the mapped ratings file here")
    ml.add_argument("--report", action="store_true", help="print which rows change tier, and why")

    asr = sub.add_parser("assurance", parents=[common])
    asr.add_argument("--report-version", required=True)
    asr.add_argument("--skip-tests", action="store_true")
    asr.add_argument("--title", default=None)
    asr.add_argument("--slug", default="assurance-case")
    asr.add_argument("--out", default=None)
    _base_args(asr, required=False)
    return parser


# --------------------------------------------------------------------------------------


def _load(args: argparse.Namespace) -> tuple[Inputs, bool]:
    root = Path(args.root) if args.root else None
    config = load_config(Path(args.config), root)
    register = load_register_noticed(config.resolve(config.register_path), config.register_format)
    return build_inputs(config, register), detect_ci(forced=args.ci)


def _record_path(config: Config, args: argparse.Namespace) -> Path:
    return Path(args.run_record) if args.run_record else config.resolve(config.record_path)


def _baseline_path(config: Config) -> Path:
    return config.resolve(config.assurance.baseline_path)


def _head_baseline(config: Config) -> BaselineFile | None:
    path = _baseline_path(config)
    return read_baseline(path) if path.is_file() else None


def _load_base(args: argparse.Namespace, config: Config) -> tuple[BaselineFile, str]:
    if args.base:
        return read_baseline(Path(args.base)), args.base
    ref: str = args.base_ref
    if ref.startswith("-"):
        raise ConfigError(f"--base-ref {ref!r} is not a git ref")
    rel = config.assurance.baseline_path
    try:
        done = subprocess.run(
            ["git", "show", f"{ref}:./{rel}"], cwd=config.root, capture_output=True, check=False
        )
    except OSError as exc:
        raise ConfigError(f"cannot run git to read the base baseline: {exc}") from exc
    if done.returncode != 0:
        raise ConfigError(
            f"cannot read {rel} at git ref {ref}: {done.stderr.decode('utf-8', 'replace').strip()}"
        )
    return parse_baseline(Path(f"{ref}:{rel}"), done.stdout), f"{ref}:{rel}"


def _record_problems(inputs: Inputs, args: argparse.Namespace, ci: bool) -> tuple[str, ...]:
    if args.allow_missing_run and ci:
        raise ConfigError(
            "--allow-missing-run is rejected because CI was detected "
            "(a missing run record must fail in CI)"
        )
    config = inputs.config
    git = git_info(config.root)
    record = check_record(
        _record_path(config, args), config, inputs.register.sha256, git.sha,
        allow_missing=args.allow_missing_run, ci=ci,
        tree_sha256=current_tree_hash(config, _record_path(config, args)),
        trial=inputs.register.trial is not None,
    )
    for warning in record.warnings:
        print(f"rr: WARNING: {warning}", file=sys.stderr)
    return tuple(f"run record: {p}" for p in record.problems)


def _render_verdict(v: Verdict, extra: tuple[str, ...]) -> str:
    accepted = set(v.ratchet.still_accepted) if v.ratchet else set()
    lines = []
    for res in v.results:
        lines.append(res.headline)
        for p in res.problems:
            tag = " [accepted by ratchet]" if finding_key(res.name, p) in accepted else ""
            lines.append(f"  - {p}{tag}")
        lines.extend(f"  note: {n}" for n in res.notes)
    lines.extend(f"  - {p}" for p in extra)
    if v.ratchet is not None:
        lines.append(f"ratchet: {len(v.ratchet.still_accepted)} accepted finding(s) still present")
        lines.extend(f"  - {p}" for p in v.ratchet.problems)
    state = "RED" if v.red else "GREEN"
    if v.stage == "report-only" and v.raw_red:
        lines.append("stage report-only: findings reported, build not failed")
    lines.append(f"rr check all: {state} (stage {v.stage})")
    return "\n".join(lines)


def _single_gate(inputs: Inputs, result: GateResult) -> int:
    print(render_gate(result))
    return stage_exit(not result.passed, inputs.config.assurance.stage)


def _cmd_check(args: argparse.Namespace) -> int:
    if args.gate == "baseline":
        return _cmd_check_baseline(args)
    inputs, ci = _load(args)
    config = inputs.config
    if args.gate == "report":
        return _cmd_check_report(args, inputs)
    if args.gate == "scoring":
        return _single_gate(inputs, check_scoring(config.assurance.scoring, inputs.ratings))
    if args.gate == "profile":
        return _single_gate(inputs, profile_result(inputs))
    if args.gate == "req-links":
        return _single_gate(inputs, req_links_result(inputs))
    status = recorded_layer_status(_record_path(config, args))
    resolvers = build_resolvers(config)
    if args.gate == "requirements":
        if inputs.requirements is None:
            raise ConfigError("[requirements].path is not configured")
        return _single_gate(inputs, requirements_result(inputs, resolvers, status))
    record_problems = _record_problems(inputs, args, ci)
    results = run_all(inputs, resolvers, status)
    if args.gate == "ratchet":
        if inputs.ratchet is None:
            raise ConfigError(f"no ratchet file at {config.assurance.ratchet_path}")
        verdict = apply_ratchet(all_finding_keys(results), inputs.ratchet.accepted)
        return _print_ratchet(verdict, config.assurance.stage, record_problems)
    verdict_all = judge(inputs, results, extra_problems=record_problems)
    print(_render_verdict(verdict_all, record_problems))
    return EXIT_GATE_FAILURE if verdict_all.red else EXIT_OK


def _print_ratchet(
    verdict: RatchetVerdict, stage: str, record_problems: tuple[str, ...] = ()
) -> int:
    failed = bool(verdict.problems) or bool(record_problems)
    print(f"rr check ratchet: {'FAIL' if failed else 'PASS'}")
    print(f"  accepted and still present: {len(verdict.still_accepted)}")
    for p in (*verdict.problems, *record_problems):
        print(f"  - {p}")
    return stage_exit(failed, stage)


def _cmd_check_baseline(args: argparse.Namespace) -> int:
    inputs, _ = _load(args)
    config = inputs.config
    base, label = _load_base(args, config)
    live = live_components(inputs)
    head = _head_baseline(config)
    verdict = check_baseline(base, head, live, config.assurance.baseline_path)
    print(f"rr check baseline: {'PASS' if verdict.passed else 'FAIL'} (base: {label})")
    print(render_changes(verdict.changes, verdict.covered))
    for problem in verdict.problems:
        print(f"  - {problem}")
    return stage_exit(not verdict.passed, verdict.base_stage)


def _cmd_check_report(args: argparse.Namespace, inputs: Inputs) -> int:
    path = Path(args.file)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read report {path}: {exc}") from exc
    live = live_components(inputs)
    config = inputs.config
    git = git_info(config.root)
    result = check_report(
        text, register_sha256=inputs.register.sha256, config_sha256=config.sha256,
        baseline_sha256=policy_digest(live), source_commit=git.sha,
        tree_sha256=current_tree_hash(config, path),
    )
    print(render_gate(result))
    return EXIT_OK if result.passed else EXIT_GATE_FAILURE


def _cmd_baseline(args: argparse.Namespace) -> int:
    inputs, _ = _load(args)
    config = inputs.config
    live = live_components(inputs)
    if args.baseline_command == "diff":
        base, label = _load_base(args, config)
        changes = diff_components(base.components, live)
        if args.base_ref:
            changes += ci_policy_changes(config.config_path, args.base_ref)[0]
        print(f"rr baseline diff: base {label} -> live head")
        print(render_changes(changes))
        return EXIT_OK
    existing = _head_baseline(config)
    records = list(existing.records) if existing else []
    record_live = live
    if args.base or args.base_ref:
        base, label = _load_base(args, config)
        changes = diff_components(base.components, live)
        if args.base_ref:
            ci_changes, ci_live = ci_policy_changes(config.config_path, args.base_ref)
            if ci_changes:
                changes += ci_changes
                record_live = {**live, CI_COMPONENT: ci_live}
        if any(c.direction == "loosening" for c in changes):
            if not (args.approver and args.reason):
                print(render_changes(changes), file=sys.stderr)
                raise ConfigError(
                    "the live policy loosens the base baseline: pass --approver and --reason "
                    "to write change records (a human reviews them on the protected branch)"
                )
            on = args.date or datetime.now(UTC).strftime("%Y-%m-%d")
            try:
                date.fromisoformat(on)
            except ValueError as exc:
                raise ConfigError(f"--date {on!r} is not an ISO date") from exc
            records = build_records_for(
                changes, record_live, records, args.approver, args.reason, on,
                base_records=base.records,
            )
        print(render_changes(changes))
    path = _baseline_path(config)
    path.write_text(dumps(live, records), encoding="utf-8")
    print(f"Wrote {path} ({len(records)} change record(s))")
    return EXIT_OK


def _current_findings(inputs: Inputs, args: argparse.Namespace) -> list[str]:
    status = recorded_layer_status(_record_path(inputs.config, args))
    return all_finding_keys(run_all(inputs, build_resolvers(inputs.config), status))


def _cmd_ratchet(args: argparse.Namespace) -> int:
    inputs, _ = _load(args)
    config = inputs.config
    path = config.resolve(config.assurance.ratchet_path)
    current = _current_findings(inputs, args)
    existing = load_ratchet(path)
    if args.ratchet_command == "init":
        if existing is not None:
            raise ConfigError(f"{path} already exists; use `rr ratchet update` to tighten it")
        write_ratchet(path, args.reason, args.accepted_by, current)
        print(f"Wrote {path}: {len(set(current))} finding(s) accepted as the starting point")
        return EXIT_OK
    if existing is None:
        raise ConfigError(f"no ratchet file at {path}; run `rr ratchet init`")
    verdict = apply_ratchet(current, existing.accepted)
    if args.ratchet_command == "check":
        return _print_ratchet(verdict, config.assurance.stage)
    if verdict.new:
        print("rr ratchet update: refused, there are new findings (the ratchet never grows):")
        for key in verdict.new:
            print(f"  - {key}")
        return EXIT_GATE_FAILURE
    write_ratchet(path, existing.reason, existing.accepted_by, verdict.still_accepted)
    print(f"Wrote {path}: {len(verdict.stale)} resolved finding(s) removed, "
          f"{len(verdict.still_accepted)} remain")
    return EXIT_OK


def _score_side(path_text: str, inputs: Inputs) -> RaterScoring:
    path = Path(path_text)
    if path.suffix in (".yaml", ".yml"):
        register = load_register(path, "legacy-v0")
        return from_register_ratings(path.name, read_ratings(register))
    return load_ratings_file(path)


def _write_text(text: str, out: str | None) -> None:
    if out in (None, "-"):
        sys.stdout.write(text)
        return
    assert out is not None
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(text, encoding="utf-8")
    print(f"Wrote {out}")


def _cmd_score(args: argparse.Namespace) -> int:
    inputs, _ = _load(args)
    settings = inputs.config.assurance.scoring
    if args.score_command == "compare":
        result = compare(settings, _score_side(args.a, inputs), _score_side(args.b, inputs))
        print(render_comparison(result))
        return EXIT_GATE_FAILURE if args.strict and result.disagreements else EXIT_OK
    if args.score_command == "export":
        _write_text(export_ratings(args.rater, inputs.ratings), args.out)
        return EXIT_OK
    scoring = map_legacy(inputs.register, inputs.ratings)
    if args.report:
        shifts, movement = rescore_report(settings, inputs.register, inputs.ratings, scoring)
        print(f"rr score map-legacy: rater label {LEGACY_MAP_RATER!r}")
        print("mechanical mapping: legacy impact 5->I4, 4->I3, 3->I2, 1-2->I1; likelihood as "
              "recorded; detectability absent. A tool demonstration, not a calibration.")
        print(render_rescore(shifts, movement, len(inputs.register.rows)))
    if args.out or not args.report:
        _write_text(dump_scoring(scoring), args.out)
    return EXIT_OK


def _cmd_assurance(args: argparse.Namespace) -> int:
    inputs, ci = _load(args)
    config = inputs.config
    if args.skip_tests and ci:
        raise ConfigError(
            "--skip-tests is refused when CI is detected: such a report is non-evidential"
        )
    git = git_info(config.root)
    resolvers = build_resolvers(config)
    run_results = []
    layer_status: dict[str, str] = {}
    if not args.skip_tests:
        run_results = [resolvers[layer.name].run([]) for layer in config.layers]
        layer_status = {r.layer: r.status for r in run_results}
        write_record(
            _record_path(config, args),
            build_record(
                config, inputs.register.sha256, git.sha, run_results,
                current_tree_hash(config, _record_path(config, args)),
            ),
        )
    results = run_all(inputs, resolvers, layer_status)
    ratchet = (
        apply_ratchet(all_finding_keys(results), inputs.ratchet.accepted)
        if inputs.ratchet else None
    )
    live = live_components(inputs)
    baseline_verdict = None
    label = None
    if args.base or args.base_ref:
        base, label = _load_base(args, config)
        baseline_verdict = check_baseline(
            base, _head_baseline(config), live, config.assurance.baseline_path
        )
    now = datetime.now(UTC)
    default = config.resolve(config.out_dir) / f"{args.slug}-{now.strftime('%Y-%m-%d')}.md"
    target = None if args.out == "-" else (Path(args.out) if args.out else default)
    report = ReportInputs(
        inputs=inputs, results=results, ratchet=ratchet, baseline=baseline_verdict,
        base_label=label, baseline_sha256=policy_digest(live), layer_status=layer_status,
        run_results=run_results, skip_tests=args.skip_tests, version=args.report_version,
        title=args.title, source_commit=git.sha,
        tree_sha256=current_tree_hash(config, *([target] if target else [])),
    )
    text = build_report(
        report, generated_at=now.strftime("%Y-%m-%dT%H:%M:%SZ"), git_sha=git.sha, ci=ci
    )
    if target is None:
        sys.stdout.write(text)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        print(f"Wrote {target}")
    verdict, _ = assess(report)
    if verdict != SUPPORTED and not args.skip_tests:
        # a --skip-tests report labels itself non-evidential and is a preview; it never fails
        print(f"rr assurance: verdict {verdict}", file=sys.stderr)
        return stage_exit(True, config.assurance.stage)
    return EXIT_OK


def main(argv: list[str]) -> int:
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_CONFIG_ERROR
    try:
        handler = {
            "check": _cmd_check, "baseline": _cmd_baseline, "ratchet": _cmd_ratchet,
            "score": _cmd_score, "assurance": _cmd_assurance,
        }[args.command]
        return handler(args)
    except RiskratedError as exc:
        print(f"rr: error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
