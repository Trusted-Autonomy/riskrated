"""`rr` command line (plan 01, section 4.2).

    rr check coverage|trace [--allow-missing-run]   (coverage also: [--require-executed])
    rr run
    rr matrix --report-version X.Y.Z
    rr report --report-version X.Y.Z [--domains A,B] [--title T | --legacy-title] [--scope-note S]
                     [--slug S]
    rr register render | provisional-report [--format text|json]
    rr [--provisional [--provisional-score N] [--provisional-override-scored]] CMD
    rr init   (a minimal riskrated.toml and register; every group: `rr --help`)
    rr score|baseline|ratchet|assurance, rr check scoring|profile|requirements|req-links|
       baseline|ratchet|all|report   (phase 1b, see riskrated.assurance.cli)
    rr vv scan|check|compare|trace, rr check vv   (vv tags + static cross-check, riskrated.vvtags)
    rr check data-map [--as-of DATE]   (data classification map + Python egress, riskrated.datamap)
    rr review setup|tests|show|calibrate   (advisory test-quality layer; never a gate)

Exit codes: 0 pass, 1 gate failure (the target is red), 2 configuration, schema, resolver or
usage error or an uncaught internal error (the tool is broken, not the target). Code 3 is
reserved for an unavailable required dependency (phase 3) and is never returned today.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .ci import detect_ci, git_info
from .config import Config, load_config
from .errors import ConfigError, RiskratedError
from .failed_tests import run_lines
from .gates import check_coverage, check_trace, render_coverage, render_trace
from .provisional import (
    MIN_SCORE_SOURCE,
    OVERRIDE_FLAG,
    SCORE_FLAG,
    activate_trial,
    active_banner,
    clear_trial,
    load_register_noticed,
    trial_banner,
    trial_settings,
    vacuous_pass_note,
)
from .provisional_report import build_report, render_json, render_text
from .register import Register, load_register
from .render import render_markdown, render_provisional
from .reports import generate_matrix, generate_report, output_path
from .resolvers import build_resolvers
from .runrecord import (
    build_record,
    check_record,
    current_tree_hash,
    recorded_layer_status,
    write_record,
)

EXIT_OK = 0
EXIT_GATE_FAILURE = 1
EXIT_CONFIG_ERROR = 2

DEFAULT_CONFIG = "riskrated.toml"


def _common() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--config", default=DEFAULT_CONFIG, help="path to riskrated.toml")
    p.add_argument(
        "--root", default=None,
        help="project root config paths are relative to (default: the config file's directory)",
    )
    p.add_argument(
        "--ci", action="store_true", help="treat this run as CI regardless of environment"
    )
    p.add_argument("--run-record", default=None, help="override the run record path")
    return p


def _parser() -> argparse.ArgumentParser:
    common = _common()
    parser = argparse.ArgumentParser(
        prog="rr", description="Risk-rated assurance gates: coverage, traceability, reports."
    )
    parser.add_argument("--version", action="version", version=f"riskrated {__version__}")
    # `_dispatch` takes these three off the front of the arguments before argparse runs; they are
    # declared here so `rr --help` shows them.
    parser.add_argument(
        "--provisional", action="store_true",
        help="try the gates with model-drafted (provisional) rows counted as rows, without "
             "editing the register; every output is marked PROVISIONAL RUN, not a verdict. "
             "A row with a score a person wrote keeps it; a row with no score gets the trial "
             "score. Works with run, check, report, matrix, register render, register "
             "provisional-report; refused in CI",
    )
    parser.add_argument(
        SCORE_FLAG, type=int, default=None, metavar="N",
        help="the trial score under --provisional (default: [gate].min_score). It is one flat "
             "number given to provisional rows that have no score, not a rating of them; it "
             "only makes unreviewed rows show up at the gate instead of vanishing",
    )
    parser.add_argument(
        OVERRIDE_FLAG, action="store_true",
        help="what-if only, under --provisional: give the trial score to every provisional row, "
             "also to rows that have a score of their own",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="run a gate")
    check_sub = check.add_subparsers(dest="gate", required=True)
    for name, text in (
        ("coverage", "every gated risk cites evidence in every layer"),
        ("trace", "every citation resolves to a real test or scenario"),
    ):
        gate = check_sub.add_parser(name, parents=[common], help=text)
        gate.add_argument(
            "--allow-missing-run", action="store_true",
            help="local use only: tolerate a missing run record (rejected when CI is detected)",
        )
        if name == "coverage":
            gate.add_argument(
                "--require-executed", action="store_true",
                help="fail when a cited layer was not executed by `rr run` (a manifest layer "
                     "only lists its scenarios); same as `[gate] require_executed = true`",
            )

    sub.add_parser("run", parents=[common], help="run every layer's suite and write the run record")

    matrix = sub.add_parser("matrix", parents=[common], help="write the traceability matrix")
    matrix.add_argument("--report-version", required=True, help="e.g. 1.0.0")
    matrix.add_argument("--skip-tests", action="store_true",
                        help="do not re-run the gates (report is NON-EVIDENTIAL; refused in CI)")
    matrix.add_argument("--out", default=None, help="output file ('-' for stdout)")

    report = sub.add_parser(
        "report", parents=[common],
        help="write the risk-register coverage report (an aid for auditors; the default "
             "title is 'Risk-register coverage report'; override with --title/--slug)",
    )
    report.add_argument("--report-version", required=True, help="e.g. 1.0.0")
    report.add_argument("--skip-tests", action="store_true",
                        help="do not re-run suites and gates (NON-EVIDENTIAL; refused in CI)")
    report.add_argument("--domains", default=None, help="comma-separated domain codes to scope to")
    report.add_argument("--title", default=None)
    report.add_argument("--legacy-title", action="store_true",
                        help="use the old title, which overstates what the report shows; kept "
                             "only for projects that match on it")
    report.add_argument("--scope-note", default=None)
    report.add_argument("--slug", default="vv-compliance-audit-report")
    report.add_argument("--out", default=None, help="output file ('-' for stdout)")

    reg = sub.add_parser("register", help="register tools")
    reg_sub = reg.add_subparsers(dest="register_command", required=True)
    reg_sub.add_parser("render", parents=[common], help="render the register as markdown tables")
    prov = reg_sub.add_parser(
        "provisional-report", parents=[common],
        help="every provisional row: own score, trial score applied, and where they disagree "
             "with the gate (read-only)",
    )
    prov.add_argument("--format", choices=("text", "json"), default="text")
    # The remaining groups are routed to their own packages by `_dispatch_command` before argparse
    # runs; they are declared here so `rr --help` lists every group (docs/commands.md).
    for name, text in ROUTED_GROUP_HELP.items():
        sub.add_parser(name, help=text, add_help=False)
    return parser


# Every command group that is not parsed by `_parser` itself, in `rr --help` order, with its
# one-line help. tests/test_cli_help.py keeps this, `_FAMILIES` and docs/commands.md in step.
ROUTED_GROUP_HELP: dict[str, str] = {
    "init": "write a minimal working riskrated.toml and risk register",
    "scan": "list decisions and the test vectors they need; lock them; detect drift",
    "trace": "run your tests and record which decision vectors they showed",
    "map": "discover which tests exercise which register rows and decisions",
    "ci": "run the deterministic checks in a pipeline (pr, gate, publish, template)",
    "ratchet": "accept today's findings so only new ones fail",
    "graph": "approximate call graph with confidence labels (spike): build, callers, reach",
    "baseline": "record or diff the control baseline (row removals, loosened settings)",
    "score": "compare, export or map risk scores between raters",
    "assurance": "write the assurance-case document",
    "scans": "scan results (bandit, pip-audit, generic) as evidence with an expiry",
    "findings": "external-review findings, provenance and fixed-unverified state",
    "verify-fix": "rerun the covering tests of a finding and record the commit",
    "gaps": "list the open gaps as a gap list",
    "routes": "map route files to security risk rows",
    "authz": "list authorization decisions and the MC/DC vectors they need",
    "mutation": "mutation-test security decisions",
    "pattern": "test-scaffold pattern packs",
    "vv": "V&V tags: scan, check, compare, trace",
    "draft": "model-drafted risk rows (provisional; no gate counts them)",
    "review": "advisory per-test quality review via a local model server",
    "privacy": "personal-data regimes, candidate finder and data locations",
    "standard": "list, show or compile a standard's constitution",
    "plan": "coverage plans against a standard; scaffold stubs",
}


@dataclass
class _Context:
    config: Config
    register: Register
    ci: bool


def _context(args: argparse.Namespace) -> _Context:
    root = Path(args.root) if args.root else None
    config = load_config(Path(args.config), root)
    register = load_register_noticed(config.resolve(config.register_path), config.register_format)
    return _Context(config, register, detect_ci(forced=args.ci))


def _record_path(ctx: _Context, args: argparse.Namespace) -> Path:
    return Path(args.run_record) if args.run_record else ctx.config.resolve(ctx.config.record_path)


def _emit_warnings(warnings: tuple[str, ...] | list[str]) -> None:
    for warning in warnings:
        print(f"rr: warning: {warning}", file=sys.stderr)


def _cmd_check(args: argparse.Namespace) -> int:
    ctx = _context(args)
    if args.allow_missing_run and ctx.ci:
        raise ConfigError(
            "--allow-missing-run is rejected because CI was detected "
            "(a missing run record must fail in CI)"
        )
    git = git_info(ctx.config.root)
    record = check_record(
        _record_path(ctx, args), ctx.config, ctx.register.sha256, git.sha,
        allow_missing=args.allow_missing_run, ci=ctx.ci,
        tree_sha256=current_tree_hash(ctx.config, _record_path(ctx, args)),
        trial=ctx.register.trial is not None,
    )
    for warning in record.warnings:
        print(f"rr: WARNING: {warning}", file=sys.stderr)
    for problem in record.problems:
        print(f"rr: FAIL: {problem}", file=sys.stderr)
    failed = not record.ok

    if args.gate == "coverage":
        coverage = check_coverage(
            ctx.register.rows, ctx.config.layers, ctx.config.min_score,
            recorded_layer_status(_record_path(ctx, args)),
            require_executed=args.require_executed or ctx.config.require_executed,
        )
        print(render_coverage(coverage, ctx.config))
        failed = failed or not coverage.passed
    else:
        resolvers = build_resolvers(ctx.config)
        trace = check_trace(ctx.register.rows, ctx.config.layers, resolvers)
        _emit_warnings(trace.warnings)
        print(render_trace(trace))
        failed = failed or not trace.passed
    empty_note = vacuous_pass_note(ctx.register)
    if empty_note and not failed:
        print(empty_note)
    if not record.ok:
        print("run record check FAILED -- the verdict above is not valid evidence")
    if failed and ctx.config.assurance.stage == "report-only":
        print("stage report-only: findings reported, build not failed")
        return EXIT_OK
    return EXIT_GATE_FAILURE if failed else EXIT_OK


def _cmd_run(args: argparse.Namespace) -> int:
    ctx = _context(args)
    git = git_info(ctx.config.root)
    resolvers = build_resolvers(ctx.config)
    results = [resolvers[layer.name].run([]) for layer in ctx.config.layers]
    path = _record_path(ctx, args)
    write_record(
        path,
        build_record(
            ctx.config, ctx.register.sha256, git.sha, results,
            current_tree_hash(ctx.config, path), ctx.register.trial,
        ),
    )
    for result in results:
        print(f"{result.layer}: {result.status} -- {result.summary}")
        if result.status == "failed":
            for line in run_lines(result.failed_tests):
                print(line)
    print(f"Wrote {path}")
    return EXIT_GATE_FAILURE if any(r.status == "failed" for r in results) else EXIT_OK


def _refuse_skip_in_ci(ctx: _Context, args: argparse.Namespace) -> None:
    if args.skip_tests and ctx.ci:
        raise ConfigError(
            "--skip-tests is refused when CI is detected: such a report is non-evidential"
        )


def _slug(ctx: _Context, slug: str) -> str:
    """A trial report never takes the file name of a real one, so it cannot overwrite it."""
    return f"{slug}-provisional" if ctx.register.trial is not None else slug


def _write_output(text: str, out: str | None, default: Path) -> None:
    if out == "-":
        sys.stdout.write(text)
        return
    target = Path(out) if out else default
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    print(f"Wrote {target}")


def _cmd_report(args: argparse.Namespace) -> int:
    ctx = _context(args)
    _refuse_skip_in_ci(ctx, args)
    git = git_info(ctx.config.root)
    resolvers = build_resolvers(ctx.config)
    domains = [d.strip() for d in args.domains.split(",")] if args.domains else None
    generated = generate_report(
        ctx.config, ctx.register, resolvers, git,
        report_version=args.report_version, skip_tests=args.skip_tests,
        domains=domains, title=args.title, scope_note=args.scope_note,
        layer_status=recorded_layer_status(_record_path(ctx, args)),
        legacy_title=args.legacy_title,
    )
    for resolver in resolvers.values():
        _emit_warnings(resolver.warnings)
    if not args.skip_tests:
        write_record(
            _record_path(ctx, args),
            build_record(
                ctx.config, ctx.register.sha256, git.sha, generated.results,
                current_tree_hash(ctx.config, _record_path(ctx, args)), ctx.register.trial,
            ),
        )
    _write_output(generated.text, args.out, output_path(ctx.config, _slug(ctx, args.slug)))
    return EXIT_OK


def _cmd_matrix(args: argparse.Namespace) -> int:
    ctx = _context(args)
    _refuse_skip_in_ci(ctx, args)
    git = git_info(ctx.config.root)
    resolvers = build_resolvers(ctx.config)
    text = generate_matrix(
        ctx.config, ctx.register, resolvers, git,
        report_version=args.report_version, skip_tests=args.skip_tests,
        layer_status=recorded_layer_status(_record_path(ctx, args)),
    )
    for resolver in resolvers.values():
        _emit_warnings(resolver.warnings)
    _write_output(
        text, args.out,
        output_path(ctx.config, _slug(ctx, "traceability-matrix"), datetime.now(UTC)),
    )
    return EXIT_OK


def _cmd_register_provisional_report(args: argparse.Namespace) -> int:
    """Read the register as the file has it (never converted), whether or not `--provisional`
    was given; the flag only sets which trial score and override the table assumes."""
    root = Path(args.root) if args.root else None
    config = load_config(Path(args.config), root)
    register = load_register(config.resolve(config.register_path), config.register_format)
    settings = trial_settings()
    score, source, override = settings if settings else (config.min_score, MIN_SCORE_SOURCE, False)
    report = build_report(register, config.layers, config.min_score, score, source, override)
    if args.format == "json":
        sys.stdout.write(render_json(report, register))
    else:
        print(render_text(report, register))
    return EXIT_OK


def _cmd_register_render(args: argparse.Namespace) -> int:
    ctx = _context(args)
    banner = trial_banner(ctx.register.trial)
    if banner:
        print(f"> {banner}\n")
    print(render_markdown(ctx.register.rows))
    if ctx.register.provisional:
        print(render_provisional(ctx.register.provisional))
    return EXIT_OK


# Command families added after phase 1b. Each is a package whose `cli.py` exposes `main(argv)`
# (the family's own subcommands) and, where it owns a gate, `check_main(argv)` for
# `rr check <gate>`. One line here per family keeps the families from editing this module.
_FAMILIES: dict[str, str] = {
    "findings": "riskrated.findings.cli",
    "verify-fix": "riskrated.findings.verify_cli",
    "gaps": "riskrated.findings.gaps_cli",
    "scans": "riskrated.scans.cli",
    "routes": "riskrated.routes.cli",
    "authz": "riskrated.authz.cli",
    "mutation": "riskrated.mutation.cli",
    "pattern": "riskrated.patterns.cli",
    "draft": "riskrated.draft.cli",
    "privacy": "riskrated.privacy.cli",
    "ci": "riskrated.pipeline.cli",
    "graph": "riskrated.graph.cli",  # experimental spike, docs/design/code-graph.md
}
_CHECK_GATES: dict[str, str] = {
    "findings": "riskrated.findings.cli",
    "scans": "riskrated.scans.cli",
    "routes": "riskrated.routes.cli",
    "authz": "riskrated.authz.cli",
    "mutation": "riskrated.mutation.cli",
}


def _route_new_family(args_in: list[str]) -> int | None:
    """Route `rr <family> ...` and `rr check <gate> ...` to the family's package, else None."""
    import importlib

    if args_in and args_in[0] in _FAMILIES:
        module_name = _FAMILIES[args_in[0]]
        entry = "main"
        rest = args_in[1:]
    elif len(args_in) >= 2 and args_in[0] == "check" and args_in[1] in _CHECK_GATES:
        module_name = _CHECK_GATES[args_in[1]]
        entry = "check_main"
        rest = args_in[2:]
    else:
        return None
    try:
        module = importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        if exc.name != module_name:
            raise
        print(f"rr: error: `{' '.join(args_in[:2])}` is not available in this build "
              f"({module_name} is missing)", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    return int(getattr(module, entry)(rest))


# Commands that may run under `rr --provisional`: the ones that only read the register and write
# a verdict, a trial run record or a clearly marked document. Anything else (baseline, ratchet,
# scores, assurance, drafts, plans, findings, ...) would persist a result built on rows nobody
# has reviewed, so it refuses the flag.
_TRIAL_COMMANDS = (
    "run", "check", "report", "matrix", "register render", "register provisional-report",
)


def _split_trial_flags(args_in: list[str]) -> tuple[list[str], bool, int | None, bool]:
    """Take the leading `--provisional`, `--provisional-score N` and
    `--provisional-override-scored` off the arguments."""
    rest = list(args_in)
    trial = False
    override = False
    score: int | None = None
    while rest:
        token = rest[0]
        if token == "--provisional":
            trial = True
            del rest[:1]
        elif token == OVERRIDE_FLAG:
            override = True
            del rest[:1]
        elif token == SCORE_FLAG or token.startswith(SCORE_FLAG + "="):
            if token == SCORE_FLAG:
                if len(rest) < 2:
                    raise ConfigError(f"{SCORE_FLAG} needs a number")
                value = rest[1]
                del rest[:2]
            else:
                value = token.split("=", 1)[1]
                del rest[:1]
            if not value.isdigit():
                raise ConfigError(
                    f"{SCORE_FLAG} must be a non-negative whole number, got {value!r}"
                )
            score = int(value)
        else:
            break
    if score is not None and not trial:
        raise ConfigError(f"{SCORE_FLAG} only works together with --provisional")
    if override and not trial:
        raise ConfigError(f"{OVERRIDE_FLAG} only works together with --provisional")
    for token in rest:
        if token in ("--provisional", OVERRIDE_FLAG) or token.split("=")[0] == SCORE_FLAG:
            raise ConfigError(
                f"{token.split('=')[0]} goes before the command, as in "
                f"`rr --provisional check coverage` (it is an option of `rr`, not of the command)"
            )
    return rest, trial, score, override


def _start_trial(rest: list[str], score: int | None, override: bool = False) -> None:
    """Check the command may run as a trial, settle the score, and switch trial mode on."""
    words = [w for w in rest if not w.startswith("-")][:2]
    allowed = any(
        words[: len(c.split())] == c.split() for c in _TRIAL_COMMANDS
    ) and "--standard" not in rest
    if not allowed:
        raise ConfigError(
            "--provisional works only with: " + ", ".join(f"rr {c}" for c in _TRIAL_COMMANDS)
            + " (other commands would save a result built on unreviewed rows)"
        )
    if "--ci" in rest or detect_ci():
        raise ConfigError(
            "--provisional is refused when CI is detected: it is a local trial, and a pipeline "
            "must run the gates on the register a person has reviewed"
        )
    source = SCORE_FLAG
    if score is None:
        probe = argparse.ArgumentParser(parents=[_common()], add_help=False, allow_abbrev=False)
        known, _ = probe.parse_known_args(rest)
        config = load_config(Path(known.config), Path(known.root) if known.root else None)
        score, source = config.min_score, MIN_SCORE_SOURCE
    activate_trial(score, source, override)
    if override:
        print(
            f"rr: {OVERRIDE_FLAG}: what-if only; the trial score replaces the score a person "
            f"wrote on any provisional row",
            file=sys.stderr,
        )


def _dispatch(argv: list[str] | None = None) -> int:
    """Handle the `rr`-level `--provisional` options, run the command, close trial mode."""
    args_in = sys.argv[1:] if argv is None else argv
    try:
        rest, trial, score, override = _split_trial_flags(args_in)
        if trial:
            _start_trial(rest, score, override)
        code = _dispatch_command(rest)
        banner = active_banner()
        # a document written to stdout carries the banner as its own header line instead
        if banner and not _document_on_stdout(rest):
            print(banner)
        return code
    except RiskratedError as exc:
        print(f"rr: error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    finally:
        clear_trial()


def _document_on_stdout(rest: list[str]) -> bool:
    return rest[:2] == ["register", "render"] or "-" in _option_values(rest, "--out")


def _option_values(rest: list[str], name: str) -> list[str]:
    values = [rest[i + 1] for i, t in enumerate(rest[:-1]) if t == name]
    return values + [t.split("=", 1)[1] for t in rest if t.startswith(name + "=")]


def _dispatch_command(args_in: list[str]) -> int:
    routed = _route_new_family(args_in)
    if routed is not None:
        return routed
    if args_in and args_in[0] == "init":
        from riskrated.init_cmd import main as init_main

        return init_main(args_in[1:])
    if args_in and args_in[0] == "scan":
        from riskrated.decisions.cli import main as scan_main

        return scan_main(args_in[1:])
    if args_in[:2] == ["check", "standard"]:
        from riskrated.standards.cli import check_main as check_standard_main

        return check_standard_main(args_in[2:])
    if args_in and args_in[0] == "standard":
        from riskrated.standards.cli import standard_main

        return standard_main(args_in[1:])
    if args_in and args_in[0] == "plan":
        from riskrated.plan.cli import main as plan_main

        return plan_main(args_in[1:])
    if args_in and args_in[0] == "report" and any(a.split("=")[0] == "--standard" for a in args_in):
        from riskrated.plan.cli import report_main

        return report_main(args_in[1:])
    from riskrated.assurance import cli as assurance_cli

    if assurance_cli.handles(args_in):
        return assurance_cli.main(args_in)
    if args_in and args_in[0] == "trace":
        from riskrated.tracing.cli import main as trace_main

        return trace_main(args_in[1:])
    if args_in and args_in[0] == "map":
        from riskrated.mapping.cli import main as map_main

        return map_main(args_in[1:])
    if args_in and args_in[0] == "vv":
        from riskrated.vvtags.cli import main as vv_main

        return vv_main(args_in[1:])
    if args_in[:2] == ["check", "data-map"]:  # not part of `rr check all` (docs/data-map.md)
        from riskrated.datamap.cli import main as data_map_main

        return data_map_main(args_in[2:])
    if args_in and args_in[0] == "review":  # advisory only; no gate imports this (docs/review.md)
        from riskrated.review.cli import main as review_main

        return review_main(args_in[1:])
    if args_in[:2] == ["check", "vv"]:  # not part of `rr check all` (docs/vv-check.md)
        from riskrated.vvtags.cli import main as vv_main

        return vv_main(["check", *args_in[2:]])
    parser = _parser()
    try:
        args = parser.parse_args(args_in)
    except SystemExit as exc:  # argparse: 0 for --help/--version, 2 for usage errors
        return exc.code if isinstance(exc.code, int) else EXIT_CONFIG_ERROR
    try:
        if args.command == "check":
            return _cmd_check(args)
        if args.command == "run":
            return _cmd_run(args)
        if args.command == "report":
            return _cmd_report(args)
        if args.command == "matrix":
            return _cmd_matrix(args)
        if args.register_command == "provisional-report":
            return _cmd_register_provisional_report(args)
        return _cmd_register_render(args)
    except RiskratedError as exc:
        print(f"rr: error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR


def main(argv: list[str] | None = None) -> int:
    """Entry point. Exit 2 means "the tool is broken or misconfigured", never "a gate is red";
    an uncaught exception therefore returns 2 (a traceback exiting 1 would read as a verdict)."""
    try:
        return _dispatch(argv)
    except Exception as exc:
        print(
            f"rr: internal error ({type(exc).__name__}: {exc}); this is a tool failure, not a "
            f"gate verdict",
            file=sys.stderr,
        )
        return EXIT_CONFIG_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
