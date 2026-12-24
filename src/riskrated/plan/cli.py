"""`rr plan recommend|check|apply` and `rr report --standard`.

Exit codes: 0 done, 1 a fail-closed finding (plan check failed, report refused), 2 tool or
configuration error.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from collections.abc import Sequence
from datetime import date
from pathlib import Path

from riskrated.errors import RiskratedError
from riskrated.standards.loader import load_pack
from riskrated.standards.registry import resolve_pack_dir, trusted_pack_dir

from .check import RECORD_NAME, PlanVerdict, check_plan, record_verdict
from .facts import ProjectFacts, load_facts
from .generate import apply_plan, finish, write_outputs
from .planfile import PLAN_FILE_NAME, write_plan
from .recommend import DEFAULT_MAX_TARGETS, recommend
from .report import render_report

EXIT_OK = 0
EXIT_FINDING = 1
EXIT_ERROR = 2

DEFAULT_OUT_DIR = ".riskrated"


def _as_of_arg(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--as-of",
        type=date.fromisoformat,
        metavar="YYYY-MM-DD",
        help="the date scan records are judged against (expiry); default: today (UTC)",
    )


def _project_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", type=Path, default=Path("riskrated.toml"), help="riskrated.toml")
    p.add_argument("--root", type=Path, help="project root (default: the config file's directory)")
    p.add_argument(
        "--map",
        type=Path,
        help="`rr map` result (test-mapping.json or .json.gz); without it the test-link "
        "collectors report `unavailable` and the plan asks you to run `rr map`",
    )
    p.add_argument(
        "--decisions-root",
        help="directory (relative to the root) that `rr scan decisions` runs over; default: the "
        "root recorded in the --map result",
    )
    _as_of_arg(p)


def _facts(args: argparse.Namespace, plan_decisions_root: str | None = None) -> ProjectFacts:
    return load_facts(
        args.config,
        root=args.root,
        map_path=args.map,
        decisions_root=args.decisions_root or plan_decisions_root,
        as_of=getattr(args, "as_of", None),
    )


def _recommend_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr plan recommend",
        description=(
            "Scan the project (register, tests, decisions, an rr map result) and write an "
            "EDITABLE recommended coverage plan for a standard. The plan is not evidence."
        ),
    )
    p.add_argument("--standard", required=True, help="shipped pack id (e.g. nist-ssdf) or a dir")
    _project_args(p)
    p.add_argument("--out", type=Path, default=Path(PLAN_FILE_NAME), help="plan file to write")
    p.add_argument(
        "--max-targets",
        type=int,
        default=DEFAULT_MAX_TARGETS,
        help=f"targets listed per action (default {DEFAULT_MAX_TARGETS}); the full count is kept",
    )
    p.add_argument("--force", action="store_true", help="overwrite an existing plan file")
    return p


def recommend_main(argv: Sequence[str]) -> int:
    args = _recommend_parser().parse_args(list(argv))
    if args.max_targets < 1:
        print("rr plan recommend: --max-targets must be at least 1", file=sys.stderr)
        return EXIT_ERROR
    if args.out.exists() and not args.force:
        print(
            f"rr plan recommend: {args.out} already exists and may hold your edits; "
            f"use --force to overwrite, or --out for another file",
            file=sys.stderr,
        )
        return EXIT_ERROR
    try:
        pack = load_pack(resolve_pack_dir(args.standard))
        facts = _facts(args)
        plan = recommend(pack, facts, max_targets=args.max_targets)
        write_plan(args.out, plan)
    except RiskratedError as exc:
        print(f"rr plan recommend: {exc}", file=sys.stderr)
        return EXIT_ERROR
    states = Counter(c.evidence_state for c in plan.clauses)
    prios = Counter(a.priority for c in plan.clauses for a in c.actions)
    print(f"rr plan recommend: {pack.id} {pack.version} (pack {pack.status}) -> {args.out}")
    print("  clauses: " + ", ".join(f"{k} {states[k]}" for k in sorted(states)))
    print("  actions: " + (", ".join(f"{k} {prios[k]}" for k in sorted(prios)) or "none"))
    for note in [facts.map_problem, facts.scan_problem, *facts.notes]:
        if note:
            print(f"  note: {note}")
    if facts.map is not None and facts.map.problems:
        for problem in facts.map.problems:
            print(f"  note: rr map result not used as evidence: {problem}")
    print(f"  generation hash: {plan.generation_hash}")
    if pack.status != "practitioner-reviewed":
        print("  note: pack is an unreviewed draft: every mapping and rubric is UNVERIFIED")
    trusted = trusted_pack_dir(pack.id)
    if trusted is None or trusted.resolve() != pack.path.resolve():
        print(
            f"  note: not a shipped or installed pack: pass --pack-dir {pack.path} "
            "to `rr plan check/apply`"
        )
    print("  edit the file, then run `rr plan check` and `rr plan apply`")
    return EXIT_OK


def _check_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr plan check",
        description=(
            "Validate an edited plan: schema, no clause dropped, every rejection or exclusion "
            "has a reason, tool-owned evidence untouched. Records the edited plan's sha256."
        ),
    )
    p.add_argument("plan", nargs="?", type=Path, default=Path(PLAN_FILE_NAME))
    p.add_argument("--config", type=Path, help="compare the plan with this config and register")
    p.add_argument("--root", type=Path)
    p.add_argument("--map", type=Path, help="`rr map` result, to re-derive the evidence from")
    p.add_argument("--decisions-root", help="default: the root recorded in the plan")
    _as_of_arg(p)
    p.add_argument(
        "--pack-dir",
        type=Path,
        help="check against this pack directory (required for a pack that is not shipped)",
    )
    p.add_argument("--strict", action="store_true", help="a changed config/register is an error")
    p.add_argument(
        "--record",
        type=Path,
        help=f"where to write the verdict (default {DEFAULT_OUT_DIR}/{RECORD_NAME})",
    )
    return p


def _print_verdict(name: str, verdict: PlanVerdict) -> None:
    for warning in verdict.warnings:
        print(f"  warning: {warning}")
    if verdict.passed:
        c = verdict.counts
        print(
            f"{name}: PASS (plan sha256 {verdict.plan_sha256}; {c['clauses']} clauses, "
            f"{c['rejected_actions']} rejected action(s), {c['excluded_clauses']} excluded "
            f"clause(s), {c['added_actions']} added action(s))"
        )
    else:
        print(f"{name}: FAIL ({len(verdict.problems)} problem(s))")
        for problem in verdict.problems:
            print(f"  - {problem}")


def check_main(argv: Sequence[str]) -> int:
    args = _check_parser().parse_args(list(argv))
    config = args.config
    if config is None and Path("riskrated.toml").is_file():
        config = Path("riskrated.toml")
    args.config = config
    try:
        verdict = check_plan(
            args.plan, pack_dir=args.pack_dir, config_path=config, root=args.root,
            strict=args.strict,
            facts_for=lambda p: _facts(args, p.inputs.get("decisions_root")),
        )  # fmt: skip
        record = args.record or Path(DEFAULT_OUT_DIR) / RECORD_NAME
        record_verdict(verdict, record)
    except (RiskratedError, OSError) as exc:
        print(f"rr plan check: {exc}", file=sys.stderr)
        return EXIT_ERROR
    _print_verdict("rr plan check", verdict)
    print(
        "  evidence re-derived from the project: "
        + ("yes" if verdict.rederived else "NO (plan content unverified against the project)")
    )
    print(f"  recorded: {record}")
    return EXIT_OK if verdict.passed else EXIT_FINDING


def _apply_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr plan apply",
        description=(
            "Check the edited plan, then write scaffold stubs, PROPOSED register changes and a "
            "standards report to --out-dir. Never edits the register; nothing it writes is "
            "evidence."
        ),
    )
    p.add_argument("plan", nargs="?", type=Path, default=Path(PLAN_FILE_NAME))
    _project_args(p)
    p.add_argument("--pack-dir", type=Path)
    p.add_argument("--out-dir", type=Path, help=f"default {DEFAULT_OUT_DIR}/standards-<id>")
    p.add_argument(
        "--only-accepted",
        action="store_true",
        help="generate only for actions with status accepted, modified or added",
    )
    return p


def apply_main(argv: Sequence[str]) -> int:
    args = _apply_parser().parse_args(list(argv))
    try:
        verdict = check_plan(
            args.plan, pack_dir=args.pack_dir, config_path=args.config, root=args.root,
            strict=True, facts_for=lambda p: _facts(args, p.inputs.get("decisions_root")),
        )  # fmt: skip
        _print_verdict("rr plan apply (check)", verdict)
        if not verdict.passed or verdict.plan is None or verdict.pack is None:
            return EXIT_FINDING
        plan, pack = verdict.plan, verdict.pack
        facts = _facts(args, plan.inputs.get("decisions_root"))
        planned_map = plan.inputs.get("map_sha256")
        if (facts.map.sha256 if facts.map else None) != planned_map:
            print(
                "  warning: the rr map result differs from the one the plan was made with; "
                "targets may not resolve",
            )
        res = apply_plan(pack, plan, facts, only_accepted=args.only_accepted)
        files = finish(pack, plan, res, verdict.plan_sha256)
        out_dir = args.out_dir or Path(DEFAULT_OUT_DIR) / f"standards-{pack.id}"
        written = write_outputs(out_dir, files)
        record_verdict(verdict, out_dir / RECORD_NAME)
    except (RiskratedError, OSError) as exc:
        print(f"rr plan apply: {exc}", file=sys.stderr)
        return EXIT_ERROR
    scaffolds = sum(1 for f in written if f.startswith("scaffolds/") and f.endswith(".py"))
    starters = sum(1 for f in written if f.startswith("scaffolds/patterns/"))
    print(f"rr plan apply: wrote {len(written) + 1} file(s) to {out_dir}")
    print(f"  scaffold stubs: {scaffolds} (failing by design; not evidence)")
    if starters:
        print(f"  pattern starter specs: {starters} (edit, then `rr pattern apply`; not evidence)")
    print(f"  proposals: {len(res.proposals)} (status proposed; the register was not touched)")
    print(f"  skipped: {len(res.skipped)} (rejected, excluded or constraint-filtered)")
    print(f"  judgment questions: {res.questions}; inputs needed: {len(res.inputs_needed)}")
    return EXIT_OK


_SUBCOMMANDS = {"recommend": recommend_main, "check": check_main, "apply": apply_main}


def main(argv: Sequence[str]) -> int:
    if not argv or argv[0] in ("-h", "--help") or argv[0] not in _SUBCOMMANDS:
        print("usage: rr plan {recommend|check|apply} ... (see `rr plan <command> --help`)")
        return EXIT_OK if argv and argv[0] in ("-h", "--help") else EXIT_ERROR
    return _SUBCOMMANDS[argv[0]](argv[1:])


def _report_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr report --standard",
        description=(
            "Write an 'evidence against' report for a standard from an edited plan (names the "
            "plan baseline hash) or, without --plan, from a fresh recommendation."
        ),
    )
    p.add_argument("--standard", required=True)
    p.add_argument("--plan", type=Path, help="the edited plan to report against")
    _project_args(p)
    p.add_argument("--out", type=Path, help="write the report here (default: stdout)")
    return p


def report_main(argv: Sequence[str]) -> int:
    args = _report_parser().parse_args(list(argv))
    try:
        if args.plan is not None:
            pack_dir = resolve_pack_dir(args.standard)
            verdict = check_plan(
                args.plan, pack_dir=pack_dir,
                config_path=args.config if args.config.is_file() else None,
                root=args.root, strict=True,
                facts_for=lambda p: _facts(args, p.inputs.get("decisions_root")),
            )  # fmt: skip
            if not verdict.passed or verdict.plan is None or verdict.pack is None:
                _print_verdict("rr report", verdict)
                print("rr report: refusing to report from a plan that fails `rr plan check`")
                return EXIT_FINDING
            for warning in verdict.warnings:
                print(f"  warning: {warning}", file=sys.stderr)
            text = render_report(
                verdict.pack, verdict.plan, plan_sha256=verdict.plan_sha256, rederived=True
            )
        else:
            pack = load_pack(resolve_pack_dir(args.standard))
            plan = recommend(pack, _facts(args))
            text = render_report(pack, plan, plan_sha256=None, rederived=True)
        if args.out is None:
            sys.stdout.write(text)
        else:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(text, encoding="utf-8", newline="\n")
            print(f"rr report: wrote {args.out}")
    except (RiskratedError, OSError) as exc:
        print(f"rr report: {exc}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_OK
