"""``rr scan ...`` subcommands (plan 02 section 6).

    rr scan decisions PATH [--root DIR] [--format text|json] [--vectors] [--summary]
                           [--profile FILE] [--criterion masking|unique-cause] [--cap N]
    rr scan scaffold PATH --decision ID [--req ID ...] [--root DIR]
    rr scan --update [ROOT] [--include GLOB ... | REGISTER RULE] [--reviewer NAME] [--dry-run]
                     [--lock FILE] [--tests DIR ...] [--exclusion-log FILE] [--criterion C]
                     [--cap N]
    rr scan --check  [ROOT] [--lock FILE] [--tests DIR ...] [--register FILE ...]
                     [--dispositions FILE] [--skip-review-check] [--exclusion-log FILE]
    rr scan scope    [ROOT] ...                    (scope-exclusion log; see cli_ext)
    rr scan --impact REF [ROOT] --register FILE    (git diff -> rows, tests, stale evidence)
    rr scan --stale-status                         (stale evidence not yet re-run)
    rr scan gaps     [ROOT] ...                    (static gaps and their dispositions)
    rr scan --sample N [--seed S] [ROOT]           (draw a miss-rate audit sample as JSON)
    rr scan --sample-score FILE                    (score a hand-labeled sample)
    rr scan --census ROOT                          (token stream vs analyzer cross-check)

``--update`` needs ``--reviewer`` (or RR_REVIEWER) whenever the lock bytes change and writes a
review record next to the lock; ``--check`` fails without a record for the current lock.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from riskrated.decisions import languages as langs
from riskrated.decisions import parsegaps
from riskrated.decisions.cli_ext import (
    add_config_arg,
    add_language_args,
    add_register_args,
    cmd_gaps,
    cmd_impact,
    cmd_scope,
    cmd_stale_status,
    load_rows,
    register_scope,
    repo_root_for,
    resolve_scan,
    resolve_scan_policy,
    scan_prefix,
    tier_requested,
)
from riskrated.decisions.dispositions import (
    DispositionError,
    evaluate_dispositions,
    load_dispositions,
)
from riskrated.decisions.drift import DriftContext, check_drift, scan_tags
from riskrated.decisions.engine import Config, DecisionAnalysis, analyze_decision
from riskrated.decisions.ir import Decision
from riskrated.decisions.lockfile import (
    LOCK_FILENAME,
    SCHEMA_VERSION,
    LockError,
    OldSchemaError,
    build_lock,
    dumps,
    loads,
)
from riskrated.decisions.register_scope import RegisterScopeError, build_scope_log, render_scope_log
from riskrated.decisions.reviews import build_record, find_record, write_record
from riskrated.decisions.scaffold import ScaffoldError, generate_scaffold
from riskrated.decisions.scan import (
    NOT_ENABLED_REASON,
    Finding,
    ScanResult,
    census,
    decision_to_json,
    draw_sample,
    dump_json,
    not_analysed_json,
    render_decision_text,
    render_not_analysed,
    scan_notes,
    scan_path,
    score_sample,
    summarize,
)
from riskrated.decisions.scope import ScopeSelection, select_scope
from riskrated.decisions.solver import Criterion
from riskrated.errors import RegisterError, RiskratedError

EXIT_OK = 0
EXIT_GATE_FAILURE = 1
EXIT_CONFIG_ERROR = 2

USAGE = (
    "usage: rr scan decisions PATH | scaffold PATH --decision ID | scope [ROOT] | gaps [ROOT] | "
    "--check [ROOT] | --update [ROOT] | --impact REF [ROOT] | --stale-status | "
    "--sample N [ROOT] | --sample-score FILE | --census ROOT"
)


def _add_engine_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--criterion", choices=[c.value for c in Criterion], default="masking")
    p.add_argument("--cap", type=int, default=Config().cap, help="condition cap (plan 10a)")


def _config(ns: argparse.Namespace) -> Config:
    return Config(criterion=Criterion(ns.criterion), cap=ns.cap)


def _analyses(scan: ScanResult, config: Config) -> list[DecisionAnalysis]:
    return [analyze_decision(d, config) for d in scan.decisions]


def _print_failures(scan: ScanResult) -> None:
    for _path, message in scan.failures:
        print(f"PARSE FAILURE: {message}", file=sys.stderr)
    for note in scan.notes:
        print(f"NOTE: {note}", file=sys.stderr)


def _print_scan_notes(decisions: Sequence[Decision], verbose: bool) -> None:
    for line in scan_notes(decisions, verbose):
        print(line)


def _print_not_analysed(scan: ScanResult) -> None:
    if scan.skipped_folders:
        print(scan.skipped_folders)
    for note in scan.exclude_notes:
        print(note)
    for gap in scan.parser_gaps:
        print(gap.render())
    summary = parsegaps.summary_line(scan.parser_gaps)
    if summary:
        print(summary)
    for line in render_not_analysed(scan):
        print(line)


def _parser_gaps_json(scan: ScanResult) -> dict[str, Any]:
    return {
        "summary": parsegaps.summary_line(scan.parser_gaps),
        "attributes": [
            {"path": g.path, "line": g.line, "attribute": g.text, "message": g.render()}
            for g in scan.parser_gaps
        ],
    }


def _cmd_decisions(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr scan decisions")
    p.add_argument("path")
    p.add_argument("--root", help="directory decision ids are relative to (default: PATH)")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--vectors", action="store_true", help="show vector tables and pairs")
    p.add_argument("--summary", action="store_true", help="print counts only")
    p.add_argument(
        "--verbose",
        action="store_true",
        help="also list the ids of decisions with unknown coupling and of decisions with "
        "folded literal operands",
    )
    p.add_argument("--profile", help="validation profile JSON (authorization modules, hand tables)")
    _add_engine_args(p)
    add_language_args(p)
    ns = p.parse_args(argv)
    target = Path(ns.path)
    if not target.exists():
        print(f"rr scan: no such path {target}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    config = _config(ns)
    chosen, policy = resolve_scan(ns, target if target.is_dir() else target.parent)
    scan = scan_path(target, Path(ns.root) if ns.root else None, config.cap, chosen, policy)
    analyses = _analyses(scan, config)
    profile: dict[str, Any] | None = None
    if ns.profile:
        profile = json.loads(Path(ns.profile).read_text(encoding="utf-8"))
    if ns.summary:
        summary = summarize(scan, analyses, profile, verbose=ns.verbose)
        summary["parse_failures"] = [{"path": p_, "message": m} for p_, m in scan.failures]
        if scan.notes:
            summary["scope_notes"] = list(scan.notes)
        if scan.skipped_folders:
            summary["skipped_folders"] = scan.skipped_folders
        if scan.exclude_notes:
            summary["exclude_notes"] = list(scan.exclude_notes)
        if scan.parser_gaps:
            summary["parser_gaps"] = _parser_gaps_json(scan)
        if scan.skipped or scan.unsupported:
            summary["files_not_analysed"] = not_analysed_json(scan)
        print(dump_json(summary), end="")
    elif ns.format == "json":
        payload: dict[str, Any] = {
            "decisions": [decision_to_json(a) for a in analyses],
            "parse_failures": [{"path": p_, "message": m} for p_, m in scan.failures],
        }
        if scan.notes:
            payload["scope_notes"] = list(scan.notes)
        if scan.skipped_folders:
            payload["skipped_folders"] = scan.skipped_folders
        if scan.exclude_notes:
            payload["exclude_notes"] = list(scan.exclude_notes)
        if scan.parser_gaps:
            payload["parser_gaps"] = _parser_gaps_json(scan)
        if scan.skipped or scan.unsupported:
            payload["files_not_analysed"] = not_analysed_json(scan)
        print(dump_json(payload), end="")
    else:
        for a in analyses:
            print(render_decision_text(a, ns.vectors))
            print()
        print(
            f"{len(analyses)} compound decisions in {len(scan.files)} files "
            f"({sum(1 for a in analyses if a.result is None)} unanalyzable, "
            f"{len(scan.failures)} files failed to parse)"
        )
        _print_scan_notes(scan.decisions, ns.verbose)
        _print_not_analysed(scan)
    _print_failures(scan)
    return EXIT_GATE_FAILURE if scan.failures else EXIT_OK


def _cmd_scaffold(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr scan scaffold")
    p.add_argument("path")
    p.add_argument("--decision", required=True)
    p.add_argument("--req", action="append", default=[])
    p.add_argument("--root")
    _add_engine_args(p)
    add_language_args(p)
    ns = p.parse_args(argv)
    config = _config(ns)
    target = Path(ns.path)
    chosen, policy = resolve_scan(ns, target if target.is_dir() else target.parent)
    scan = scan_path(target, Path(ns.root) if ns.root else None, config.cap, chosen, policy)
    for decision in scan.decisions:
        if decision.id == ns.decision:
            try:
                sys.stdout.write(generate_scaffold(analyze_decision(decision, config), ns.req))
            except ScaffoldError as exc:
                print(f"rr scan: {exc}", file=sys.stderr)
                return EXIT_GATE_FAILURE
            return EXIT_OK
    print(f"rr scan: no decision with id {ns.decision!r}", file=sys.stderr)
    return EXIT_CONFIG_ERROR


def _print_findings(findings: list[Finding], indent: str = "") -> None:
    for f in findings:
        print(f"{indent}[{f.kind}] {f.decision_id}: {f.message}")
        for line in f.downstream:
            print(f"{indent}    impact: {line}")


def _language_not_enabled_findings(scan: ScanResult) -> list[Finding]:
    """Source files of a language that has an analyzer but was not enabled are unchecked code, so
    `--check` fails on them. A language with no analyzer cannot be enabled: that is a note only."""
    return [
        Finding(
            "language-not-enabled",
            "-",
            f"{n} {lang} source files not analysed: {NOT_ENABLED_REASON}",
        )
        for lang, n in sorted(Counter(lang for _, lang in scan.skipped).items())
    ]


def _cmd_lock(mode: str, argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog=f"rr scan --{mode}")
    p.add_argument("root", nargs="?", default=".")
    p.add_argument("--lock", help=f"lock path (default: ROOT/{LOCK_FILENAME})")
    p.add_argument("--include", action="append", default=[], help="scope glob (update only)")
    p.add_argument(
        "--tests",
        action="append",
        default=[],
        help="directory to read `mcdc:` test tags from (repeatable; default: ROOT)",
    )
    p.add_argument("--exclusion-log", help="write the scope-exclusion log (markdown) to FILE")
    p.add_argument(
        "--verbose",
        action="store_true",
        help="list the ids of decisions with unknown coupling or folded literal operands",
    )
    if mode == "update":
        p.add_argument("--reviewer", help="who reviewed this lock change (or env RR_REVIEWER)")
        p.add_argument("--dry-run", action="store_true", help="list the re-review items only")
    else:
        p.add_argument("--dispositions", help="gap disposition file to verify (see rr scan gaps)")
        p.add_argument(
            "--skip-review-check",
            action="store_true",
            help="do not require a review record for the current lock (weakens the gate)",
        )
    add_register_args(p)
    add_language_args(p)
    _add_engine_args(p)
    ns = p.parse_args(argv)
    root = Path(ns.root).resolve()
    lock_path = Path(ns.lock) if ns.lock else root / LOCK_FILENAME
    config = _config(ns)
    chosen, policy = resolve_scan(ns, root)
    scan = scan_path(root, root, config.cap, chosen, policy)

    previous = None
    previous_text: str | None = None
    old_schema: str | None = None
    if lock_path.exists():
        try:
            previous_text = lock_path.read_text(encoding="utf-8")
            previous = loads(previous_text)
        except OldSchemaError as exc:
            if mode != "update":
                print(f"rr scan: {exc}", file=sys.stderr)
                return EXIT_CONFIG_ERROR
            old_schema = str(exc)  # --update is the way to regenerate it: nothing to compare to
        except LockError as exc:
            print(f"rr scan: {exc}", file=sys.stderr)
            return EXIT_CONFIG_ERROR

    try:
        register = load_rows(ns)
        regscope = None
        if tier_requested(ns):
            if register is None:
                print("rr scan: a register rule needs --register", file=sys.stderr)
                return EXIT_CONFIG_ERROR
            regscope = register_scope(ns, register, root)
    except (RegisterError, RegisterScopeError) as exc:
        print(f"rr scan: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    repo_root = repo_root_for(ns, root)
    rows = register.rows if register else ()
    ctx = DriftContext(
        scan_tags([Path(t) for t in ns.tests] or [root], repo_root, chosen),
        rows,
        scan_prefix(root, repo_root),
    )

    def write_exclusion_log(selection: ScopeSelection) -> None:
        if ns.exclusion_log:
            log = build_scope_log(selection, regscope, rows, repo_root, root)
            Path(ns.exclusion_log).write_text(render_scope_log(log, "md"), encoding="utf-8")

    if mode == "check":
        if previous is None or previous_text is None:
            print(
                f"rr scan: no lockfile at {lock_path}; run `rr scan --update` first",
                file=sys.stderr,
            )
            return EXIT_CONFIG_ERROR
        findings, selection = check_drift(
            previous,
            config,
            scan,
            list(previous.scope),
            ctx,
            list(regscope.entries) if regscope else None,
        )
        if not ns.skip_review_check:
            record, problems = find_record(lock_path, previous_text)
            if record is None:
                findings.append(
                    Finding(
                        "lock-unreviewed",
                        "-",
                        "no review record names this lock's SHA-256 "
                        f"({'; '.join(problems) if problems else 'none found'}); a human must "
                        "review the lock change and run `rr scan --update --reviewer NAME`",
                    )
                )
        if ns.dispositions:
            try:
                records = load_dispositions(Path(ns.dispositions))
            except DispositionError as exc:
                print(f"rr scan: {exc}", file=sys.stderr)
                return EXIT_CONFIG_ERROR
            disposition_findings, accepted = evaluate_dispositions(
                previous, records, rows if register else None, ctx.path_prefix
            )
            # A complete, in-date disposition for an unanalyzable decision is the human record
            # that answers its fail-closed finding; any other finding is left alone.
            findings = [
                f
                for f in findings
                if not (
                    f.kind == "unanalyzable-in-scope" and f"{f.decision_id}#decision" in accepted
                )
            ]
            findings += disposition_findings
        findings += _language_not_enabled_findings(scan)
        _print_findings(findings)
        _print_scan_notes(selection.in_scope, ns.verbose)
        _print_not_analysed(scan)
        write_exclusion_log(selection)
        print(
            f"checked {len(selection.in_scope)} in-scope decisions "
            f"({len(selection.exclusions)} excluded by scope): "
            f"{len(findings)} finding(s)"
        )
        return EXIT_GATE_FAILURE if findings else EXIT_OK

    if regscope is not None:
        scope: list[dict[str, Any]] = [dict(e) for e in regscope.entries]
    else:
        scope = [{"path": g} for g in ns.include] or (
            [dict(e) for e in previous.scope]
            if previous
            else [{"path": g} for g in langs.dir_globs(".", langs.enabled(chosen))]
        )
    selection = select_scope(scan.decisions, scope)
    analyses = [analyze_decision(d, config) for d in selection.in_scope]
    lock = build_lock(
        analyses,
        config,
        scope,
        selection.requirement_ids,
        chosen,
        scan_include=scan.scan_include,
        scan_exclude=scan.scan_exclude,
    )
    new_text = dumps(lock)
    findings = check_drift(previous, config, scan, scope, ctx)[0] if previous else []
    if regscope is not None:
        for u in regscope.unresolved:
            print(f"scope: row {u.row_id}: `{u.reference}` not scoped: {u.reason}")
    write_exclusion_log(selection)
    _print_failures(scan)
    failed = EXIT_GATE_FAILURE if scan.failures else EXIT_OK
    _print_scan_notes(selection.in_scope, ns.verbose)
    _print_not_analysed(scan)
    if new_text == previous_text:
        print(f"lock unchanged ({len(analyses)} decisions); no review record needed")
        _print_findings(findings)
        return failed
    if findings or previous is None:
        print("A human must re-review before this lock change merges:")
        if old_schema is not None:
            print(
                f"  [lock-schema-upgrade] -: {old_schema.split('; ')[0]}; it was regenerated and "
                f"its {len(analyses)} decision(s) are listed as new (hashes of decisions with "
                "literal operands, and coupling classes, can differ from the old lock)"
            )
        elif previous is None:
            print(f"  [initial-lock] -: first lock; all {len(analyses)} decision(s) are new")
        _print_findings(findings, "  ")
    if ns.dry_run:
        print("dry run: nothing written")
        return failed
    reviewer = (ns.reviewer or os.environ.get("RR_REVIEWER") or "").strip()
    if not reviewer:
        print(
            "rr scan: the lock would change, so a review record is required: pass "
            "--reviewer NAME (or set RR_REVIEWER); nothing was written",
            file=sys.stderr,
        )
        return EXIT_CONFIG_ERROR
    lock_path.write_text(new_text, encoding="utf-8")
    record = build_record(
        reviewer=reviewer,
        reviewed_at=datetime.now(UTC),
        lock_text=new_text,
        previous_lock_text=previous_text,
        scope=scope,
        findings=findings,
        in_scope=len(analyses),
        excluded=len(selection.exclusions),
        lock_name=lock_path.name,
    )
    record_path = write_record(lock_path, record)
    print(
        f"wrote {lock_path} ({len(analyses)} decisions; {len(selection.exclusions)} excluded by "
        f"scope; schema v{SCHEMA_VERSION}, provisional) and review record {record_path} "
        f"(reviewer {reviewer!r}, self-declared)"
    )
    return failed


def _cmd_sample(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr scan --sample")
    p.add_argument("root", nargs="?", default=".")
    p.add_argument("--sample", type=int, required=True)
    p.add_argument("--seed", type=int, default=0)
    add_config_arg(p)
    ns = p.parse_args(argv)
    root = Path(ns.root).resolve()
    scan = scan_path(root, root, policy=resolve_scan_policy(ns, root))
    print(dump_json(draw_sample(root, scan, ns.sample, ns.seed)), end="")
    _print_failures(scan)
    return EXIT_OK


def _cmd_census(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr scan --census")
    p.add_argument("root", nargs="?", default=".")
    p.add_argument("--census", action="store_true", required=True)
    add_config_arg(p)
    ns = p.parse_args(argv)
    root = Path(ns.root).resolve()
    scan = scan_path(root, root, policy=resolve_scan_policy(ns, root))
    print(dump_json(census(root, scan)), end="")
    return EXIT_OK


def _cmd_sample_score(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr scan --sample-score")
    p.add_argument("--sample-score", dest="file", required=True)
    ns = p.parse_args(argv)
    try:
        data = json.loads(Path(ns.file).read_text(encoding="utf-8"))
        print(dump_json(score_sample(data)), end="")
    except (OSError, ValueError, KeyError) as exc:
        print(f"rr scan: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    return EXIT_OK


def main(argv: list[str]) -> int:
    try:
        return _dispatch(argv)
    except RiskratedError as exc:
        print(f"rr scan: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR


def _dispatch(argv: list[str]) -> int:
    if not argv or argv[0] in {"-h", "--help"}:
        print(USAGE)
        return EXIT_OK
    head = argv[0]
    if head == "decisions":
        return _cmd_decisions(argv[1:])
    if head == "scaffold":
        return _cmd_scaffold(argv[1:])
    if head in ("--check", "--update"):
        return _cmd_lock(head[2:], argv[1:])
    if head == "scope":
        return cmd_scope(argv[1:])
    if head == "gaps":
        return cmd_gaps(argv[1:])
    if head == "--impact":
        return cmd_impact(argv)
    if head == "--stale-status":
        return cmd_stale_status(argv)
    if head == "--sample" or "--sample" in argv:
        return _cmd_sample(argv)
    if head == "--sample-score":
        return _cmd_sample_score(argv)
    if head == "--census":
        return _cmd_census(argv)
    print(f"rr scan: unknown subcommand {head!r}\n{USAGE}", file=sys.stderr)
    return EXIT_CONFIG_ERROR
