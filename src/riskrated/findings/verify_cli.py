"""`rr verify-fix FINDING`: rerun the covering tests of a finding's register row(s).

    rr verify-fix FINDING [--source-report R] [--row ID] [--dry-run | --run-tests]
                          [--record-failure] [--config F] [--root DIR]

Only the covering pytest node ids of the row(s) citing the finding run (the layer's configured
command and root, in a child process). Every one must PASS: a test still marked strict xfail
that still fails means the finding is not fixed; one that now passes (XPASS) means the marker
must be removed first. On success a record is appended to `[findings] verifications` (default
`.riskrated/fix-verifications.json`) with the commit, tree and file hashes, and the exact
register line a human should change is printed. The register is never rewritten here.

Exit codes: 0 verified (or --dry-run listed what would run); 1 not verified; 2 unknown finding,
configuration or tool error.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from datetime import UTC, datetime

from .. import __version__
from ..ci import _git, git_info
from ..errors import RiskratedError
from ..register import FindingRef, Row
from ..runrecord import current_tree_hash
from . import pytest_run as pr
from . import verifications as vf
from .analysis import FindingsError, covering_entries, file_hash, pytest_layer
from .context import (
    EXIT_ERROR,
    EXIT_GATE_FAILURE,
    EXIT_OK,
    Context,
    add_common,
    emit_warnings,
    label_for,
    load_context,
)

Clock = Callable[[], datetime]
_EMPTY_TREE_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

_EXPLAIN = {
    pr.XFAILED: "still marked strict xfail and still failing: the finding is NOT fixed",
    pr.XPASS_STRICT: (
        "xfail-now-passing: the test now passes but still carries its strict xfail marker; "
        "remove the marker and run rr verify-fix again"
    ),
    pr.XPASSED: "passes but carries a non-strict xfail marker; remove the marker and rerun",
    pr.FAILED: "failed",
    pr.ERROR: "errored (collection, setup or teardown)",
    pr.NOT_RUN: (
        "pytest reported no result for it (not collected, skipped or deselected); a test that "
        "did not run proves nothing"
    ),
}


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr verify-fix",
        description="Rerun the covering tests of a finding and record the commit.",
    )
    p.add_argument("finding", metavar="FINDING", help="finding id, e.g. F-11")
    p.add_argument("--source-report", default=None,
                   help="report the finding id belongs to (when two reports reuse the id)")
    p.add_argument("--row", default=None, help="verify only this register row")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--run-tests", action="store_true",
                      help="run the covering tests (the default)")
    mode.add_argument("--dry-run", action="store_true",
                      help="list the rows and node ids that would run; run nothing, record nothing")
    p.add_argument("--record-failure", action="store_true",
                   help="also append a record when verification fails (history only; a failed "
                        "record never verifies anything)")
    add_common(p)
    return p


def _targets(ctx: Context, args: argparse.Namespace) -> list[tuple[Row, FindingRef]]:
    resolved = ctx.data.by_id(args.finding, args.source_report)
    reports = {f.source_report for f in resolved}
    found: list[tuple[Row, FindingRef]] = []
    for row in ctx.register.rows:
        if args.row and row.id != args.row:
            continue
        for ref in row.findings:
            if ref.id != args.finding:
                continue
            if args.source_report and ref.source_report not in (None, args.source_report):
                continue
            if ref.source_report is None and len(reports) > 1 and not args.source_report:
                raise FindingsError(
                    f"finding {args.finding!r} exists in several reports "
                    f"({', '.join(sorted(reports))}); pass --source-report"
                )
            found.append((row, ref))
    if not found:
        cited = sorted({f"{r.id}" for r in ctx.register.rows if any(
            x.id == args.finding for x in r.findings)})
        hint = (
            f" (rows citing it: {', '.join(cited)}; check --row/--source-report)" if cited else
            f"; add `finding: {{id: {args.finding}}}` to the register row that covers it"
        )
        raise FindingsError(f"no register row cites finding {args.finding!r}{hint}")
    return found


def _verify_row(
    ctx: Context, row: Row, ref: FindingRef, source_report: str | None, clock: Clock,
    args: argparse.Namespace,
) -> bool:
    config = ctx.config
    entries = covering_entries(config, row)
    others = [e for e in row.covering_tests if e not in entries]
    where = f"{ctx.config.register_path}:{row.line}"
    print(f"row {row.id} ({where}), finding {ref.id}, register state {ref.state}")
    for entry in others:
        print(f"  not run (not a pytest layer; riskrated does not execute these): {entry}")
    if not entries:
        print(f"  NOT VERIFIED: {row.id} cites no pytest test, so there is nothing to run; "
              f"cite the test that shows the fix in covering_tests")
        return False

    by_layer: dict[str, list[str]] = {}
    for entry in entries:
        layer = pytest_layer(config, entry)
        assert layer is not None
        refs = by_layer.setdefault(layer.name, [])
        text = pr.entry_ref(config, layer, entry)
        if text not in refs:
            refs.append(text)
    if args.dry_run:
        for layer in config.layers:
            if layer.name in by_layer:
                shown = " ".join((*layer.command, "-q", "-rA", *by_layer[layer.name]))
                print(f"  would run in {config.layer_cwd(layer)}: {shown}")
        return True

    runs: dict[str, pr.PytestRun] = {}
    for layer in config.layers:
        if layer.name in by_layer:
            runs[layer.name] = pr.run_refs(config, layer, by_layer[layer.name])
    outcomes: list[vf.EntryOutcome] = []
    ok = True
    for entry in entries:
        layer = pytest_layer(config, entry)
        assert layer is not None
        status, detail, count = pr.outcome_for(
            pr.entry_ref(config, layer, entry), runs[layer.name].nodes
        )
        outcomes.append(vf.EntryOutcome(entry, status, count))
        if status == pr.PASSED:
            print(f"  PASSED {entry} ({count} test{'s' if count != 1 else ''})")
        else:
            ok = False
            extra = f" [{detail}]" if detail and status in (pr.FAILED, pr.ERROR) else ""
            print(f"  NOT FIXED {entry}: {_EXPLAIN.get(status, status)}{extra}")
    for run in runs.values():
        if run.exit_code != 0 and ok:
            ok = False
            print(f"  NOT VERIFIED: pytest exited {run.exit_code} although every cited test "
                  f"passed; last output: {run.tail.splitlines()[-1] if run.tail else '(none)'}")

    if ok or args.record_failure:
        _record(ctx, row, ref, source_report, entries, outcomes, runs, clock, ok)
    if ok:
        _print_register_edit(ctx, row, ref)
    else:
        print(f"  Re-run by hand: {pr.describe_command(next(iter(runs.values())))}")
    return ok


def _record(
    ctx: Context, row: Row, ref: FindingRef, source_report: str | None,
    entries: tuple[str, ...], outcomes: list[vf.EntryOutcome], runs: dict[str, pr.PytestRun],
    clock: Clock, ok: bool,
) -> None:
    config = ctx.config
    path = config.resolve(ctx.settings.verifications)
    git = git_info(config.root)
    tree = _git(config.root, "rev-parse", "HEAD^{tree}") if git.known else ""
    files: dict[str, str] = {}
    for entry in entries:
        layer = pytest_layer(config, entry)
        assert layer is not None
        rel = pr.entry_file(config, layer, entry)
        digest = file_hash(config, rel)
        if digest is not None:
            files[rel] = digest
    fingerprint = current_tree_hash(config, path)
    first = next(iter(runs.values()))
    record = vf.Verification(
        finding_id=ref.id, source_report=source_report, row_id=row.id,
        outcome="verified" if ok else "failed", tests=tuple(outcomes), test_files=files,
        command=first.command, exit_code=first.exit_code, git_sha=git.sha or None,
        git_tree=tree or None, dirty=bool(fingerprint) and fingerprint != _EMPTY_TREE_HASH,
        tool_version=__version__,
        verified_at=clock().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    vf.append(path, record)
    shown = f"commit {git.sha[:12]}" if git.sha else "no git commit (not a git checkout)"
    tree_note = ", uncommitted changes present" if record.dirty else ""
    print(f"  recorded {record.outcome} at {shown}{tree_note} in {label_for(config.root, path)}")


def _print_register_edit(ctx: Context, row: Row, ref: FindingRef) -> None:
    where = f"{ctx.config.register_path}:{ref.state_line or ref.line}"
    if ref.state == "fixed-verified":
        print(f"  register already says fixed-verified ({where}); nothing to change")
        return
    if ref.state_line:
        print(f"  register NOT changed. Edit by hand, {where}:  state: fixed-verified")
    else:
        print(f"  register NOT changed. Add to the finding block of row {row.id} "
              f"({where}):  state: fixed-verified")


def main(argv: list[str], *, clock: Clock | None = None) -> int:
    clock = clock or (lambda: datetime.now(UTC))
    try:
        try:
            args = _parser().parse_args(argv)
        except SystemExit as exc:
            return exc.code if isinstance(exc.code, int) else EXIT_ERROR
        ctx = load_context(args)
        emit_warnings(ctx.data.warnings)
        targets = _targets(ctx, args)
        resolved = ctx.data.by_id(args.finding, args.source_report)
        report = resolved[0].source_report if len(resolved) == 1 else args.source_report
        if resolved:
            print(f"finding {args.finding}: {resolved[0].title}")
        results = [_verify_row(ctx, row, ref, report or ref.source_report, clock, args)
                   for row, ref in targets]
        if args.dry_run:
            print("dry run: nothing was run and nothing was recorded")
            return EXIT_OK
        if all(results):
            print(f"verify-fix {args.finding}: VERIFIED for {len(results)} row(s). This shows the "
                  f"cited tests pass now; it does not show the tests demonstrate the finding.")
            return EXIT_OK
        print(f"verify-fix {args.finding}: NOT VERIFIED "
              f"({sum(1 for r in results if not r)} of {len(results)} row(s) failed)")
        return EXIT_GATE_FAILURE
    except RiskratedError as exc:
        print(f"rr: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


