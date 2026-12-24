"""`rr scans ...` and `rr check scans`. Exit: 0 pass, 1 gaps found, 2 config or tool error.

    rr scans record --name N [--kind K] [--tool T] [--report FILE] [--expires-in 30d | --expires D]
    rr scans check  [--as-of DATE] [--json]
    rr scans list   [--as-of DATE]
    rr scans show   --name N
    rr scans baseline --name N --reason TEXT --accepted-by NAME [--id ID ...] [--expires D]
    rr scans propose [--name N ...] [--min-severity S] [--out DIR] [--as-of DATE]
    rr check scans  [--as-of DATE] [--json]                      (same as `rr scans check`)

Everything needs a `[scans]` table in riskrated.toml; without it these commands exit 2 and say
so. `[mode] stage = "report-only"` prints the gaps and exits 0, like the other gates.
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections.abc import Sequence
from datetime import UTC, date, datetime
from pathlib import Path

from ..config import Config, load_config
from ..errors import ConfigError, RiskratedError
from ..provisional import load_register_noticed
from ..register import Register, Row
from .baseline import Accepted, Baseline, load_baseline, write_baseline
from .check import above_threshold, check_json, evaluate, render_check, render_table
from .model import (
    SEVERITY_RANK,
    ScanError,
    load_record,
    load_records,
    parse_date,
    record_file,
    render_record,
)
from .parsers import FORMATS
from .record import RecordRequest, build_scan_record, parse_expires_in
from .settings import KINDS

EXIT_OK = 0
EXIT_GAPS = 1
EXIT_ERROR = 2
DEFAULT_CONFIG = "riskrated.toml"


_JSON_HELP = ("print the result as JSON (gaps, every scan's state, and recorded scans no row "
              "cites, which are not gated)")


def _common() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--config", default=DEFAULT_CONFIG, help="path to riskrated.toml")
    p.add_argument("--root", default=None, help="project root (default: the config's directory)")
    p.add_argument(
        "--as-of", default=None, metavar="YYYY-MM-DD",
        help="treat this date as today (default: today, UTC); makes runs reproducible",
    )
    return p


def _parser() -> argparse.ArgumentParser:
    common = _common()
    parser = argparse.ArgumentParser(
        prog="rr scans",
        description="Scan evidence (SAST, dependency audit, secret scan, API fuzz): record "
                    "reports, check that they are current, versioned and free of new findings.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    rec = sub.add_parser("record", parents=[common], help="import a tool report as a scan record")
    rec.add_argument("--name", required=True, help="scan name; rows cite it as scan:<name>")
    rec.add_argument("--kind", choices=KINDS, default=None, help="default: from [[scans.scan]]")
    rec.add_argument("--tool", default=None,
                     help="tool name; bandit and pip-audit select a built-in parser; a SARIF 2.1.0 "
                          "file is recognised by its content whatever the tool is")
    rec.add_argument("--report", default=None, help="report file or glob (default: [[scans.scan]])")
    rec.add_argument("--format", choices=FORMATS, default=None,
                     help="report format (default: chosen from --tool, or sarif for a SARIF file)")
    rec.add_argument("--tool-version", default=None, help="tool version (reports rarely say)")
    rec.add_argument("--tool-config", default=None, metavar="FILE",
                     help="the tool's config file; its path and SHA-256 are recorded")
    rec.add_argument("--db-name", default=None, help="advisory/rule database name")
    rec.add_argument("--db-version", default=None, help="advisory/rule database version")
    rec.add_argument("--schema", default=None, metavar="FILE",
                     help="API schema file (api-fuzz): its SHA-256 is recorded")
    rec.add_argument("--ran-at", default=None, metavar="TIMESTAMP",
                     help="when the scan ran, ISO-8601 (default: the report's, else file mtime)")
    group = rec.add_mutually_exclusive_group()
    group.add_argument("--expires", default=None, metavar="YYYY-MM-DD")
    group.add_argument("--expires-in", default=None, metavar="30d",
                       help="Nd or Nw after the scan ran (default: [scans].max_age_days)")
    chk = sub.add_parser("check", parents=[common],
                         help="report scan gaps; exit 1 when there are any")
    chk.add_argument("--json", action="store_true", help=_JSON_HELP)
    sub.add_parser("list", parents=[common], help="table of scans with age and days to expiry")
    show = sub.add_parser("show", parents=[common], help="one record in detail")
    show.add_argument("--name", required=True)
    base = sub.add_parser("baseline", parents=[common],
                          help="accept a scan's current findings into the baseline")
    base.add_argument("--name", required=True)
    base.add_argument("--reason", required=True, help="why these findings are accepted")
    base.add_argument("--accepted-by", required=True, help="who accepts them")
    base.add_argument("--id", action="append", default=None, dest="ids",
                      help="accept only this finding id (repeatable); default: every finding "
                           "currently at or above the threshold")
    base.add_argument("--expires", default=None, metavar="YYYY-MM-DD",
                      help="the acceptance lapses after this date")
    prop = sub.add_parser(
        "propose", parents=[common],
        help="propose register rows for unbaselined scan findings no row covers",
        description="Read the recorded scans, the baseline and the register; write an editable "
                    "proposal file (read it with `rr draft show`, preview with `rr draft apply "
                    "--dry-run`). The register is not changed. No network, no model.",
    )
    prop.add_argument("--name", action="append", default=None, dest="names",
                      help="only this scan (repeatable); default: every recorded scan")
    prop.add_argument("--min-severity", choices=list(SEVERITY_RANK), default=None,
                      help="smallest severity to propose for (default: each scan's "
                           "fail_on_severity)")
    prop.add_argument("--out", default=None, metavar="DIR",
                      help="folder for the proposal file (default: .riskrated/drafts, where "
                           "`rr draft` looks)")
    return parser


def _check_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr check scans", parents=[_common()],
        description="Gate: every scan the register cites (or [[scans.scan]] declares) has a "
                    "current, versioned record with no new findings above the baseline.",
    )
    p.add_argument("--json", action="store_true", help=_JSON_HELP)
    return p


def _shown(config: Config, path: Path) -> str:
    try:
        return path.relative_to(config.root).as_posix()
    except ValueError:
        return str(path)


def _as_of(raw: str | None) -> date:
    return parse_date(raw, "--as-of") if raw else datetime.now(UTC).date()


def _config(args: argparse.Namespace) -> Config:
    config = load_config(Path(args.config), Path(args.root) if args.root else None)
    if config.scans is None:
        raise ConfigError(
            f"{args.config}: no [scans] table, so scan checks are off. Add `[scans]` (an empty "
            f"table is enough) to riskrated.toml; see docs/how-it-handles-scans.md"
        )
    return config


def _register(config: Config) -> Register:
    return load_register_noticed(config.resolve(config.register_path), config.register_format)


def _check(args: argparse.Namespace) -> int:
    config = _config(args)
    assert config.scans is not None
    result = evaluate(config, _register(config).rows, as_of=_as_of(args.as_of))
    if args.json:
        print(json.dumps(check_json(result), indent=2, sort_keys=True))
    else:
        print(render_check(result, config.scans))
    if not result.passed and config.assurance.stage == "report-only":
        print("stage report-only: findings reported, build not failed",
              file=sys.stderr if args.json else sys.stdout)
        return EXIT_OK
    return EXIT_OK if result.passed else EXIT_GAPS


def _list(args: argparse.Namespace) -> int:
    config = _config(args)
    result = evaluate(config, _register(config).rows, as_of=_as_of(args.as_of))
    print(render_table(result) if result.statuses else
          "No scan is cited by the register, declared in [[scans.scan]] or recorded.")
    return EXIT_OK


def _record(args: argparse.Namespace) -> int:
    config = _config(args)
    assert config.scans is not None
    request = RecordRequest(
        name=args.name, kind=args.kind, tool=args.tool, report=args.report, format=args.format,
        tool_version=args.tool_version, tool_config=args.tool_config, db_name=args.db_name,
        db_version=args.db_version, schema=args.schema, ran_at=args.ran_at,
        expires=args.expires, expires_in=args.expires_in,
    )
    if args.expires_in:
        parse_expires_in(args.expires_in)
    record, notes = build_scan_record(config, request)
    for note in notes:
        print(f"rr scans: note: {note}", file=sys.stderr)
    target = record_file(config.resolve(config.scans.dir), record.name)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_record(record), encoding="utf-8")
    severities = ", ".join(f"{n} {s}" for s, n in record.by_severity().items()) or "none"
    print(
        f"Recorded scan {record.name!r} ({record.kind}, {record.tool_name} "
        f"{record.tool_version or 'version unknown'}): {len(record.findings)} finding(s) "
        f"[{severities}], ran {record.ran_at}, expires {record.expires}"
    )
    print(f"Wrote {_shown(config, target)}")
    return EXIT_OK


def _show(args: argparse.Namespace) -> int:
    config = _config(args)
    assert config.scans is not None
    path = record_file(config.resolve(config.scans.dir), args.name)
    if not path.is_file():
        raise ScanError(f"no scan record {path} (record one with `rr scans record --name "
                        f"{args.name} ...`)")
    rec = load_record(path)
    db = f"{rec.db_name or '?'} {rec.db_version or '?'}"
    db += " (inferred)" if rec.db_inferred else ""
    print(f"{rec.name}: {rec.kind}, {rec.tool_name} {rec.tool_version or '?'}")
    print(f"  database   {db}")
    print(f"  ran        {rec.ran_at} (from {rec.ran_at_source})   expires {rec.expires}")
    print(f"  subject    {rec.subject_sha or 'none'}{' (dirty)' if rec.subject_dirty else ''}")
    print(f"  report     {rec.report_path} sha256 {rec.report_sha256}")
    print(f"  ignored {rec.ignored}, baselined {rec.baselined}, tool errors {rec.errors}")
    print(f"  findings   {len(rec.findings)}")
    for finding in rec.findings:
        print(f"    [{finding.severity}] {finding.id}  {finding.title}".rstrip())
    return EXIT_OK


def _baseline(args: argparse.Namespace) -> int:
    config = _config(args)
    settings = config.scans
    assert settings is not None
    today = _as_of(args.as_of)
    path = record_file(config.resolve(settings.dir), args.name)
    if not path.is_file():
        raise ScanError(f"no scan record {path}; record the scan before accepting its findings")
    record = load_record(path)
    by_id = {f.id: f for f in record.findings}
    baseline_path = config.resolve(settings.baseline)
    current = load_baseline(baseline_path)
    active = current.active_ids(args.name, today)
    if args.ids:
        unknown = [i for i in args.ids if i not in by_id]
        if unknown:
            raise ScanError(
                f"scan {args.name!r} has no finding with id {unknown[0]!r} "
                f"(see `rr scans show --name {args.name}`)"
            )
        chosen = list(dict.fromkeys(args.ids))
    else:
        threshold = settings.threshold_for(args.name)
        chosen = [f.id for f in record.findings if above_threshold(f.severity, threshold)]
    if args.expires:
        parse_date(args.expires, "--expires")
    kept = [
        a for a in current.accepted
        if not (a.scan == args.name and a.id in chosen)  # re-accepting renews the entry
    ]
    new = [
        Accepted(args.name, fid, args.reason, args.accepted_by, today.isoformat(), args.expires)
        for fid in chosen
    ]
    write_baseline(baseline_path, Baseline((*kept, *new)))
    renewed = sum(1 for fid in chosen if fid in active)
    print(
        f"Accepted {len(new)} finding(s) of scan {args.name!r} into "
        f"{_shown(config, baseline_path)} "
        f"({renewed} renewed): reason {args.reason!r}, by {args.accepted_by}"
        + (f", until {args.expires}" if args.expires else "")
    )
    return EXIT_OK


def _propose(args: argparse.Namespace) -> int:
    config = _config(args)
    settings = config.scans
    assert settings is not None
    register_path = config.resolve(config.register_path)
    rows: tuple[Row, ...] = ()
    provisional: tuple[Row, ...] = ()
    if register_path.exists():
        register = _register(config)
        rows, provisional = tuple(register.rows), tuple(register.provisional)
    # by module name, like `rr draft` in cli.py: a gate never imports the drafting package
    scanprop = importlib.import_module("riskrated.draft.scanprop")
    result = scanprop.build(
        config, rows, provisional, load_records(config.resolve(settings.dir)),
        load_baseline(config.resolve(settings.baseline)), as_of=_as_of(args.as_of),
        names=args.names or (), min_severity=args.min_severity,
    )
    if not result.document["proposals"]:
        print(scanprop.render(result, None))
        print("Nothing to propose: no proposal file written.")
        return EXIT_OK
    out_dir = Path(args.out) if args.out else config.root / ".riskrated" / "drafts"
    try:
        target, fresh = scanprop.write(out_dir, result.document)
    except FileExistsError as exc:
        raise ScanError(str(exc)) from exc
    print(scanprop.render(result, _shown(config, target), unchanged=not fresh))
    return EXIT_OK


_COMMANDS = {
    "record": _record, "check": _check, "list": _list, "show": _show, "baseline": _baseline,
    "propose": _propose,
}


def _run(args: argparse.Namespace, handler: object) -> int:
    assert callable(handler)
    try:
        return int(handler(args))
    except RiskratedError as exc:
        print(f"rr scans: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def main(argv: Sequence[str]) -> int:
    try:
        args = _parser().parse_args(list(argv))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_ERROR
    return _run(args, _COMMANDS[args.command])


def check_main(argv: Sequence[str]) -> int:
    try:
        args = _check_parser().parse_args(list(argv))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_ERROR
    return _run(args, _check)
