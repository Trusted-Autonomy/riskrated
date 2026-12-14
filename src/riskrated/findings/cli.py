"""`rr findings import|status|check` and `rr check findings`.

    rr findings import REPORT... [--out FILE|-] [--config F] [--root DIR]
    rr findings status [--config F] [--root DIR] [--no-probe]
    rr findings check|rr check findings [--config F] [--root DIR] [--no-probe] [--format text|json]

Exit codes: 0 pass; 1 a gap named in `[findings] fail_on` (unless `[mode] stage = "report-only"`);
2 configuration, report, register or tool error. The gate is off (exit 0, says so) when the
project has no `[findings]` table and no register row carries a `finding:` key.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ..config import load_config
from ..errors import ConfigError, RiskratedError
from . import render
from . import verifications as vf
from .analysis import Analysis, analyse
from .context import (
    DEFAULT_CONFIG,
    EXIT_ERROR,
    EXIT_GATE_FAILURE,
    EXIT_OK,
    Context,
    add_common,
    emit_warnings,
    has_findings_data,
    label_for,
    load_context,
)
from .parse import merge, parse_report, to_json
from .settings import DEFAULT_IMPORTED, FindingsSettings, load_settings


def _analyse(ctx: Context, *, probe: bool) -> Analysis:
    records = vf.load(ctx.config.resolve(ctx.settings.verifications))
    return analyse(
        ctx.config, ctx.register, ctx.settings, ctx.data, records,
        probe=probe and ctx.settings.probe,
    )


def _import_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr findings import",
        description="Parse review reports (markdown tables, YAML, or normalised JSON) into "
                    "riskrated.findings.json.",
    )
    p.add_argument("reports", nargs="+", metavar="REPORT")
    p.add_argument("--out", default=None, help="output file ('-' for stdout); default [findings] "
                   f"imported, else ./{DEFAULT_IMPORTED}")
    add_common(p)
    return p


def _settings_for_import(args: argparse.Namespace) -> tuple[Path, FindingsSettings]:
    config_path = Path(args.config)
    if config_path.is_file():
        config = load_config(config_path, Path(args.root) if args.root else None)
        return config.root, load_settings(config)
    if args.config != DEFAULT_CONFIG:
        raise ConfigError(f"config not found: {config_path}")
    return (Path(args.root) if args.root else Path.cwd()).resolve(), FindingsSettings()


def _import(argv: list[str]) -> int:
    args = _import_parser().parse_args(argv)
    root, settings = _settings_for_import(args)
    parts = []
    for name in args.reports:
        path = Path(name)
        parts.append(parse_report(path, label_for(root, path)))
    data = merge(parts)
    if not data.findings and not data.gap_tests:
        raise ConfigError(
            f"no findings and no gap-list tests found in {', '.join(args.reports)}: a finding "
            f"table needs `ID` and `Sev` columns, a gap-list table `Test` and `Isolates` "
            f"columns; nothing was written"
        )
    text = to_json(data)
    confirmed = sum(1 for f in data.findings if f.kind == "confirmed")
    summary = (
        f"Imported {len(data.findings)} finding(s) ({confirmed} confirmed, "
        f"{len(data.findings) - confirmed} suspected) and {len(data.gap_tests)} gap-list "
        f"test(s) from {len(data.sources)} report(s)"
    )
    if args.out == "-":
        sys.stdout.write(text)
        print(summary, file=sys.stderr)
        return EXIT_OK
    out = Path(args.out) if args.out else root / (settings.imported or DEFAULT_IMPORTED)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(f"{summary}; wrote {out}")
    return EXIT_OK


def _check_parser(prog: str) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=prog, description="the findings gate")
    add_common(p)
    p.add_argument("--no-probe", action="store_true",
                   help="do not run known-open tests (an XPASS(strict) will not be noticed)")
    p.add_argument("--format", choices=("text", "json"), default="text")
    return p


def _check(args: argparse.Namespace) -> int:
    ctx = load_context(args)
    if not has_findings_data(ctx):
        print(
            "Findings gate: off -- no [findings] table in riskrated.toml and no register row "
            "has a `finding:` key. Add `[findings] reports = [...]` to turn it on."
        )
        return EXIT_OK
    warnings = list(ctx.data.warnings)
    if ctx.settings.configured and not ctx.settings.reports:
        warnings.append(
            "[findings] has no `reports`: only register citations of findings are checked, "
            "so a finding nobody wrote a row for cannot be noticed"
        )
    analysis = _analyse(ctx, probe=not args.no_probe)
    emit_warnings([*warnings, *analysis.warnings])
    failing = analysis.failing(ctx.settings)
    if args.format == "json":
        sys.stdout.write(render.check_json(analysis, ctx.settings))
    else:
        print(render.render_check(analysis, ctx.data, ctx.settings, str(ctx.config.register_path)))
    if failing and ctx.config.assurance.stage == "report-only":
        print("stage report-only: findings reported, build not failed")
        return EXIT_OK
    return EXIT_GATE_FAILURE if failing else EXIT_OK


def check_main(argv: list[str]) -> int:
    try:
        parser = _check_parser("rr check findings")
        try:
            args = parser.parse_args(argv)
        except SystemExit as exc:
            return exc.code if isinstance(exc.code, int) else EXIT_ERROR
        return _check(args)
    except RiskratedError as exc:
        print(f"rr: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _status(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr findings status",
                                description="findings, register rows and evidence in one view")
    add_common(p)
    p.add_argument("--no-probe", action="store_true")
    args = p.parse_args(argv)
    ctx = load_context(args)
    analysis = _analyse(ctx, probe=not args.no_probe)
    print(render.render_status(analysis, ctx.data))
    return EXIT_OK


_USAGE = "usage: rr findings {import REPORT... | status | check} [options]"


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(_USAGE)
        return EXIT_OK if argv else EXIT_ERROR
    command, rest = argv[0], argv[1:]
    try:
        try:
            if command == "import":
                return _import(rest)
            if command == "status":
                return _status(rest)
            if command == "check":
                return check_main(rest)
        except SystemExit as exc:
            return exc.code if isinstance(exc.code, int) else EXIT_ERROR
        print(f"rr: error: unknown findings command {command!r}; {_USAGE}", file=sys.stderr)
        return EXIT_ERROR
    except RiskratedError as exc:
        print(f"rr: error: {exc}", file=sys.stderr)
        return EXIT_ERROR

