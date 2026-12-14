"""`rr gaps`: the current gaps as a T-SEC style gap list.

    rr gaps [--format t-sec|markdown|json] [--out FILE] [--no-probe] [--strict]
            [--config F] [--root DIR]

All gap types of `rr check findings`, plus register rows below the coverage threshold when a
run record exists. `rr findings import` reads the t-sec format back. Exit 0 whatever the gaps
(this lists them; `rr check findings` gates); `--strict` exits 1 when any gap is listed.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ..errors import RiskratedError
from . import gaplist
from . import verifications as vf
from .analysis import analyse
from .context import (
    EXIT_ERROR,
    EXIT_GATE_FAILURE,
    EXIT_OK,
    add_common,
    emit_warnings,
    load_context,
)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="rr gaps", description="List the current gaps.")
    p.add_argument("--format", choices=gaplist.FORMATS, default="t-sec")
    p.add_argument("--out", default=None, help="write here instead of stdout ('-' = stdout)")
    p.add_argument("--no-probe", action="store_true",
                   help="do not run known-open tests (an XPASS(strict) will not be noticed)")
    p.add_argument("--strict", action="store_true", help="exit 1 when any gap is listed")
    add_common(p)
    return p


def main(argv: list[str]) -> int:
    try:
        try:
            args = _parser().parse_args(argv)
        except SystemExit as exc:
            return exc.code if isinstance(exc.code, int) else EXIT_ERROR
        ctx = load_context(args)
        records = vf.load(ctx.config.resolve(ctx.settings.verifications))
        analysis = analyse(
            ctx.config, ctx.register, ctx.settings, ctx.data, records,
            probe=ctx.settings.probe and not args.no_probe,
        )
        emit_warnings([*ctx.data.warnings, *analysis.warnings])
        record_path = ctx.config.resolve(ctx.config.record_path)
        include_uncovered = record_path.is_file()
        gl = gaplist.build(
            ctx.config, ctx.register, analysis, ctx.data, include_uncovered=include_uncovered
        )
        text = gaplist.render(gl, args.format)
        if args.out and args.out != "-":
            target = Path(args.out)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
            print(
                f"Wrote {target}: {len(gl.gaps)} gap(s), {len(gl.tests)} test(s) to write, "
                f"{len(gl.uncovered)} uncovered row(s)"
                + ("" if include_uncovered else " (no run record: uncovered rows not listed)")
            )
        else:
            sys.stdout.write(text)
        return EXIT_GATE_FAILURE if args.strict and (gl.gaps or gl.uncovered) else EXIT_OK
    except RiskratedError as exc:
        print(f"rr: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
