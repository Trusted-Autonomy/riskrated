"""`rr privacy regimes [--file PATH]...` and `rr privacy regimes show ID [--file PATH]...`.

Lists the built-in regime profiles (plus any project profile given with --file) or shows one:
concepts, clause refs, parameters, status and non-claims. Exit 0 ok, 2 unknown id or bad profile.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from ..errors import RiskratedError
from .regimes import Regime, builtin_regimes, load_regime_file

EXIT_OK = 0
EXIT_ERROR = 2


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr privacy regimes",
        description="List the privacy regime profiles, or `show ID` for one.",
    )
    p.add_argument("command", nargs="*", help="`show ID` to show one profile (default: list)")
    p.add_argument(
        "--file", action="append", default=[], metavar="PATH",
        help="also load a project-supplied regime profile (repeatable)",
    )
    return p


def _params(regime: Regime) -> list[str]:
    lines: list[str] = []
    for c in regime.concepts:
        if c.categories:
            lines.append(f"    {c.id}.categories: {', '.join(c.categories)}")
        if c.required_for:
            lines.append(f"    {c.id}.required_for: {', '.join(c.required_for)}")
        if c.rights:
            lines.append(f"    {c.id}.rights: {', '.join(c.rights)}")
        if c.hours is not None:
            lines.append(f"    {c.id}.hours: {c.hours}")
    return lines


def _show(regime: Regime) -> None:
    print(f"regime {regime.id}: {regime.title}")
    print(f"  jurisdiction: {regime.jurisdiction}")
    print(f"  status: {regime.status}")
    print(f"  source: {regime.source}")
    print(f"  standards pack: {regime.standard_pack or 'none'}")
    print("  concepts:")
    for c in regime.concepts:
        print(f"    {c.id}: {', '.join(c.refs)}")
        print(f"      {c.paraphrase}")
    params = _params(regime)
    if params:
        print("  parameters:")
        print("\n".join(params))
    print("  non-claims:")
    for claim in regime.non_claims:
        print(f"    - {claim}")


def main(argv: Sequence[str]) -> int:
    try:
        args = _parser().parse_args(list(argv))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_ERROR
    try:
        regimes = builtin_regimes()
        for name in args.file:
            regime = load_regime_file(Path(name))
            if regime.id in regimes:
                print(f"rr privacy regimes: {name}: id {regime.id!r} is already taken",
                      file=sys.stderr)
                return EXIT_ERROR
            regimes[regime.id] = regime
    except RiskratedError as exc:
        print(f"rr privacy regimes: {exc}", file=sys.stderr)
        return EXIT_ERROR
    command = args.command
    if not command:
        for regime_id in sorted(regimes):
            r = regimes[regime_id]
            print(f"{r.id}  {r.status}  {len(r.concepts)} concepts  {r.title}")
        return EXIT_OK
    if command[0] == "show" and len(command) == 2:
        chosen = regimes.get(command[1])
        if chosen is None:
            print(f"rr privacy regimes: unknown regime {command[1]!r} "
                  f"(known: {', '.join(sorted(regimes))})", file=sys.stderr)
            return EXIT_ERROR
        _show(chosen)
        return EXIT_OK
    print("rr privacy regimes: usage: regimes [--file PATH] | regimes show ID [--file PATH]",
          file=sys.stderr)
    return EXIT_ERROR
