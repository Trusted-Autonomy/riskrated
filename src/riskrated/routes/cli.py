"""`rr routes ...` and `rr check routes`. Exit: 0 pass, 1 gaps found, 2 config or tool error.

    rr routes map     [--base-ref REF]            route file -> security rows (informational)
    rr routes baseline --reason TEXT --by NAME    accept every route file that has no security row
    rr routes accept PATH... --reason TEXT --by NAME [--low-score]
    rr check routes   [--base-ref REF]            fail on a new route file without a security row

Needs a `[routes]` table in riskrated.toml; without it these commands exit 2 and say so.
`[mode] stage = "report-only"` prints the gaps and exits 0, like the other gates.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from ..config import Config, load_config
from ..errors import ConfigError, RiskratedError
from ..pathglob import normalize
from ..provisional import load_register_noticed
from ..register import Register
from .check import evaluate, load_baseline_for, render_check, render_map
from .mapping import build_map, is_route_path
from .model import Entry, RoutesBaseline, write_baseline
from .settings import RoutesSettings

EXIT_OK = 0
EXIT_GAPS = 1
EXIT_ERROR = 2
DEFAULT_CONFIG = "riskrated.toml"


def _common() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--config", default=DEFAULT_CONFIG, help="path to riskrated.toml")
    p.add_argument("--root", default=None, help="project root (default: the config's directory)")
    return p


def _scoped() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False, parents=[_common()])
    p.add_argument(
        "--base-ref", default=None, metavar="REF",
        help="only route files added since this git ref (branch, tag or commit); default: every "
             "route file not in the accepted list",
    )
    return p


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rr routes",
        description="Route-to-risk map: which route files are covered by a security risk row.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("map", parents=[_scoped()], help="route file -> security rows table")
    base = sub.add_parser("baseline", parents=[_common()],
                          help="accept every route file that has no security row today")
    base.add_argument("--reason", required=True, help="why existing unmapped routes are accepted")
    base.add_argument("--by", required=True, help="who accepts them")
    accept = sub.add_parser("accept", parents=[_common()],
                            help="record a decision for named route files")
    accept.add_argument("paths", nargs="+", metavar="PATH", help="route file(s), project-relative")
    accept.add_argument("--reason", required=True)
    accept.add_argument("--by", required=True)
    accept.add_argument("--low-score", action="store_true",
                        help="record that a security row below the gate is intended for this file "
                             "(default: record that the file needs no security row)")
    return parser


def _check_parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser(
        prog="rr check routes", parents=[_scoped()],
        description="Gate: every new route file has a security row at or above the gate (or a "
                    "recorded acceptance); no row cites a route file that no longer exists.",
    )


def _config(args: argparse.Namespace) -> tuple[Config, RoutesSettings]:
    config = load_config(Path(args.config), Path(args.root) if args.root else None)
    if config.routes is None:
        raise ConfigError(
            f"{args.config}: no [routes] table, so the route-to-risk gate is off. Add [routes] "
            f"with `globs` and a security-row definition; see docs/how-it-maps-routes.md"
        )
    return config, config.routes


def _register(config: Config) -> Register:
    return load_register_noticed(config.resolve(config.register_path), config.register_format)


def _shown(config: Config, path: Path) -> str:
    try:
        return path.relative_to(config.root).as_posix()
    except ValueError:
        return str(path)


def _today() -> str:
    return datetime.now(UTC).date().isoformat()


def _map(args: argparse.Namespace) -> int:
    config, settings = _config(args)
    result = evaluate(config, settings, _register(config), args.base_ref)
    print(render_map(result, config))
    return EXIT_OK


def _check(args: argparse.Namespace) -> int:
    config, settings = _config(args)
    result = evaluate(config, settings, _register(config), args.base_ref)
    print(render_check(result))
    if not result.passed and config.assurance.stage == "report-only":
        print("stage report-only: findings reported, build not failed")
        return EXIT_OK
    return EXIT_OK if result.passed else EXIT_GAPS


def _baseline(args: argparse.Namespace) -> int:
    config, settings = _config(args)
    register = _register(config)
    route_map = build_map(config, settings, register)
    current = load_baseline_for(config, settings) if config.resolve(settings.baseline).is_file() \
        else RoutesBaseline()
    have = current.accepted_paths()
    today = _today()
    unmapped = [
        p for p in route_map.files if not route_map.security_rows(p) and p not in have
    ]
    accepted = (*current.accepted, *(Entry(p, args.reason, args.by, today) for p in unmapped))
    target = config.resolve(settings.baseline)
    write_baseline(target, RoutesBaseline(accepted, current.low_score_reasons))
    print(
        f"Accepted {len(unmapped)} route file(s) with no security row into "
        f"{_shown(config, target)} "
        f"({len(have)} were already accepted): reason {args.reason!r}, by {args.by}"
    )
    for path in unmapped:
        print(f"  {path}")
    return EXIT_OK


def _accept(args: argparse.Namespace) -> int:
    config, settings = _config(args)
    _register(config)  # a broken register is an error here too, not after the write
    target = config.resolve(settings.baseline)
    current = load_baseline_for(config, settings) if target.is_file() else RoutesBaseline()
    paths = [normalize(p) for p in args.paths]
    for path in paths:
        if not is_route_path(path, settings):
            raise ConfigError(
                f"{path!r} is not a route file: it does not match [routes].globs "
                f"({', '.join(settings.globs)}) or is excluded"
            )
        if not (config.root / path).is_file():
            raise ConfigError(f"{path!r} does not exist under {config.root}; check the path")
    today = _today()
    new = [Entry(p, args.reason, args.by, today) for p in dict.fromkeys(paths)]
    names = {e.path for e in new}
    if args.low_score:
        keep = tuple(e for e in current.low_score_reasons if e.path not in names)
        updated = RoutesBaseline(current.accepted, (*keep, *new))
        kind = "low-score reason"
    else:
        keep = tuple(e for e in current.accepted if e.path not in names)
        updated = RoutesBaseline((*keep, *new), current.low_score_reasons)
        kind = "acceptance (no security row needed)"
    write_baseline(target, updated)
    print(
        f"Recorded {len(new)} file(s) as {kind} in {_shown(config, target)}: "
        f"reason {args.reason!r}, "
        f"by {args.by}"
    )
    for path in sorted(names):
        print(f"  {path}")
    return EXIT_OK


_COMMANDS = {"map": _map, "baseline": _baseline, "accept": _accept}


def _run(args: argparse.Namespace, handler: object) -> int:
    assert callable(handler)
    try:
        return int(handler(args))
    except RiskratedError as exc:
        print(f"rr routes: error: {exc}", file=sys.stderr)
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
