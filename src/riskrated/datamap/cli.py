"""`rr check data-map [--as-of YYYY-MM-DD]`.

Runs the declaration checks and the Python egress scan against the data map named by `[data].map`.
Exit codes as the other gates: 0 pass, 1 findings, 2 configuration or input error. Like
`rr check vv` it is not part of `rr check all`; add it to CI as its own step.
`[mode] stage = "report-only"` prints the findings and exits 0, as for the other gates.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from datetime import UTC, date, datetime
from pathlib import Path

from ..config import load_config
from ..errors import ConfigError, RiskratedError
from ..provisional import load_register_noticed
from .check import check_data_map
from .egress import scan_egress
from .model import load_data_map

EXIT_OK = 0
EXIT_FINDING = 1
EXIT_ERROR = 2

LIMITS = (
    "Limits: declared facts only; static scan of Python source only; known and registered AI "
    "signatures only (no completeness claim); runtime data flows and the truth of the "
    "declaration are not examined. Not a compliance determination."
)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr check data-map",
        description="Check the data classification map, the AI-vendor register and Python egress.",
    )
    p.add_argument("--config", default="riskrated.toml", help="path to riskrated.toml")
    p.add_argument("--root", default=None, help="project root (default: the config's directory)")
    p.add_argument(
        "--as-of", default=None,
        help="date vendor approvals are aged against, YYYY-MM-DD (default: today, UTC)",
    )
    return p


def _as_of(value: str | None) -> date:
    if value is None:
        return datetime.now(UTC).date()
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ConfigError(f"--as-of must be YYYY-MM-DD, got {value!r}") from exc


def main(argv: Sequence[str]) -> int:
    try:
        args = _parser().parse_args(list(argv))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_ERROR
    try:
        config = load_config(Path(args.config), Path(args.root) if args.root else None)
        if config.data is None:
            raise ConfigError("riskrated.toml has no [data] table; `rr check data-map` needs one")
        data_map = load_data_map(config.resolve(config.data.map_path))
        register = load_register_noticed(
            config.resolve(config.register_path), config.register_format
        )
        as_of = _as_of(args.as_of)
        declared = check_data_map(
            data_map, register.rows, config.data, config.min_score, as_of, config.root
        )
        egress = scan_egress(config.root, data_map)
    except RiskratedError as exc:
        print(f"rr check data-map: {exc}", file=sys.stderr)
        return EXIT_ERROR

    named = sum(1 for row in register.rows if row.data_systems)
    print(f"rr check data-map: {config.project_name} (as of {as_of})")
    print(f"  data map {data_map.path.name} sha256 {data_map.sha256[:12]}; "
          f"classes {' < '.join(data_map.classes)}")
    print(f"  {len(data_map.systems)} system(s), {len(data_map.vendors)} vendor(s), "
          f"{len(data_map.flows)} declared flow(s); {named} register row(s) name a data system")
    if declared.privacy_summary is not None:
        print(f"  {declared.privacy_summary}")
    print(f"  egress scan (Python, static): {egress.files_scanned} file(s) read, "
          f"{egress.files_excluded} excluded by exclude_paths "
          f"{list(data_map.exclude_paths) if data_map.exclude_paths else ''}, "
          f"{egress.uses} use(s) of AI processor signatures")
    problems = (*declared.problems, *egress.problems)
    for problem in problems:
        print(f"  FAIL: {problem}")
    for warning in egress.warnings:
        print(f"  warning: {warning}")
    for note in (*declared.notes, *egress.notes):
        print(f"  note: {note}")
    print(f"  {LIMITS}")
    if not problems:
        print("rr check data-map: PASS")
        return EXIT_OK
    print(f"rr check data-map: FAIL ({len(problems)} problem(s))")
    if config.assurance.stage == "report-only":
        print("stage report-only: findings reported, build not failed")
        return EXIT_OK
    return EXIT_FINDING
