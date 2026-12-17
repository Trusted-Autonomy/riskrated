"""`rr check standard` and `rr standard list|show`. Exit: 0 pass, 1 ledger problem, 2 tool error."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from riskrated.errors import RiskratedError

from .check import check_standard, coverage_statement, load_passages
from .loader import parse_pack_dir
from .registry import known_pack_ids, resolve_pack_dir

EXIT_OK = 0
EXIT_FINDING = 1
EXIT_ERROR = 2


def _check_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr check standard",
        description=(
            "Validate a standard pack and its clause ledger: every clause has exactly one "
            "disposition (compiled, judgment, out_of_scope) and nothing is silently dropped."
        ),
    )
    p.add_argument("standard", help="shipped pack id (e.g. nist-ssdf) or a pack directory")
    p.add_argument(
        "--passages",
        type=Path,
        help="JSON {clause id: licensed/source text} held outside the repo; verifies source_sha256",
    )
    p.add_argument(
        "--require-approved",
        action="store_true",
        help="also fail while any mapping, id or approver is still UNVERIFIED/PENDING",
    )
    return p


def check_main(argv: Sequence[str]) -> int:
    args = _check_parser().parse_args(list(argv))
    try:
        directory = resolve_pack_dir(args.standard)
        passages = load_passages(args.passages) if args.passages else None
        verdict = check_standard(
            directory, passages=passages, require_approved=args.require_approved
        )
    except RiskratedError as exc:
        print(f"rr check standard: {exc}", file=sys.stderr)
        return EXIT_ERROR
    for line in coverage_statement(verdict.pack):
        print(line)
    if passages is not None:
        print(f"  source passages supplied: {len(passages)}; fingerprints checked vs the ledger")
    for warning in verdict.warnings:
        print(f"  warning: {warning}")
    if verdict.passed:
        print("rr check standard: PASS (every clause has exactly one disposition)")
        return EXIT_OK
    print(f"rr check standard: FAIL ({len(verdict.problems)} problem(s))")
    for problem in verdict.problems:
        print(f"  - {problem}")
    return EXIT_FINDING


def standard_main(argv: Sequence[str]) -> int:
    p = argparse.ArgumentParser(prog="rr standard", description="List or show standard packs.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list the shipped and installed packs")
    show = sub.add_parser("show", help="print a pack's coverage statement and clause ledger")
    show.add_argument("standard")
    args = p.parse_args(list(argv))
    try:
        if args.cmd == "list":
            for pack_id in known_pack_ids():
                pack, problems = parse_pack_dir(resolve_pack_dir(pack_id))
                note = "" if not problems else f"  ({len(problems)} ledger problem(s))"
                print(f"{pack.id}  {pack.version}  {pack.status}  {pack.short_title}{note}")
            return EXIT_OK
        pack, problems = parse_pack_dir(resolve_pack_dir(args.standard))
    except RiskratedError as exc:
        print(f"rr standard: {exc}", file=sys.stderr)
        return EXIT_ERROR
    for line in coverage_statement(pack):
        print(line)
    for clause in pack.clauses:
        detail = ""
        if clause.mappings:
            detail = " -> " + ", ".join(m.collector for m in clause.mappings)
        print(f"  {clause.id:8} {clause.disposition or 'NONE':13} {clause.title}{detail}")
    if problems:
        print(f"{len(problems)} ledger problem(s); run `rr check standard {args.standard}`")
        return EXIT_FINDING
    return EXIT_OK
