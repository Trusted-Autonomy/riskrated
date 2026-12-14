"""`rr pattern list | show | apply`: pattern packs that scaffold tests for a recurring security
pattern. Exit codes: 0 done / up to date, 1 `apply --check` found the directory stale or
modified, 2 tool or input error (bad spec, bad pack, refused overwrite).

A scaffold is never evidence: everything `apply` writes is marked unwired until a person connects
it to the project, and no gate reads it.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path, PurePosixPath

from riskrated.errors import RiskratedError

from .apply import (
    apply_files,
    build_files,
    check_dir,
    is_unwired,
    load_spec,
)
from .loader import PatternPack
from .registry import Registry, config_pack_dirs
from .schema import Field

EXIT_OK = 0
EXIT_FINDING = 1
EXIT_ERROR = 2
DEFAULT_CONFIG = "riskrated.toml"


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr pattern",
        description="Pattern packs: versioned generators of test scaffolds for one recurring "
        "security pattern. A scaffold is a starting aid, never evidence.",
    )
    p.add_argument(
        "--pack-dir", action="append", type=Path, default=[], metavar="DIR",
        help="a directory holding one pattern pack (pack.yaml + templates); repeatable",
    )  # fmt: skip
    p.add_argument(
        "--config", type=Path,
        help=f"riskrated.toml whose [patterns] pack_dirs adds packs (default {DEFAULT_CONFIG} "
        f"if present)",
    )  # fmt: skip
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list the available pattern packs")
    show = sub.add_parser(
        "show", help="describe a pack: spec fields, outputs, what it does not prove"
    )
    show.add_argument("pack")
    show.add_argument("--example", action="store_true", help="print the starter spec only")
    apply_p = sub.add_parser("apply", help="generate the pack's files from a spec")
    apply_p.add_argument("pack")
    apply_p.add_argument("--spec", type=Path, required=True, help="the spec file (YAML)")
    apply_p.add_argument("--out", type=Path, required=True, help="directory to write into")
    apply_p.add_argument(
        "--check", action="store_true",
        help="write nothing; verify the directory is what apply would write now "
        "(pack version, spec hash, untouched)",
    )  # fmt: skip
    apply_p.add_argument(
        "--require-wired",
        action="store_true",
        help="with --check, also fail while the fixture stub is still unwired",
    )
    return p


def _registry(args: argparse.Namespace) -> Registry:
    config = args.config if args.config is not None else Path(DEFAULT_CONFIG)
    dirs = [*config_pack_dirs(config, required=args.config is not None), *args.pack_dir]
    return Registry(dirs)


def out_label(out: Path) -> str:
    """How the output directory is named inside the proposals file: as typed if relative."""
    if out.is_absolute():
        return out.name
    label = str(PurePosixPath(out.as_posix()))
    return label[2:] if label.startswith("./") else label


def _describe_fields(fields: Sequence[Field], indent: int = 2) -> list[str]:
    lines: list[str] = []
    pad = " " * indent
    for f in fields:
        bits = [f.type]
        if f.required:
            bits.append("required")
        elif f.has_default:
            bits.append(f"default {f.default!r}")
        if f.choices:
            bits.append("one of " + "/".join(map(str, f.choices)))
        note = f": {f.description}" if f.description else ""
        lines.append(f"{pad}{f.name} ({', '.join(bits)}){note}")
        if f.type == "object":
            lines += _describe_fields(f.fields, indent + 4)
        elif f.items is not None and f.items.type == "object":
            lines += _describe_fields(f.items.fields, indent + 4)
    return lines


def _show(pack: PatternPack) -> None:
    print(f"{pack.id} {pack.version}  ({pack.status})")
    print(pack.title)
    print()
    print(pack.summary.strip())
    if pack.standards:
        print()
        print("Relates to (a pointer, not a claim): " + "; ".join(pack.standards))
    print()
    print("Spec fields (rr-pattern-spec, schema_version 1):")
    print("\n".join(_describe_fields(pack.fields)))
    print()
    print("Files `rr pattern apply` writes into --out:")
    for o in pack.outputs:
        what = (
            "generated (rewritten only while untouched)"
            if o.role == "generated"
            else "stub, written once; you wire it, it is never overwritten"
        )
        print(f"  {o.path}: {what}")
    print()
    print("What this pack does NOT prove:")
    for claim in pack.non_claims:
        print(f"  - {claim}")
    print()
    print(f"Starter spec: `rr pattern show {pack.id} --example > spec.yaml`")


def main(argv: Sequence[str]) -> int:
    args = _parser().parse_args(list(argv))
    try:
        registry = _registry(args)
        if args.cmd == "list":
            for pack_id in registry.ids():
                pack = registry.load(pack_id)
                print(f"{pack.id}  {pack.version}  {pack.status}  {pack.title}")
            return EXIT_OK
        pack = registry.load(args.pack)
        if args.cmd == "show":
            if args.example:
                sys.stdout.write(pack.templates[pack.spec_example])
            else:
                _show(pack)
            return EXIT_OK
        return _apply(args, pack)
    except RiskratedError as exc:
        print(f"rr pattern: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _apply(args: argparse.Namespace, pack: PatternPack) -> int:
    spec = load_spec(pack, args.spec)
    files = build_files(pack, spec, out_label=out_label(args.out))
    if args.check:
        result = check_dir(pack, spec, files, args.out)
        print(f"rr pattern apply --check: {pack.id} {pack.version}, spec {spec.sha256[:12]}")
        for note in result.notes:
            print(f"  note: {note}")
        if result.passed(require_wired=args.require_wired):
            print(f"rr pattern apply --check: UP TO DATE ({args.out})")
            return EXIT_OK
        problems = list(result.problems)
        if args.require_wired and result.unwired:
            problems.append("the fixture stub is still unwired (--require-wired)")
        print(f"rr pattern apply --check: STALE ({len(problems)} problem(s))")
        for problem in problems:
            print(f"  - {problem}")
        return EXIT_FINDING
    result_files = apply_files(pack, files, args.out)
    print(f"rr pattern apply: {pack.id} {pack.version}, spec {spec.sha256[:12]} -> {args.out}")
    for label, names in (
        ("written", result_files.written), ("updated", result_files.updated),
        ("unchanged", result_files.unchanged), ("kept (yours, not overwritten)", result_files.kept),
    ):  # fmt: skip
        for name in names:
            print(f"  {label}: {name}")
    stub = next((o.path for o in pack.outputs if o.role == "stub"), None)
    if stub is not None and is_unwired((args.out / stub).read_text(encoding="utf-8")):
        print(
            f"  SCAFFOLD: {stub} is an unwired stub. The generated tests ERROR until you wire its "
            f"fixtures, and they carry the riskrated_scaffold marker. This is not evidence."
        )
    print("  the register was not touched: review the proposals file, then edit the register")
    return EXIT_OK
