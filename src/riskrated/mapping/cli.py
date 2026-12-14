"""`rr map ...`: discover which tests exercise which register rows and decisions.

Exit codes: 0 report written, nothing failed closed; 1 a fail-closed finding (parse or collection
failure, failed dynamic run, stale decision lock, or with --fail-on-suspect a dead/suspect
citation); 2 configuration or tool error.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from riskrated.errors import RiskratedError
from riskrated.mapping.pipeline import MapSettings, run_mapping
from riskrated.mapping.report import dumps, render_markdown, summary_lines
from riskrated.mapping.suggest import build_patch, select_suggestions

EXIT_OK = 0
EXIT_FINDING = 1
EXIT_ERROR = 2

JSON_NAME = "test-mapping.json"
MD_NAME = "test-mapping.md"
PATCH_NAME = "test-mapping-suggestions.patch"


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr map",
        description="Discover which tests exercise which risk rows/decisions (static, optionally "
        "dynamic). Arguments after `--` go to pytest.",
    )
    p.add_argument("--config", default="riskrated.toml", help="path to riskrated.toml")
    p.add_argument("--root", help="project root (default: the config file's directory)")
    p.add_argument(
        "--source-root",
        action="append",
        default=None,
        help="import root of the code under test, relative to the root (repeatable; "
        "default: derived from the register's implementation[] paths)",
    )
    p.add_argument("--lock", help="riskrated.decisions lock; maps tests to decisions too")
    p.add_argument(
        "--lock-root",
        default=".",
        help="directory the lock's decision paths are relative to (default: .)",
    )
    p.add_argument("--python", help="interpreter that runs the tests (replaces `python`)")
    p.add_argument(
        "--pythonpath",
        action="append",
        default=None,
        help="sandbox-relative PYTHONPATH entry (repeatable)",
    )
    p.add_argument(
        "--dynamic",
        action="store_true",
        help="also run the suite once with per-test coverage contexts (executes the "
        "target's tests in a temporary copy)",
    )
    p.add_argument("--timeout", type=int, default=3600, help="per pytest run, seconds")
    p.add_argument(
        "--min-strength",
        default="medium",
        choices=["strong", "medium", "weak"],
        help="weakest static link that counts as 'discovered' (default: medium)",
    )
    p.add_argument(
        "--min-lines",
        type=int,
        default=1,
        help="executed implementation lines needed for a dynamic link (default: 1)",
    )
    p.add_argument(
        "--suggest",
        action="store_true",
        help="also write a patch proposing covering_tests additions; never edits the "
        "register and never counts as evidence",
    )
    p.add_argument("--suggest-max", type=int, default=8, help="proposals per row (default: 8)")
    p.add_argument(
        "--list-cap",
        type=int,
        default=50,
        help="cap the per-row and per-decision test lists in the JSON (totals are always written; "
        "per-test records are never capped; 0 = no cap; default: 50)",
    )
    p.add_argument(
        "--fail-on-suspect", action="store_true", help="exit 1 if any citation is dead or suspect"
    )
    p.add_argument("--keep-sandbox", action="store_true")
    p.add_argument("--out-dir", help="output directory (default: the config's out_dir)")
    p.add_argument("--quiet", action="store_true", help="do not print the summary")
    return p


def main(argv: list[str]) -> int:
    pytest_args: list[str] = []
    if "--" in argv:
        split = argv.index("--")
        argv, pytest_args = argv[:split], argv[split + 1 :]
    try:
        ns = _parser().parse_args(argv)
    except SystemExit as exc:  # argparse: 0 for --help, 2 for usage errors
        return exc.code if isinstance(exc.code, int) else EXIT_ERROR
    settings = MapSettings(
        config_path=Path(ns.config).resolve(),
        root=Path(ns.root).resolve() if ns.root else None,
        source_roots=tuple(ns.source_root or ()),
        lock=Path(ns.lock).resolve() if ns.lock else None,
        lock_root=ns.lock_root,
        python=ns.python,
        pythonpath=tuple(ns.pythonpath or ()),
        dynamic=ns.dynamic,
        timeout=ns.timeout,
        min_strength=ns.min_strength,
        min_lines=ns.min_lines,
        suggest=ns.suggest,
        suggest_max=ns.suggest_max,
        list_cap=ns.list_cap,
        keep_sandbox=ns.keep_sandbox,
        pytest_args=tuple(pytest_args),
    )
    try:
        mapped = run_mapping(settings)
        doc = mapped.result.doc
        notes: list[str] = []
        patch = ""
        if ns.suggest:
            suggestions = select_suggestions(
                mapped.result.proposals, mapped.cases, mapped.config.layers, ns.suggest_max
            )
            patch, notes = build_patch(
                mapped.config.resolve(mapped.config.register_path),
                mapped.config.register_path,
                suggestions,
            )
            doc["proposals"] = [
                {
                    "row": s.row_id,
                    "entry": s.entry,
                    "layer": s.layer,
                    "status": "proposed",
                    "evidence": list(s.evidence),
                }
                for s in suggestions
            ]
            doc["proposal_notes"] = notes
            doc["summary"]["proposals"] = len(suggestions)
        out_dir = (
            Path(ns.out_dir).resolve()
            if ns.out_dir
            else mapped.config.resolve(mapped.config.out_dir)
        )
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / JSON_NAME).write_text(dumps(doc), encoding="utf-8")
        (out_dir / MD_NAME).write_text(render_markdown(doc), encoding="utf-8")
        if ns.suggest:
            (out_dir / PATCH_NAME).write_text(patch, encoding="utf-8")
    except RiskratedError as exc:
        print(f"rr map: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if not ns.quiet:
        for line in summary_lines(doc):
            print(line)
        for note in notes:
            print(f"note: {note}")
        print(f"json:   {out_dir / JSON_NAME}")
        print(f"report: {out_dir / MD_NAME}")
        if ns.suggest:
            print(f"patch:  {out_dir / PATCH_NAME}  (proposed; not applied, not evidence)")
    failed = mapped.result.failed
    if ns.fail_on_suspect and (doc["suspect_citations"] or doc["dead_citations"]):
        failed = True
    return EXIT_FINDING if failed else EXIT_OK
