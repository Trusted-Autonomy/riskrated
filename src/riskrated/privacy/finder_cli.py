"""`rr privacy candidates`: list code that looks like personal data, for a person to classify.

    rr privacy candidates [--root DIR] [--config riskrated.toml] [--include GLOB]...
                          [--exclude GLOB]... [--names FILE]... [--by-system]
                          [--format text|json|md] [--output FILE]

A listing, not a gate: exit 0 after any successful scan (however many candidates), 2 for an input
error (bad root, glob, name table, config or data map). The limits are always printed, and the
output never says that no personal data was found: with zero candidates it says zero were listed
under the name rules. `--by-system` groups candidates by the data-map system whose `paths` match
the file (`[data].map` in the config); files that match no system are listed as `unmapped`.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from itertools import groupby
from pathlib import Path
from typing import Any

from ..config import Config, load_config
from ..datamap.egress import glob_regex
from ..datamap.model import load_data_map
from ..errors import ConfigError, RiskratedError
from .finder import CATEGORIES, Candidate, CandidateReport, find_candidates, load_name_table

EXIT_OK = 0
EXIT_ERROR = 2

SCHEMA = "rr-privacy-candidates-report"


@dataclass(frozen=True)
class Section:
    kind: str  # all (no grouping) | system | unmapped | excluded
    system: str
    candidates: tuple[Candidate, ...]

    @property
    def heading(self) -> str:
        label = {
            "system": f"system {self.system}",
            "unmapped": "unmapped (files matching no data-map system)",
            "excluded": "excluded by the data map's exclude_paths",
        }[self.kind]
        return f"{label} ({len(self.candidates)} listed)"


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr privacy candidates",
        description="List code that looks like personal data (names only), for a person to "
        "classify. A listing, not a gate.",
    )
    p.add_argument("--root", default=None, help="directory to scan (default: current directory)")
    p.add_argument("--config", default="riskrated.toml", help="riskrated.toml (for --by-system)")
    p.add_argument(
        "--include", action="append", default=[], metavar="GLOB",
        help="scan only files matching this root-relative glob (repeatable; default: all)",
    )
    p.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB",
        help="do not scan files matching this root-relative glob (repeatable)",
    )
    p.add_argument(
        "--names", action="append", default=[], metavar="FILE",
        help="a name table file (same shape as candidates.yaml) added to the shipped one",
    )
    p.add_argument(
        "--by-system", action="store_true",
        help="group by the data-map system whose paths match each file (needs the config and "
        "its [data] map; the scan root defaults to the config's directory)",
    )
    p.add_argument("--format", choices=("text", "json", "md"), default="text")
    p.add_argument("--output", default=None, metavar="FILE", help="write the report here")
    return p


def _system_sections(candidates: Sequence[Candidate], config: Config) -> list[Section]:
    if config.data is None:
        raise ConfigError("--by-system needs a [data] table in riskrated.toml")
    data_map = load_data_map(config.resolve(config.data.map_path))
    owners = [(s.id, [glob_regex(p) for p in s.paths]) for s in data_map.systems]
    excludes = [glob_regex(p) for p in data_map.exclude_paths]
    by_system: dict[str, list[Candidate]] = {system_id: [] for system_id, _ in owners}
    unmapped: list[Candidate] = []
    excluded: list[Candidate] = []
    for c in candidates:
        if any(rx.match(c.path) for rx in excludes):
            excluded.append(c)
            continue
        owned = [sid for sid, rxs in owners if any(rx.match(c.path) for rx in rxs)]
        for sid in owned:
            by_system[sid].append(c)
        if not owned:
            unmapped.append(c)
    out = [Section("system", sid, tuple(by_system[sid])) for sid, _ in owners]
    out.append(Section("unmapped", "", tuple(unmapped)))
    if excluded:
        out.append(Section("excluded", "", tuple(excluded)))
    return out


def _plural(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def _count_line(report: CandidateReport) -> str:
    n = len(report.candidates)
    scanned = f"{_plural(report.files_scanned, 'file')} scanned, {report.files_skipped} skipped"
    if n == 0:
        return (
            f"0 candidates were listed under these name rules ({scanned}). That does not mean "
            "the code holds no personal data."
        )
    return (
        f"{_plural(n, 'candidate')} listed under the name rules ({scanned}); "
        "a person classifies each."
    )


def _by_category(candidates: Sequence[Candidate]) -> list[tuple[str, list[Candidate]]]:
    order = {c: i for i, c in enumerate(CATEGORIES)}
    ranked = sorted(candidates, key=lambda c: (order[c.category], c.path, c.line, c.name, c.kind))
    return [(cat, list(group)) for cat, group in groupby(ranked, key=lambda c: c.category)]


def _by_file(candidates: Sequence[Candidate]) -> list[tuple[str, list[Candidate]]]:
    return [(path, list(group)) for path, group in groupby(candidates, key=lambda c: c.path)]


def _text(report: CandidateReport, sections: Sequence[Section], root: Path) -> str:
    lines = [f"rr privacy candidates: {root}", f"  {_count_line(report)}"]
    for section in sections:
        if section.kind != "all":
            lines += ["", f"== {section.heading}"]
        for category, in_category in _by_category(section.candidates):
            lines += ["", f"{category} ({len(in_category)})"]
            for path, in_file in _by_file(in_category):
                lines.append(f"  {path}")
                lines += [
                    f"    {c.line:>5}  {c.name}  [{c.kind}]  {c.context}" for c in in_file
                ]
    lines += ["", "Limits:", *(f"  - {item}" for item in report.limits)]
    return "\n".join(lines) + "\n"


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("`", "'")


def _markdown(report: CandidateReport, sections: Sequence[Section]) -> str:
    lines = ["# Personal-data candidates", "", _count_line(report)]
    for section in sections:
        level = "##"
        if section.kind != "all":
            lines += ["", f"## {section.heading}"]
            level = "###"
        for category, in_category in _by_category(section.candidates):
            lines += ["", f"{level} {category} ({len(in_category)})"]
            for path, in_file in _by_file(in_category):
                lines += [
                    "", f"`{path}`", "", "| line | name | kind | context |", "|---|---|---|---|",
                ]
                lines += [
                    f"| {c.line} | `{_cell(c.name)}` | {c.kind} | `{_cell(c.context)}` |"
                    for c in in_file
                ]
    lines += ["", "## Limits", "", *(f"- {item}" for item in report.limits)]
    return "\n".join(lines) + "\n"


def _record(c: Candidate) -> dict[str, Any]:
    return {
        "path": c.path, "line": c.line, "name": c.name, "kind": c.kind,
        "category": c.category, "context": c.context,
    }


def _json(report: CandidateReport, sections: Sequence[Section]) -> str:
    doc: dict[str, Any] = {
        "schema": SCHEMA,
        "schema_version": 1,
        "files_scanned": report.files_scanned,
        "files_skipped": report.files_skipped,
        "candidate_count": len(report.candidates),
        "summary": _count_line(report),
        "candidates": [_record(c) for c in report.candidates],
        "limits": list(report.limits),
    }
    grouped = [s for s in sections if s.kind != "all"]
    if grouped:
        doc["by_system"] = {
            "systems": [
                {"system": s.system, "candidates": [_record(c) for c in s.candidates]}
                for s in grouped if s.kind == "system"
            ],
            "unmapped": [_record(c) for s in grouped if s.kind == "unmapped" for c in s.candidates],
            "excluded_by_data_map": [
                _record(c) for s in grouped if s.kind == "excluded" for c in s.candidates
            ],
        }
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def main(argv: Sequence[str]) -> int:
    try:
        args = _parser().parse_args(list(argv))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_ERROR
    try:
        table = load_name_table([Path(p) for p in args.names])
        config = None
        if args.by_system:
            config = load_config(Path(args.config), Path(args.root) if args.root else None)
        root = Path(args.root) if args.root else (config.root if config else Path("."))
        report = find_candidates(
            root, include=args.include, exclude=args.exclude, name_table=table
        )
        sections = [Section("all", "", report.candidates)]
        if config is not None:
            sections = _system_sections(report.candidates, config)
        if args.format == "json":
            body = _json(report, sections)
        elif args.format == "md":
            body = _markdown(report, sections)
        else:
            body = _text(report, sections, root)
    except RiskratedError as exc:
        print(f"rr privacy candidates: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.output:
        try:
            Path(args.output).write_text(body, encoding="utf-8")
        except OSError as exc:
            print(f"rr privacy candidates: cannot write {args.output}: {exc}", file=sys.stderr)
            return EXIT_ERROR
    if args.output:
        print(f"rr privacy candidates: wrote {args.output}")
        print(f"  {_count_line(report)}")
        print("Limits:")
        for item in report.limits:
            print(f"  - {item}")
    else:
        sys.stdout.write(body)
    return EXIT_OK
