"""`rr privacy where`: print where each personal-data system keeps and sends the data.

    rr privacy where [--config riskrated.toml] [--root DIR] [--format text|md|json]
                     [--output FILE]

A listing of declared facts, for an audit trail: per system, the places the data lands inside it
(`privacy.systems[].locations`) with the register row that handles erasure at each place, and the
declared flows to outside processors. It does not scan code and cannot know a place was left out;
`rr check data-map` is the gate. Exit 0 after a successful listing, 2 for an input error.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ..config import load_config
from ..datamap.model import load_data_map
from ..errors import ConfigError, RiskratedError

EXIT_OK = 0
EXIT_ERROR = 2

SCHEMA = "rr-privacy-where-report"

LIMITS = (
    "Declared facts only: this lists what the privacy map says, not what the code does. A place "
    "missing from the declaration is not shown. Not a compliance determination."
)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rr privacy where",
        description="List where each personal-data system stores and sends the data, from the "
        "privacy map's `locations` and the declared vendor flows.",
    )
    p.add_argument("--config", default="riskrated.toml", help="path to riskrated.toml")
    p.add_argument("--root", default=None, help="project root (default: the config's directory)")
    p.add_argument("--format", choices=("text", "md", "json"), default="text")
    p.add_argument("--output", default=None, metavar="FILE", help="write the report here")
    return p


def _erasure(decl: Any) -> str:
    if decl is None:
        return "not declared"
    if decl.row_id is not None:
        return f"row {decl.row_id}"
    return f"not applicable ({decl.not_applicable_ref})"


def build_report(config_path: Path, root: Path | None) -> dict[str, Any]:
    config = load_config(config_path, root)
    if config.data is None:
        raise ConfigError("riskrated.toml has no [data] table; `rr privacy where` needs one")
    data_map = load_data_map(config.resolve(config.data.map_path))
    privacy = data_map.privacy
    if privacy is None:
        raise ConfigError(f"{data_map.path.name} has no `privacy:` section")
    agreements = {v.vendor: v.processor_agreement_ref for v in privacy.vendors}
    vendors = {v.id: v for v in data_map.vendors}
    systems: list[dict[str, Any]] = []
    for label in privacy.systems:
        if label.personal_data == "no":
            continue
        flows = [
            {
                "vendor": f.vendor, "purpose": f.purpose,
                "region": vendors[f.vendor].terms.region if f.vendor in vendors else None,
                "processor_agreement_ref": agreements.get(f.vendor),
            }
            for f in data_map.flows if f.system == label.system
        ]
        systems.append({
            "system": label.system,
            "personal_data": label.personal_data,
            "retention_days": label.retention_days,
            "region": label.region,
            "locations": [
                {
                    "id": loc.id, "kind": loc.kind, "ref": loc.ref, "fields": list(loc.fields),
                    "paths": list(loc.paths),
                    "retention_days": loc.retention_days
                    if loc.retention_days is not None else label.retention_days,
                    "retention_inherited": loc.retention_days is None,
                    "region": loc.region or label.region,
                    "erasure": _erasure(loc.erasure),
                }
                for loc in label.locations
            ],
            "flows": flows,
        })
    return {
        "schema": SCHEMA, "project": config.project_name, "data_map": data_map.path.name,
        "data_map_sha256": data_map.sha256, "systems": systems, "limits": LIMITS,
    }


def _days(value: int | None, inherited: bool) -> str:
    if value is None:
        return "not declared"
    return f"{value} d" + (" (system's)" if inherited else "")


def render(report: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, indent=2) + "\n"
    md = fmt == "md"
    lines = [f"Where personal data goes: {report['project']}", ""]
    lines.append(f"Data map {report['data_map']} sha256 {report['data_map_sha256'][:12]}")
    if not report["systems"]:
        lines += ["", "No system is declared as holding (or possibly holding) personal data."]
    for system in report["systems"]:
        head = f"{system['system']} (personal_data {system['personal_data']}, " \
               f"region {system['region'] or 'not declared'}, " \
               f"retention {_days(system['retention_days'], False)})"
        lines += ["", f"## {head}" if md else head]
        if not system["locations"]:
            lines.append("  no locations recorded")
        elif md:
            lines += ["", "| Location | Kind | Where | Fields | Retention | Region | Erasure |",
                      "|---|---|---|---|---|---|---|"]
            for loc in system["locations"]:
                lines.append(
                    f"| {loc['id']} | {loc['kind']} | {loc['ref']} | {', '.join(loc['fields'])} "
                    f"| {_days(loc['retention_days'], loc['retention_inherited'])} "
                    f"| {loc['region'] or '-'} | {loc['erasure']} |"
                )
        else:
            for loc in system["locations"]:
                lines.append(f"  {loc['id']}: {loc['kind']}, {loc['ref']}")
                lines.append(
                    f"      fields {', '.join(loc['fields'])}; retention "
                    f"{_days(loc['retention_days'], loc['retention_inherited'])}; region "
                    f"{loc['region'] or 'not declared'}; erasure {loc['erasure']}"
                )
                if loc["paths"]:
                    lines.append(f"      written by {', '.join(loc['paths'])}")
        if md and system["flows"]:
            lines.append("")
        for flow in system["flows"]:
            lines.append(
                ("" if md else "  ") + f"{'- ' if md else ''}sent to vendor {flow['vendor']} "
                f"for {flow['purpose']!r}; region {flow['region']}; agreement "
                f"{flow['processor_agreement_ref'] or 'none recorded'}"
            )
    lines += ["", report["limits"], ""]
    return "\n".join(lines)


def main(argv: Sequence[str]) -> int:
    try:
        args = _parser().parse_args(list(argv))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_ERROR
    try:
        report = build_report(Path(args.config), Path(args.root) if args.root else None)
        text = render(report, args.format)
        if args.output:
            Path(args.output).write_text(text)
        else:
            sys.stdout.write(text)
    except (RiskratedError, OSError) as exc:
        print(f"rr privacy where: {exc}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_OK
