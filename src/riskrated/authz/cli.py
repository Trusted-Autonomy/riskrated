"""`rr authz list` and `rr check authz`.

    rr authz list  [--project DIR] [--config FILE] [--vectors] [--json]
    rr check authz [--project DIR] [--config FILE] [--dispositions FILE] [--json]

Exit codes: 0 pass (or `[mode] stage = "report-only"`), 1 gate failed, 2 configuration or tool
error. The gate is off unless `riskrated.toml` has an `[authz]` table: asked to run without one it
exits 2 and says how to configure it. Nothing is imported or executed from the target project
except the optional `[authz] test_layer` collection (a child process, like `rr check trace`).
"""

from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from riskrated.authz.check import CheckResult, evaluate
from riskrated.authz.declared import collect_declared
from riskrated.authz.identify import identify
from riskrated.authz.inventory import build_inventory
from riskrated.authz.render import dumps, render_text, to_json
from riskrated.authz.settings import AuthzSettings, parse_authz, read_toml, repo_root
from riskrated.decisions.cli_ext import scan_prefix
from riskrated.decisions.dispositions import DispositionError, load_dispositions
from riskrated.errors import ConfigError, RiskratedError
from riskrated.provisional import load_register_noticed
from riskrated.register import Row

EXIT_OK, EXIT_GATE_FAILURE, EXIT_ERROR = 0, 1, 2
USAGE = (__doc__ or "").strip()


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--project", default=".", help="project root (default: .)")
    p.add_argument("--config", help="riskrated.toml (default: PROJECT/riskrated.toml)")
    p.add_argument("--json", action="store_true", help="machine-readable output")


def load_settings(
    project: Path, config_arg: str | None
) -> tuple[AuthzSettings, Path, dict[str, object]]:
    config_path = Path(config_arg).resolve() if config_arg else project / "riskrated.toml"
    if not config_path.is_file():
        raise ConfigError(
            f"{config_path}: no riskrated.toml; the authz gate is configured by an [authz] table "
            f"(see docs/how-it-checks-authz.md), pass --config FILE or --project DIR"
        )
    raw = read_toml(config_path)
    settings = parse_authz(raw, config_path)
    if settings is None:
        raise ConfigError(
            f"{config_path}: no [authz] table, so the authz gate is off; add one (for example "
            f'`[authz]` with `decision_globs = ["*/authz.py:*"]` or `marker = true`) or do not '
            f"run this command"
        )
    return settings, config_path, raw


def register_rows(raw: dict[str, object], config_path: Path) -> list[Row] | None:
    """The register rows, or None when the project configures no `[register]`."""
    table = raw.get("register")
    if not isinstance(table, dict) or "path" not in table:
        return None
    fmt = str(table.get("format", "legacy-v0"))
    return list(load_register_noticed(config_path.parent / str(table["path"]), fmt).rows)


def run_check(
    project: Path,
    settings: AuthzSettings,
    config_path: Path,
    raw: dict[str, object],
    *,
    dispositions: str | None = None,
    today: date | None = None,
) -> CheckResult:
    """Identify, read declared vectors, compare. Raises RiskratedError for tool/config errors."""
    ident = identify(project, settings, config_path=config_path)
    inventory = build_inventory(project, settings, config_path)
    claims, problems, _ = collect_declared(project, settings, ident.root, ident.items)
    records: list[dict[str, object]] = []
    path_arg = dispositions or settings.dispositions
    if path_arg:
        file = project / path_arg
        try:
            records = [dict(r) for r in load_dispositions(file)]
        except DispositionError as exc:
            raise ConfigError(
                f'{exc}; create it (`{{"schema_version": 1, "schema_status": "provisional", '
                f'"dispositions": []}}`) or fix the path'
            ) from exc
    rows = register_rows(raw, config_path) if records else None
    prefix = scan_prefix(ident.root, repo_root(project))
    return evaluate(
        ident, settings, claims, problems, inventory,
        records=records, rows=rows, path_prefix=prefix, today=today,
    )  # fmt: skip


def _check(argv: list[str], prog: str) -> int:
    p = argparse.ArgumentParser(prog=prog, description="check authorization-decision vectors")
    _add_common(p)
    p.add_argument("--dispositions", help="disposition file (default: [authz].dispositions)")
    ns = p.parse_args(argv)
    project = Path(ns.project).resolve()
    settings, config_path, raw = load_settings(project, ns.config)
    result = run_check(project, settings, config_path, raw, dispositions=ns.dispositions)
    for warning in result.warnings:
        print(f"rr: warning: {warning}", file=sys.stderr)
    if ns.json:
        sys.stdout.write(dumps(to_json(result)))
    else:
        print(render_text(result))
    if result.passed:
        if not ns.json:
            print("gate: PASS (authz)")
        return EXIT_OK
    if settings.stage == "report-only":
        if not ns.json:
            print("stage report-only: findings reported, build not failed")
        return EXIT_OK
    if not ns.json:
        print(
            f"gate: FAIL (authz): {len(result.open_findings)} finding(s); add the missing vectors "
            f"to tests, fix the declared claims, or record a disposition"
        )
    return EXIT_GATE_FAILURE


def _list(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr authz list", description="list authorization decisions")
    _add_common(p)
    p.add_argument("--vectors", action="store_true", help="show required vs declared per decision")
    ns = p.parse_args(argv)
    project = Path(ns.project).resolve()
    settings, config_path, raw = load_settings(project, ns.config)
    result = run_check(project, settings, config_path, raw)
    if ns.json:
        sys.stdout.write(dumps(to_json(result)))
        return EXIT_OK
    if ns.vectors:
        print(render_text(result))
        return EXIT_OK
    for res in result.decisions:
        r = res.analysis.result
        required = len(r.selected) if r else 0
        declared = sum(1 for row in res.required if row[3])
        print(
            f"{res.ident.decision.id}  conditions={len(res.ident.decision.conditions)} "
            f"required={required} declared={declared}  [{'; '.join(res.ident.reasons)}]"
        )
    for f in result.global_findings:
        if f.code == "authz-decision-not-found":
            print(f"not found: {f.message}")
    print(
        f"{len(result.decisions)} authorization decision(s); this is a listing, not a verdict "
        f"(run `rr check authz`)"
    )
    return EXIT_OK


def check_main(argv: list[str]) -> int:
    try:
        return _check(argv, "rr check authz")
    except SystemExit as exc:  # argparse
        return exc.code if isinstance(exc.code, int) else EXIT_ERROR
    except RiskratedError as exc:
        print(f"rr check authz: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def main(argv: list[str]) -> int:
    if not argv or argv[0] in {"-h", "--help"}:
        print(USAGE)
        return EXIT_OK
    command, rest = argv[0], argv[1:]
    try:
        if command == "list":
            return _list(rest)
        if command == "check":
            return _check(rest, "rr authz check")
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_ERROR
    except RiskratedError as exc:
        print(f"rr authz: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"rr authz: unknown command {command!r}\n{USAGE}", file=sys.stderr)
    return EXIT_ERROR
