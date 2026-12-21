"""`rr scan` workflow commands added in phase 2 wave 2 (kept out of `cli.py` to stay mergeable):

    rr scan scope  [ROOT] [REGISTER OPTIONS | --lock FILE] [--format text|json|md] [--out FILE]
    rr scan --impact REF [ROOT] --register FILE [--repo-root DIR] [--narrow] [--format text|json]
                         [--marker FILE | --no-marker]
    rr scan --stale-status [--marker FILE] [--run-record FILE]
    rr scan gaps   [ROOT] [--lock FILE] [--dispositions FILE] [--register FILE] [--template]

REGISTER OPTIONS: ``--register FILE [--register-format legacy-v0] [--repo-root DIR]`` plus a rule:
``--min-score N`` or ``--min-band CRITICAL|HIGH|MEDIUM|LOW`` and/or ``--row ID`` (repeatable).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from riskrated.decisions import languages as langs
from riskrated.decisions.dispositions import (
    DISPOSITIONS_FILENAME,
    DispositionError,
    check_dispositions,
    gaps_from_lock,
    load_dispositions,
    template_record,
)
from riskrated.decisions.impact import (
    STALE_MARKER_DEFAULT,
    ImpactError,
    impact_report,
    remaining_stale,
    write_marker,
)
from riskrated.decisions.lockfile import LOCK_FILENAME, LockError, loads
from riskrated.decisions.register_scope import (
    RegisterScope,
    RegisterScopeError,
    build_register_scope,
    build_scope_log,
    render_scope_log,
)
from riskrated.decisions.scan import dump_json, scan_path
from riskrated.decisions.scope import select_scope
from riskrated.errors import ConfigError, RegisterError
from riskrated.provisional import load_register_noticed
from riskrated.register import LEGACY_V0, Register
from riskrated.scan_settings import ScanSettings, load_scan_settings
from riskrated.skipdirs import FolderPolicy

EXIT_OK = 0
EXIT_GATE_FAILURE = 1
EXIT_CONFIG_ERROR = 2


def add_language_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--languages",
        help="comma-separated source languages to read, for example python,rust,typescript,kotlin "
        f"(default: {','.join(langs.DEFAULT_LANGUAGES)}; overrides [scan] languages)",
    )
    add_config_arg(p)


def add_config_arg(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--config",
        help="riskrated.toml whose [scan] table is used (languages, include, exclude); "
        "default: riskrated.toml in the scanned root, else in the working directory, if present",
    )


def _scan_settings(ns: argparse.Namespace, root: Path) -> ScanSettings | None:
    if ns.config:
        return load_scan_settings(Path(ns.config))
    for base in (root, Path.cwd()):
        candidate = base / "riskrated.toml"
        if candidate.is_file():
            return load_scan_settings(candidate)
    return None


def resolve_scan(ns: argparse.Namespace, root: Path) -> tuple[list[str] | None, FolderPolicy]:
    """The languages and the folder policy for a scan of `root`. `--languages` beats `[scan]
    languages` beats the Python-only default (None). `[scan] include` and `exclude` shape the
    policy. Raises ConfigError for unknown names or a bad table."""
    settings = _scan_settings(ns, root)
    chosen: list[str] | None = None
    if ns.languages is not None:
        chosen = langs.parse_language_list(ns.languages)
    elif settings is not None and settings.languages is not None:
        chosen = list(settings.languages)
    return chosen, FolderPolicy.for_settings(root, settings)


def resolve_scan_policy(ns: argparse.Namespace, root: Path) -> FolderPolicy:
    """Only the folder policy: for the readers that are Python-only (`--sample`, `--census`)."""
    return FolderPolicy.for_settings(root, _scan_settings(ns, root))


def resolve_languages(ns: argparse.Namespace, root: Path) -> list[str] | None:
    return resolve_scan(ns, root)[0]


def add_register_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--register", help="risk register file (legacy-v0 YAML)")
    p.add_argument("--register-format", default=LEGACY_V0)
    p.add_argument(
        "--repo-root",
        help="directory the register's implementation[] paths are relative to "
        "(default: the git top level of ROOT, else ROOT)",
    )
    p.add_argument("--min-score", type=int, help="scope: register rows with score >= N")
    p.add_argument("--min-band", help="scope: rows in this band or worse (CRITICAL/HIGH/...)")
    p.add_argument("--row", action="append", default=[], help="scope: this row id (repeatable)")


def tier_requested(ns: argparse.Namespace) -> bool:
    return ns.min_score is not None or ns.min_band is not None or bool(ns.row)


def load_rows(ns: argparse.Namespace) -> Register | None:
    if not ns.register:
        return None
    return load_register_noticed(Path(ns.register), ns.register_format)


def repo_root_for(ns: argparse.Namespace, root: Path) -> Path:
    if ns.repo_root:
        return Path(ns.repo_root).resolve()
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:  # git is not installed (a slim container): the project folder is the root
        return root
    return Path(proc.stdout.strip()).resolve() if proc.returncode == 0 else root


def scan_prefix(root: Path, repo_root: Path) -> str:
    try:
        rel = root.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return ""
    return "" if rel == "." else rel


def register_scope(ns: argparse.Namespace, register: Register, root: Path) -> RegisterScope:
    return build_register_scope(
        register.rows,
        root,
        repo_root_for(ns, root),
        min_score=ns.min_score,
        min_band=ns.min_band,
        row_ids=ns.row,
        languages=resolve_languages(ns, root),
    )


def _fail(message: str) -> int:
    print(f"rr scan: {message}", file=sys.stderr)
    return EXIT_CONFIG_ERROR


def cmd_scope(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr scan scope")
    p.add_argument("root", nargs="?", default=".")
    p.add_argument("--lock")
    p.add_argument("--format", choices=["text", "json", "md"], default="text")
    p.add_argument("--out")
    add_register_args(p)
    add_language_args(p)
    ns = p.parse_args(argv)
    root = Path(ns.root).resolve()
    chosen, policy = resolve_scan(ns, root)
    scan = scan_path(root, root, languages=chosen, policy=policy)
    try:
        register = load_rows(ns)
        regscope: RegisterScope | None = None
        if tier_requested(ns):
            if register is None:
                return _fail("a register rule (--min-score/--min-band/--row) needs --register")
            regscope = register_scope(ns, register, root)
            entries = list(regscope.entries)
        else:
            lock_path = Path(ns.lock) if ns.lock else root / LOCK_FILENAME
            entries = list(loads(lock_path.read_text(encoding="utf-8")).scope)
    except (RegisterError, RegisterScopeError, LockError, OSError) as exc:
        return _fail(str(exc))
    selection = select_scope(scan.decisions, entries)
    log = build_scope_log(
        selection,
        regscope,
        register.rows if register else (),
        repo_root_for(ns, root),
        root,
    )
    text = render_scope_log(log, ns.format)
    if ns.out:
        Path(ns.out).write_text(text, encoding="utf-8")
        print(f"wrote {ns.out}")
    else:
        print(text, end="")
    return EXIT_OK


def cmd_impact(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr scan --impact")
    p.add_argument("root", nargs="?", default=".")
    p.add_argument("--impact", required=True, metavar="REF")
    p.add_argument("--narrow", action="store_true", help="do not stale rows for edits elsewhere")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.add_argument("--marker", help=f"stale-evidence marker (default: REPO/{STALE_MARKER_DEFAULT})")
    p.add_argument("--no-marker", action="store_true", help="report only; do not write a marker")
    add_register_args(p)
    add_config_arg(p)
    ns = p.parse_args(argv)
    root = Path(ns.root).resolve()
    if not ns.register:
        return _fail("--impact needs --register (rows are what changes map to)")
    try:
        register = load_rows(ns)
        assert register is not None
        repo = repo_root_for(ns, root)
        policy = resolve_scan_policy(ns, root)
        report = impact_report(
            repo, ns.impact, register.rows, scan_prefix(root, repo), ns.narrow, policy.keeps
        )
    except (RegisterError, ImpactError, ConfigError) as exc:
        return _fail(str(exc))
    if ns.format == "json":
        print(dump_json(report.to_json()), end="")
    else:
        print(report.render_text(), end="")
    stale_rows = [r for r in report.rows if r.stale]
    if stale_rows and not ns.no_marker:
        marker = Path(ns.marker) if ns.marker else repo / STALE_MARKER_DEFAULT
        write_marker(marker, report)
        print(f"marked {len(stale_rows)} row(s) stale in {marker} (until a passing `rr run`)")
    return EXIT_GATE_FAILURE if stale_rows else EXIT_OK


def cmd_stale_status(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr scan --stale-status")
    p.add_argument("--stale-status", action="store_true", required=True)
    p.add_argument("--marker", default=STALE_MARKER_DEFAULT)
    p.add_argument("--run-record", default=".riskrated/run-record.json")
    ns = p.parse_args(argv)
    try:
        rows, why = remaining_stale(Path(ns.marker), Path(ns.run_record))
    except (OSError, ValueError) as exc:
        return _fail(f"cannot read the stale marker: {exc}")
    if not rows:
        print(f"no stale evidence: {why}")
        return EXIT_OK
    print(f"STALE evidence remains for {len(rows)} row(s): {why}")
    for row_id, info in sorted(rows.items()):
        print(f"  {row_id}: {'; '.join(info['reasons'][:2])}")
        for ev in info["evidence"]:
            print(f"    re-run: {ev}")
    return EXIT_GATE_FAILURE


def cmd_gaps(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="rr scan gaps")
    p.add_argument("root", nargs="?", default=".")
    p.add_argument("--lock")
    p.add_argument(
        "--dispositions", help=f"disposition file (default: ROOT/{DISPOSITIONS_FILENAME})"
    )
    p.add_argument("--template", action="store_true", help="print fill-in records for every gap")
    add_register_args(p)
    ns = p.parse_args(argv)
    root = Path(ns.root).resolve()
    lock_path = Path(ns.lock) if ns.lock else root / LOCK_FILENAME
    try:
        lock = loads(lock_path.read_text(encoding="utf-8"))
        register = load_rows(ns)
    except (LockError, RegisterError, OSError) as exc:
        return _fail(str(exc))
    gaps = gaps_from_lock(lock)
    if ns.template:
        records = [template_record(g) for g in gaps]
        out = {"schema_version": 1, "schema_status": "provisional", "dispositions": records}
        print(json.dumps(out, indent=2, sort_keys=True))
        return EXIT_OK
    path = Path(ns.dispositions) if ns.dispositions else root / DISPOSITIONS_FILENAME
    try:
        records = load_dispositions(path) if path.exists() else []
    except DispositionError as exc:
        return _fail(str(exc))
    findings = check_dispositions(
        lock,
        records,
        register.rows if register else None,
        scan_prefix(root, repo_root_for(ns, root)),
    )
    for g in gaps:
        print(f"gap {g.key} [{g.kind}] {g.detail}")
    for f in findings:
        print(f"[{f.kind}] {f.decision_id}: {f.message}")
    print(f"{len(gaps)} gap(s), {len(findings)} finding(s)")
    return EXIT_GATE_FAILURE if findings else EXIT_OK
