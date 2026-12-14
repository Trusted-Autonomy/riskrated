"""`rr vv ...`: vv tags, the static cross-check, and the harness comparison.

    rr vv scan    [--root DIR] [--roots DIR ...] [--languages L ...] [--json]
    rr vv check   [--config F] [--root DIR] [--lock F] [--spec F] [--plan-ids F] [--scope F]
                  [--harness F] [--require KIND ...] [--no-reach] [--format text|json|md] [--out F]
    rr vv compare HARNESS.json [--config F] [--root DIR] [--lock F] [--bind ID=dec:LOCKID ...]
    rr vv trace   [--spec F] [--plan-ids F] [--scope F] [--root DIR ...]  (`vv-trace` parity)

`rr check vv ...` is the same as `rr vv check ...`.

Exit codes: 0 nothing failed; 1 a finding (an error, or a warning with --fail-on warn; a harness
disagreement); 2 configuration, file or tool error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from riskrated.errors import ConfigError, RiskratedError
from riskrated.vvtags import exchange as ex
from riskrated.vvtags import grammar as gm
from riskrated.vvtags.catalogue import (
    check_ids,
    defined_ids,
    harness_scan_tags,
    parse_lines,
    spec_ids,
)
from riskrated.vvtags.check import failed, load_inputs, run_check
from riskrated.vvtags.report import (
    check_json,
    check_markdown,
    check_text,
    compare_json,
    compare_markdown,
    compare_text,
    dumps,
)
from riskrated.vvtags.settings import (
    FAIL_ON_CHOICES,
    REQUIRE_CHOICES,
    SUSPECT_CHOICES,
    load_settings,
)

EXIT_OK = 0
EXIT_FINDING = 1
EXIT_ERROR = 2
DEFAULT_CONFIG = "riskrated.toml"

HARNESS_DEFAULT_ROOTS = (
    "crates",
    "workspace-api",
    "workspace-core",
    "workspace-gateway",
    "workspace-registry",
    "workspace-orchestration",
    "web",
)


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--config",
        default=None,
        help=f"path to riskrated.toml (default: ./{DEFAULT_CONFIG} if present, else standalone)",
    )
    p.add_argument("--root", help="project root (default: the config file's directory, or .)")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="rr vv", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="list the tags found and the tag errors (no cross-check)")
    _common(s)
    s.add_argument("--roots", nargs="+", help="directories or files to scan (default: [vv].roots)")
    s.add_argument("--languages", nargs="+", choices=gm.LANGUAGES)
    s.add_argument("--json", action="store_true", help="print JSON instead of text")

    c = sub.add_parser("check", help="static cross-check of every tag")
    _common(c)
    c.add_argument("--roots", nargs="+", help="directories or files to scan (default: [vv].roots)")
    c.add_argument("--languages", nargs="+", choices=gm.LANGUAGES)
    c.add_argument("--lock", help="decisions lock (default: [vv].lock)")
    c.add_argument("--lock-root", help="directory the lock's paths are relative to")
    c.add_argument("--spec", help="harness-style spec markdown defining D8, D8.S1, P12 ...")
    c.add_argument("--plan-ids", help="plan ids file")
    c.add_argument("--scope", help="ids that must be covered by a tag")
    c.add_argument("--harness", help="rr-vv-harness/1 JSON emitted by the Rust harness")
    c.add_argument("--require", nargs="+", choices=REQUIRE_CHOICES, help="zero-tag checks to apply")
    c.add_argument("--suspect", choices=SUSPECT_CHOICES, help="severity of static-reach suspects")
    c.add_argument("--fail-on", choices=FAIL_ON_CHOICES, help="what makes the exit code 1")
    c.add_argument("--no-reach", action="store_true", help="skip the static reach check (c)")
    c.add_argument("--format", choices=("text", "json", "md"), default="text")
    c.add_argument("--out", help="write the report here instead of stdout")
    c.add_argument("--verbose", action="store_true", help="also print informational findings")
    c.add_argument("--limit", type=int, default=0, help="text format: cap printed findings")

    m = sub.add_parser("compare", help="agreement report: harness JSON vs the decisions lock")
    _common(m)
    m.add_argument("harness_json", help="rr-vv-harness/1 JSON emitted by the Rust harness")
    m.add_argument("--lock", help="decisions lock (default: [vv].lock)")
    m.add_argument("--bind", action="append", default=[], metavar="ID=LOCKID")
    m.add_argument("--format", choices=("text", "json", "md"), default="text")
    m.add_argument("--out", help="write the report here instead of stdout")
    m.add_argument("--verbose", action="store_true")
    m.add_argument("--strict", action="store_true", help="unmatched harness decisions also fail")

    t = sub.add_parser("trace", help="`vv-trace` parity mode (verbatim tag semantics)")
    t.add_argument("--spec", required=True)
    t.add_argument("--plan-ids", default="vv/plan-ids.txt")
    t.add_argument("--scope", default="vv/trace-scope.txt")
    t.add_argument("--root", action="append", dest="roots", default=[])
    return p


def _emit(text: str, out: str | None) -> None:
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _config_path(ns: argparse.Namespace) -> Path:
    """`--config` given explicitly must exist (a typo must not silently run standalone); without
    it `riskrated.toml` in the working directory is used when present."""
    if ns.config is None:
        return Path(DEFAULT_CONFIG)
    path = Path(ns.config)
    if not path.is_file():
        raise ConfigError(f"--config {ns.config}: no such file")
    return path


def _overrides(ns: argparse.Namespace) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for flag, key in (
        ("roots", "roots"),
        ("languages", "languages"),
        ("lock", "lock"),
        ("lock_root", "lock_root"),
        ("spec", "spec"),
        ("plan_ids", "plan_ids"),
        ("scope", "scope"),
        ("harness", "harness"),
        ("require", "require"),
        ("suspect", "suspect"),
        ("fail_on", "fail_on"),
    ):
        value = getattr(ns, flag, None)
        if value:
            out[key] = tuple(value) if isinstance(value, list) else value
    return out


def _cmd_scan(ns: argparse.Namespace) -> int:
    inputs = load_inputs(
        _config_path(ns), Path(ns.root) if ns.root else None, _overrides(ns), False
    )
    s = inputs.settings
    files = gm.discover_files(inputs.root, s.roots, s.languages, frozenset(s.exclude))
    tags: list[gm.Tag] = []
    problems: list[gm.ScanProblem] = []
    for rel, lang in files:
        res = gm.scan_file(inputs.root, rel, lang)
        tags.extend(res.tags)
        problems.extend(res.problems)
    errors = [p for p in problems if p.severity == "error"]
    if ns.json:
        doc = {
            "files": len(files),
            "tags": [
                {
                    "path": t.path,
                    "line": t.line,
                    "col": t.col,
                    "language": t.language,
                    "ids": [r.raw for r in t.refs],
                    "attached": {"kind": t.attached.kind, "name": t.attached.qualname},
                }
                for t in tags
            ],
            "problems": [
                {
                    "path": p.path,
                    "line": p.line,
                    "col": p.col,
                    "code": p.code,
                    "severity": p.severity,
                    "message": p.message,
                }
                for p in problems
            ],
        }
        print(json.dumps(doc, indent=2))
    else:
        for t in tags:
            ids = ", ".join(r.raw for r in t.refs)
            print(f"{t.path}:{t.line}:{t.col}  {ids}  [{t.attached.kind} {t.attached.qualname}]")
        for p in problems:
            print(f"{p.severity.upper():5} {p.code}: {p.path}:{p.line}:{p.col}  {p.message}")
        print(
            f"rr vv scan: {len(files)} file(s), {len(tags)} tag(s), {len(errors)} error(s), "
            f"{len(problems) - len(errors)} warning(s)"
        )
    return EXIT_FINDING if errors else EXIT_OK


def _cmd_check(ns: argparse.Namespace) -> int:
    inputs = load_inputs(
        _config_path(ns), Path(ns.root) if ns.root else None, _overrides(ns), not ns.no_reach
    )
    result = run_check(inputs)
    if ns.format == "json":
        text = dumps(check_json(result))
    elif ns.format == "md":
        text = check_markdown(result)
    else:
        text = check_text(result, ns.limit, quiet_info=not ns.verbose)
    _emit(text, ns.out)
    return EXIT_FINDING if failed(result, inputs.settings.fail_on) else EXIT_OK


def _cmd_compare(ns: argparse.Namespace) -> int:
    cfg = _config_path(ns)
    settings = load_settings(cfg) if cfg.is_file() else None
    base = (
        Path(ns.root).resolve()
        if ns.root
        else (cfg.resolve().parent if cfg.is_file() else Path(".").resolve())
    )
    lock_rel = ns.lock or (settings.lock if settings else None)
    if lock_rel is None:
        print("rr vv compare: no decisions lock (use --lock or [vv].lock)", file=sys.stderr)
        return EXIT_ERROR
    from riskrated.decisions.lockfile import LockError, loads

    try:
        lock = loads((base / lock_rel).read_text(encoding="utf-8"))
        doc = ex.loads_harness(Path(ns.harness_json).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, LockError, ex.ExchangeError) as exc:
        print(f"rr vv compare: {exc}", file=sys.stderr)
        return EXIT_ERROR
    bindings: dict[str, str] = {}
    if settings:
        for key, refs in settings.bind.items():
            for r in refs:
                if r.kind == gm.KIND_DEC:
                    bindings[key] = r.name
    for item in ns.bind:
        key, _, target = item.partition("=")
        bindings[key.strip()] = target.strip().removeprefix("dec:")
    report = ex.compare(doc, [dict(e) for e in lock.decisions], bindings)
    if ns.format == "json":
        text = dumps(compare_json(report))
    elif ns.format == "md":
        text = compare_markdown(report)
    else:
        text = compare_text(report, ns.verbose)
    _emit(text, ns.out)
    counts = report.counts()
    bad = counts["disagree"] + (counts["unmatched"] if ns.strict else 0)
    return EXIT_FINDING if bad else EXIT_OK


def _cmd_trace(ns: argparse.Namespace) -> int:
    """Port of `vv-trace`: same inputs, same output lines (see docs/vv-tags.md, parity)."""
    try:
        spec_text = Path(ns.spec).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        print(
            f"vv-trace: cannot read spec {ns.spec}: {exc}. Run from the workspace root.",
            file=sys.stderr,
        )
        return EXIT_ERROR
    spec = spec_ids(spec_text)

    def read(path: str | None) -> str:
        # the harness: `read_to_string(..).unwrap_or_default()`, so an unreadable or non-UTF-8
        # plan/scope file is an empty one
        try:
            return Path(path).read_text(encoding="utf-8") if path else ""
        except (OSError, UnicodeDecodeError):
            return ""

    defined, bad = defined_ids(spec, parse_lines(read(ns.plan_ids)))
    if bad:
        for b in bad:
            print(f"UNKNOWN-PARENT {b}: listed in {ns.plan_ids} but its parent id is not defined")
        return EXIT_FINDING
    scope = parse_lines(read(ns.scope))
    roots = ns.roots or list(HARNESS_DEFAULT_ROOTS)
    skip = {"target", "node_modules", ".next", ".git", "fuzz_target_corpus"}
    files: list[Path] = []
    for r in roots:
        base = Path(r)
        if not base.is_dir():
            continue
        for p in base.rglob("*"):
            if p.is_file() and p.suffix in (".rs", ".ts", ".tsx"):
                if not any(part in skip for part in p.relative_to(base).parts[:-1]):
                    files.append(p)
    files.sort()
    tagged: set[str] = set()
    detached: list[str] = []
    for f in files:
        try:
            text = f.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        ids, det = harness_scan_tags(text)
        tagged |= ids
        detached.extend(f"{f}:{n}" for n in det)
    report = check_ids(defined, scope, tagged)
    # (the harness also computes `covered`; it does not print it)
    print(
        f"vv-trace: {len(spec)} spec ids, {len(defined) - len(spec)} plan ids, {len(scope)} in "
        f"scope, {len(tagged)} tagged, {len(files)} source files scanned"
    )
    for i in sorted(report.uncovered):
        print(f"UNCOVERED {i}: in vv/trace-scope.txt but no test is tagged with it")
    for i in sorted(report.dead):
        print(
            f"DEAD {i}: a test is tagged with it but neither the spec nor vv/plan-ids.txt "
            "defines it"
        )
    for i in sorted(report.unknown_scope):
        print(
            f"UNKNOWN-SCOPE {i}: listed in vv/trace-scope.txt but not defined by the spec or "
            "vv/plan-ids.txt"
        )
    for loc in detached:
        print(
            f"DETACHED {loc}: a vv tag that is not attached to a test function (or an mcdc_table! "
            "row) does not count"
        )
    if report.is_clean() and not detached:
        print("vv-trace: clean")
        return EXIT_OK
    return EXIT_FINDING


def main(argv: list[str]) -> int:
    try:
        ns = _parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_ERROR
    try:
        if ns.cmd == "scan":
            return _cmd_scan(ns)
        if ns.cmd == "check":
            return _cmd_check(ns)
        if ns.cmd == "compare":
            return _cmd_compare(ns)
        return _cmd_trace(ns)
    except RiskratedError as exc:
        print(f"rr vv: {exc}", file=sys.stderr)
        return EXIT_ERROR
