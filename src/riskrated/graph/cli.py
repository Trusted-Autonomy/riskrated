"""`rr graph ...`: the code-graph spike (PLAN v0.0.0.16). Experimental; no gate reads the result.

    rr graph build   [--root DIR] [--config FILE] [--languages python,typescript] [--out FILE]
    rr graph callers TARGET [--graph FILE] [--depth N] [--labels L,...] [--no-tests] [--json]
    rr graph reach   TARGET [--graph FILE] [--depth N] [--labels L,...] [--no-tests] [--json]

`build` writes `.riskrated/code-graph.json` (or `--out`). `callers` lists who calls TARGET, directly
and through other callers, to `--depth` hops; `reach` lists the entry points that reach it. Every
row names the label of each edge on its chain: an edge made from a name alone is never shown as
exact. TARGET is `path::Qualified.name`, a qualified name, or a bare name that picks one definition.
Exit: 0 ok, 2 bad input or tool error.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from ..config import Config, load_config
from ..errors import ConfigError, RiskratedError
from ..skipdirs import FolderPolicy
from .build import LANGUAGES, build_graph
from .model import (
    AMBIGUOUS,
    DEFAULT_GRAPH,
    KNOWN_BASE_LABELS,
    CodeGraph,
    GraphError,
    Reached,
)
from .resolve import Settings

EXIT_OK = 0
EXIT_ERROR = 2
BANNER = (
    "experimental: edges are resolved by name and labelled; none is proof "
    "(docs/design/code-graph.md)"
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rr graph", description="Code graph spike: callers and entry-point reach, by name."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    build = sub.add_parser("build", help="read the source tree and write the graph file")
    build.add_argument("--root", default=".", help="project root to read (default: .)")
    build.add_argument("--config", default=None,
                       help="riskrated.toml (default: ROOT/riskrated.toml when it exists); "
                            "gives [scan] include/exclude and [routes] globs")
    build.add_argument("--languages", default=",".join(LANGUAGES),
                       help=f"comma-separated, from {', '.join(LANGUAGES)} (typescript also reads "
                            "JavaScript files)")
    build.add_argument("--out", default=None, help=f"graph file (default: ROOT/{DEFAULT_GRAPH})")

    for name, text in (("callers", "who calls TARGET, to --depth hops"),
                       ("reach", "which entry points reach TARGET")):
        q = sub.add_parser(name, help=text)
        q.add_argument("target", metavar="TARGET")
        q.add_argument("--root", default=".", help="project root holding the graph (default: .)")
        q.add_argument("--graph", default=None, help=f"graph file (default: ROOT/{DEFAULT_GRAPH})")
        q.add_argument("--depth", type=int, default=3 if name == "callers" else 10)
        q.add_argument("--labels", default=None,
                       help="walk only edges of these labels, comma-separated: "
                            f"{', '.join((*KNOWN_BASE_LABELS, AMBIGUOUS))}")
        q.add_argument("--no-tests", action="store_true", help="leave out callers in test files")
        q.add_argument("--json", action="store_true", help="print JSON instead of text")
    return parser


def _labels(text: str | None) -> set[str] | None:
    if text is None:
        return None
    labels = {t.strip() for t in text.split(",") if t.strip()}
    bad = sorted(labels - {*KNOWN_BASE_LABELS, AMBIGUOUS})
    if bad or not labels:
        raise GraphError(
            f"--labels: unknown label(s) {', '.join(bad) or '(none given)'}; use "
            f"{', '.join((*KNOWN_BASE_LABELS, AMBIGUOUS))}"
        )
    return labels


def _config(args: argparse.Namespace, root: Path) -> Config | None:
    if args.config is not None:
        return load_config(Path(args.config), root)
    default = root / "riskrated.toml"
    return load_config(default, root) if default.is_file() else None


def _build(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    if not root.is_dir():
        raise ConfigError(f"--root {args.root!r} is not a directory")
    languages = [x.strip() for x in args.languages.split(",") if x.strip()]
    bad = sorted(set(languages) - set(LANGUAGES))
    if bad or not languages:
        raise ConfigError(f"--languages: unknown {', '.join(bad) or '(none given)'}; "
                          f"use {', '.join(LANGUAGES)}")
    config = _config(args, root)
    policy = FolderPolicy.for_settings(root, config.scan if config else None)
    routes = config.routes if config else None
    settings = Settings(routes.globs, routes.exclude) if routes else Settings()
    graph = build_graph(root, policy, settings, languages)
    out = Path(args.out) if args.out else root / DEFAULT_GRAPH
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(graph.to_json(), indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(BANNER)
    skipped = policy.skipped_line()
    if skipped:
        print(skipped)
    print(_summary(graph, out))
    return EXIT_OK


def _summary(graph: CodeGraph, out: Path) -> str:
    s = graph.stats
    labels = ", ".join(f"{k} {v}" for k, v in s["edges_by_label"].items()) or "none"
    lines = [
        f"Code graph: {s['files']} file(s) ({', '.join(s['languages']) or 'none'}), "
        f"{s['definitions']} definition(s), {s['edges']} edge(s), "
        f"{s['entry_points']} entry point(s)",
        f"  edges by label: {labels}",
    ]
    if s["no_edge_by_reason"]:
        lines.append("  calls with no edge: " + ", ".join(
            f"{k} {v}" for k, v in s["no_edge_by_reason"].items()))
    for failure in graph.parse_failures:
        lines.append(f"  parse failure: {failure['path']}: {failure['reason']}")
    lines.append(f"  written to {out}")
    return "\n".join(lines)


def _load(args: argparse.Namespace) -> CodeGraph:
    path = Path(args.graph) if args.graph else Path(args.root).resolve() / DEFAULT_GRAPH
    if not path.is_file():
        raise GraphError(f"{path}: no graph file; run `rr graph build` first")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GraphError(f"{path}: cannot read graph: {exc}") from exc
    return CodeGraph.from_json(data, str(path))


def _target(graph: CodeGraph, spec: str) -> str:
    found = graph.find(spec)
    if not found:
        raise GraphError(f"no definition matches {spec!r}")
    if len(found) > 1:
        shown = "\n".join(f"  {d.id}" for d in sorted(found, key=lambda d: d.id)[:12])
        raise GraphError(
            f"{spec!r} matches {len(found)} definitions; give `path::name`:\n{shown}"
        )
    return found[0].id


def _row(graph: CodeGraph, r: Reached) -> dict[str, object]:
    d = graph.definitions[r.id]
    return {
        "id": r.id, "depth": r.depth, "weakest": r.weakest, "labels": list(r.labels),
        "path": list(r.path), "in_test": d.in_test,
        "entry": [{"kind": t.kind, "evidence": t.evidence, "declared": t.declared}
                  for t in d.entry],
    }


def _query(args: argparse.Namespace) -> int:
    graph = _load(args)
    target = _target(graph, args.target)
    labels = _labels(args.labels)
    run = graph.reach if args.command == "reach" else graph.callers
    rows = run(target, args.depth, labels, not args.no_tests)
    if args.json:
        print(json.dumps({"target": target, "command": args.command, "depth": args.depth,
                          "rows": [_row(graph, r) for r in rows]}, indent=1))
        return EXIT_OK
    print(BANNER)
    what = "entry points reaching" if args.command == "reach" else "callers of"
    print(f"{len(rows)} {what} {target} (depth <= {args.depth}"
          f"{', labels ' + ','.join(sorted(labels)) if labels else ''})")
    for r in rows:
        d = graph.definitions[r.id]
        entry = "  [" + "; ".join(f"{t.kind}: {t.evidence}" for t in d.entry) + "]" \
            if d.entry and args.command == "reach" else ""
        test = " (test)" if d.in_test else ""
        via = " -> ".join(r.labels) if r.labels else "target itself"
        print(f"  depth {r.depth}  {r.weakest:<18} {r.id}{test}  via {via}{entry}")
    return EXIT_OK


def main(argv: Sequence[str]) -> int:
    try:
        args = _parser().parse_args(list(argv))
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_ERROR
    try:
        return _build(args) if args.command == "build" else _query(args)
    except RiskratedError as exc:
        print(f"rr graph: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
