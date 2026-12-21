"""`rr graph ...`: the code-graph spike (PLAN v0.0.0.16). Experimental; no gate reads the result.

    rr graph build   [--root DIR] [--config FILE] [--languages python,typescript] [--out FILE]
                     [--dynamic]
    rr graph callers TARGET [--graph FILE] [--depth N] [--labels L,...] [--no-tests] [--json]
                     [--dynamic]
    rr graph reach   TARGET [--graph FILE] [--depth N] [--labels L,...] [--no-tests] [--json]
                     [--dynamic]

`build` writes `.riskrated/code-graph.json` (or `--out`). `callers` lists who calls TARGET, directly
and through other callers, to `--depth` hops; `reach` lists the entry points that reach it. Every
row names the label of each edge on its chain: an edge made from a name alone is never shown as
exact. TARGET is `path::Qualified.name`, a qualified name, or a bare name that picks one definition.

Calls whose target is a string (`import_module(x)`, `getattr(m, n)`, `T[k]()`, `eval`) are not
edges unless a string table names the target (label `string-table`). `build` counts the ones left
over; `callers` and `reach` print a WARNING when such a site could change the answer; `--dynamic`
lists the sites.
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
    PARTIAL,
    UNRESOLVED,
    CodeGraph,
    DynamicSite,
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
    build.add_argument("--dynamic", action="store_true",
                       help="list every dynamic call site (string-named calls) with how far "
                            "it was resolved")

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
        q.add_argument("--dynamic", action="store_true",
                       help="list the unresolved dynamic call sites that could reach TARGET")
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
    for note in policy.exclude_notes():
        print(note)
    print(_summary(graph, out))
    if args.dynamic:
        _print_sites(graph.dynamic_sites)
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
    lines.append("  " + _dynamic_line(graph))
    if s["no_edge_by_reason"]:
        lines.append("  calls with no edge: " + ", ".join(
            f"{k} {v}" for k, v in s["no_edge_by_reason"].items()))
    for failure in graph.parse_failures:
        lines.append(f"  parse failure: {failure['path']}: {failure['reason']}")
    lines.append(f"  written to {out}")
    return "\n".join(lines)


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _dynamic_line(graph: CodeGraph) -> str:
    left = graph.unresolved_sites()
    functions = len({x.function for x in left})
    by = {r: sum(1 for x in left if x.resolution == r) for r in (UNRESOLVED, PARTIAL)}
    done = len(graph.dynamic_sites) - len(left)
    text = (f"{len(left)} unresolved dynamic call sites in {_plural(functions, 'function')}"
            f" ({by[UNRESOLVED]} unresolved, {by[PARTIAL]} partly resolved through string "
            f"tables; {done} more resolved completely)")
    return text


def _print_sites(sites: Sequence[DynamicSite]) -> None:
    for x in sites:
        print(f"  {x.path}:{x.line}  {x.kind}  {x.resolution}  in {x.function}")
        print(f"      {x.expr}")
        if x.candidates:
            where = ", ".join(f"{s['path']}:{s['line']} ({s['what']})" for s in x.sources)
            print(f"      candidates: {', '.join(x.candidates)}"
                  f"{'  from ' + where if where else ''}")
        if x.targets:
            print(f"      edges to: {', '.join(x.targets)}")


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
    reached = graph.callers(target, args.depth, labels, not args.no_tests)
    rows = graph.entries_among(target, reached) if args.command == "reach" else reached
    sites = graph.relevant_sites(target, (r.id for r in reached))
    if args.json:
        print(json.dumps({
            "target": target, "command": args.command, "depth": args.depth,
            "rows": [_row(graph, r) for r in rows],
            "dynamic": {
                "sites_in_graph": len(graph.dynamic_sites),
                "unresolved_in_graph": len(graph.unresolved_sites()),
                "could_reach": [x.as_json() for x in sites],
            },
        }, indent=1))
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
    if args.command == "reach" and not rows:
        total = len(graph.dynamic_sites)
        if total:
            print(f"No entry point found. The graph has {_plural(total, 'dynamic call site')} "
                  f"({len(graph.unresolved_sites())} not fully resolved); "
                  f"{len(sites)} could reach this.")
        else:
            print("No entry point found. The graph has no dynamic call sites.")
    if sites:
        print(f"WARNING: the answer may be incomplete: {_plural(len(sites), 'dynamic call site')}"
              " could reach this")
    if args.dynamic:
        _print_sites(sites)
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
