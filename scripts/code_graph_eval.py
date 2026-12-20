"""Compare the name-based code graph with a precise SCIP index of the same project.

    code_graph_eval.py --project DIR --scip INDEX.scip --language python|typescript \
        --scip-bin PATH/TO/scip [--sample 60] [--seed 7] [--json-out FILE]

The index comes from scip-python or scip-typescript (see docs/design/code-graph.md for the exact
commands). Only files the index covers are read into the graph, so both sides see the same code.

Ground truth `T` is the set of (caller, callee) definition pairs for which the index has a
reference to the callee inside the caller, in call position (the next character is `(`, or it
is a bare `@name` / `@pkg.name` decorator). Both ends must be definitions the graph also lists;
constructor callees are left out on both sides; same-named redefinitions count as one callee.

Each graph edge is then `tp` (the pair is in `T`), `contradicted` (the index resolves the same
call to something else, project or external) or `unjudged` (the index resolves nothing at that
call: an untyped receiver, an import it could not follow). Precision is reported on judged edges
and, as a lower bound, with unjudged edges counted wrong. Recall is the share of `T` the graph
has, split by the label of the graph's strongest matching edge; the rest is classified by why.
The function sample is every callee with at least one caller in `T`, drawn with a fixed seed.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from riskrated.graph import python_facts, typescript_facts
from riskrated.graph.build import language_of
from riskrated.graph.facts import FileFacts
from riskrated.graph.model import Definition, base_label, label_rank
from riskrated.graph.resolve import Resolver

POLICIES = {
    "all labels": None,
    "exact-local + imported": {"exact-local", "imported"},
    "+ self-method": {"exact-local", "imported", "self-method"},
    "+ function-by-name": {"exact-local", "imported", "self-method", "function-by-name"},
    "+ method-by-name": {
        "exact-local", "imported", "self-method", "function-by-name", "method-by-name"
    },
}


def load_scip(binary: str, index: str) -> dict[str, Any]:
    out = subprocess.run([binary, "print", "--json", index], capture_output=True, check=True)
    data: dict[str, Any] = json.loads(out.stdout)
    return data


def build(project: Path, docs: list[str], language: str) -> tuple[Resolver, dict[str, FileFacts]]:
    files: dict[str, FileFacts] = {}
    for rel in docs:
        if language_of(rel) != language:
            continue
        text = (project / rel).read_text(encoding="utf-8", errors="replace")
        files[rel] = (
            python_facts.extract(text, rel) if language == "python"
            else typescript_facts.extract(text, rel)
        )
    resolver = Resolver(files)
    resolver.build()
    return resolver, files


def canon(def_id: str) -> str:
    """Same-named definitions (overloads, `if`/`else` variants) count as one callee."""
    return re.sub(r"#\d+$", "", def_id)


def enclosing(defs: list[Definition], line: int) -> Definition | None:
    """Innermost definition whose name line..end contains the 1-based `line`."""
    best: Definition | None = None
    for d in defs:
        if d.kind != "module" and d.name_line <= line <= d.end:
            if best is None or (d.end - d.name_line) < (best.end - best.name_line):
                best = d
    return best


def call_position(lines: list[str], line0: int, start: int, end: int) -> bool:
    text = lines[line0]
    rest = text[end:].lstrip()
    if re.fullmatch(r"\s*@[\w.]*", text[:start]) and (not rest or rest.startswith("#")):
        return True  # a bare decorator: `@name` or `@pkg.name`
    if rest.startswith("("):
        return True
    if rest.startswith("`"):
        return True  # a tagged template: html`...`
    if rest.startswith("<"):  # TypeScript generic call: f<T>(x), type arguments may span lines
        ahead = "\n".join([rest, *lines[line0 + 1:line0 + 4]])
        return re.match(r"<.*?>\s*\(", ahead, re.S) is not None
    return False


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", required=True)
    ap.add_argument("--scip", required=True)
    ap.add_argument("--scip-bin", required=True)
    ap.add_argument("--language", choices=["python", "typescript"], required=True)
    ap.add_argument("--sample", type=int, default=60)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--json-out", default=None)
    ap.add_argument("--show-wrong", metavar="LABEL", default=None,
                    help="also list the edges of this base label the index contradicts (stderr)")
    args = ap.parse_args()
    project = Path(args.project).resolve()

    scip = load_scip(args.scip_bin, args.scip)
    docs = {d["relative_path"]: d for d in scip["documents"]}
    resolver, files = build(project, sorted(docs), args.language)
    graph = resolver.graph
    src_lines = {p: (project / p).read_text(encoding="utf-8", errors="replace").split("\n")
                 for p in files}

    defs_by_file: dict[str, list[Definition]] = defaultdict(list)
    by_line: dict[tuple[str, int], list[Definition]] = defaultdict(list)
    for d in graph.definitions.values():
        defs_by_file[d.path].append(d)
        by_line[(d.path, d.name_line - 1)].append(d)

    # SCIP symbol -> my definition (by where the index says the symbol is defined)
    symbol_def: dict[str, Definition] = {}

    def key(path: str, symbol: str) -> str:
        # `local N` is only unique within one file
        return f"{path}\0{symbol}" if symbol.startswith("local ") else symbol

    for path in files:
        for occ in docs[path]["occurrences"]:
            if not occ.get("symbol_roles", 0) & 1:
                continue
            r = occ["range"]
            cands = by_line.get((path, r[0]), [])
            line = src_lines[path][r[0]]
            word = line[r[1]:r[2] if len(r) == 3 else r[3]]
            match = [d for d in cands if d.name == word and d.kind != "module"]
            if match:
                best = min(match, key=lambda d: abs(d.name_col - r[1]))
                symbol_def[key(path, occ["symbol"])] = best

    # `from m import f` can bind `f` to a per-file `local N` alias; follow it to the real symbol
    alias: dict[str, str] = {}
    for path in files:
        at_range: dict[tuple[int, ...], str] = {}
        for occ in docs[path]["occurrences"]:
            if not occ["symbol"].startswith("local ") and not occ.get("symbol_roles", 0) & 1:
                at_range.setdefault(tuple(occ["range"]), occ["symbol"])
        for occ in docs[path]["occurrences"]:
            if occ["symbol"].startswith("local ") and occ.get("symbol_roles", 0) & 1:
                real = at_range.get(tuple(occ["range"]))
                if real is not None:
                    alias[key(path, occ["symbol"])] = real

    # ground truth edges
    truth: dict[tuple[str, str], list[tuple[str, int, str]]] = defaultdict(list)
    non_call_refs = 0
    for path in files:
        for occ in docs[path]["occurrences"]:
            if occ.get("symbol_roles", 0) & 1:
                continue
            sym = key(path, occ["symbol"])
            callee = symbol_def.get(alias.get(sym, sym))
            if callee is None or callee.kind == "constructor":
                continue
            r = occ["range"]
            line0, start = r[0], r[1]
            end = r[2] if len(r) == 3 else r[3]
            if r[0] != (r[2] if len(r) == 4 else r[0]):
                continue
            if not call_position(src_lines[path], line0, start, end):
                non_call_refs += 1
                continue
            word = src_lines[path][line0][start:end]
            if any(d.name == word for d in by_line.get((path, line0), [])):
                continue  # a redefinition (overload, `else:`) the index lists as a reference
            caller = enclosing(defs_by_file[path], line0 + 1)
            caller_id = canon(caller.id) if caller else f"{path}::<module>"
            truth[(caller_id, canon(callee.id))].append((path, line0 + 1, word))

    # my edges, restricted to what the comparison can judge
    mine: dict[tuple[str, str], set[str]] = defaultdict(set)
    merged: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    for e in graph.edges:
        callee = graph.definitions[e.callee]
        if callee.kind == "constructor":
            continue
        mine[(canon(e.caller), canon(e.callee))].add(e.label)
        merged[(canon(e.caller), canon(e.callee), e.label)].extend(e.lines)
    edge_rows = [(c, f, lb, lines) for (c, f, lb), lines in merged.items()]
    true_pairs = set(truth)

    def strongest(labels: set[str]) -> str:
        return min(labels, key=label_rank)

    # --- does the index confirm, contradict, or say nothing about each edge? -------------------
    occ_at: dict[tuple[str, int], list[tuple[str, str]]] = defaultdict(list)
    for path in files:
        for occ in docs[path]["occurrences"]:
            r = occ["range"]
            if occ.get("symbol_roles", 0) & 1 or (len(r) == 4 and r[0] != r[2]):
                continue
            sym = key(path, occ["symbol"])
            occ_at[(path, r[0])].append(
                (src_lines[path][r[0]][r[1]:r[2] if len(r) == 3 else r[3]], alias.get(sym, sym))
            )

    def status(caller: str, callee: str, lines: list[int]) -> str:
        """tp: the index has the pair; contradicted: it resolves the same call to something else;
        unjudged: it resolves nothing at that call (an untyped receiver, an unresolved import)."""
        if (caller, callee) in true_pairs:
            return "tp"
        path = graph.definitions[caller].path
        name = graph.definitions[callee].name
        for ln in lines:
            for word, sym in occ_at.get((path, ln - 1), []):
                if word == name and "\0" not in sym:
                    return "contradicted"
        return "unjudged"

    def bucket(label: str) -> str:
        if not label.startswith("ambiguous:"):
            return label
        n = int(label.split(":")[1])
        return "ambiguous:2" if n == 2 else "ambiguous:3-5" if n <= 5 else "ambiguous:6+"

    prec: dict[str, Counter[str]] = defaultdict(Counter)
    pair_status: dict[tuple[str, str], str] = {}
    amb_groups: dict[tuple[str, str, int], str] = {}
    for caller, callee, label, lines in edge_rows:
        st = status(caller, callee, lines)
        for k in {base_label(label), bucket(label)}:
            prec[k][st] += 1
            prec[k]["edges"] += 1
        old = pair_status.get((caller, callee), "unjudged")
        pair_status[(caller, callee)] = (
            "tp" if "tp" in (old, st) else "contradicted" if "contradicted" in (old, st)
            else "unjudged"
        )
        if base_label(label) == "ambiguous":
            for ln in lines:
                g = (caller, label, ln)
                amb_groups[g] = "tp" if "tp" in (amb_groups.get(g), st) else (
                    "contradicted" if "contradicted" in (amb_groups.get(g), st) else "unjudged"
                )

    # --- recall by label, and why the rest was missed ---------------------------------------
    recall_found: Counter[str] = Counter()
    missed: Counter[str] = Counter()
    missed_examples: dict[str, list[str]] = defaultdict(list)
    for pair, refs in truth.items():
        if pair in mine:
            recall_found[base_label(strongest(mine[pair]))] += 1
            continue
        caller_id, callee_id = pair
        path, line, word = refs[0]
        reason = "no call site read"
        for call in files[path].calls:
            if call.line == line and call.name == word:
                got = resolver.resolve_call(files[path], call)
                if isinstance(got, str):
                    reason = got
                else:
                    reason = "resolved elsewhere (" + got[1] + ")"
                break
        missed[reason] += 1
        if len(missed_examples[reason]) < 4:
            missed_examples[reason].append(
                f"{path}:{line} {word} -> {callee_id.split('::')[1]}"
            )
    total_truth = len(true_pairs)
    found_total = sum(recall_found.values())

    # --- the sample of functions --------------------------------------------------------------
    callees_with_callers = sorted({c for (_, c) in true_pairs if not graph.definitions[c].in_test})
    rng = random.Random(args.seed)
    sample = rng.sample(callees_with_callers, min(args.sample, len(callees_with_callers)))
    sample_rows = []
    totals: dict[str, Counter[str]] = {p: Counter() for p in POLICIES}
    per_func: dict[str, list[tuple[float, float]]] = {p: [] for p in POLICIES}
    for fid in sample:
        truth_callers = {c for (c, f) in true_pairs if f == fid}
        row: dict[str, Any] = {"function": fid, "scip_callers": len(truth_callers)}
        for pname, allowed in POLICIES.items():
            got = {
                c for (c, f), labels in mine.items()
                if f == fid and any(allowed is None or base_label(lb) in allowed for lb in labels)
            }
            tp = len(got & truth_callers)
            contra = sum(pair_status[(c, fid)] == "contradicted" for c in got)
            t = totals[pname]
            t["mine"] += len(got)
            t["tp"] += tp
            t["contradicted"] += contra
            t["truth"] += len(truth_callers)
            judged = tp + contra
            per_func[pname].append((tp / judged if judged else 1.0, tp / len(truth_callers)))
            row[pname] = {"mine": len(got), "tp": tp, "contradicted": contra}
        sample_rows.append(row)

    # --- wrong edges by callee name -----------------------------------------------------------
    fp_names: dict[str, Counter[str]] = defaultdict(Counter)
    for caller, callee, label, lines in edge_rows:
        if status(caller, callee, lines) == "contradicted":
            fp_names[base_label(label)][graph.definitions[callee].name] += 1

    if args.show_wrong:
        for c, f, lb, ln in edge_rows:
            if base_label(lb) == args.show_wrong and status(c, f, ln) == "contradicted":
                print("contradicted:", c, "->", f, "lines", ln, file=sys.stderr)
    result = {
        "project": str(project),
        "language": args.language,
        "tool": scip["metadata"]["tool_info"],
        "files": len(files),
        "definitions": len(graph.definitions),
        "truth_pairs": total_truth,
        "non_call_refs_excluded": non_call_refs,
        "edges_compared": len(edge_rows),
        "precision": {k: dict(v) for k, v in sorted(prec.items())},
        "ambiguous_call_groups": dict(Counter(amb_groups.values())),
        "recall_found_by_label": dict(recall_found),
        "recall_found": found_total,
        "missed": dict(missed.most_common()),
        "missed_examples": missed_examples,
        "sample": {
            "size": len(sample),
            "seed": args.seed,
            "policies": {
                p: {
                    **dict(t),
                    "precision_judged": (
                        t["tp"] / (t["tp"] + t["contradicted"])
                        if t["tp"] + t["contradicted"] else None
                    ),
                    "precision_lower_bound": t["tp"] / t["mine"] if t["mine"] else None,
                    "recall": t["tp"] / t["truth"] if t["truth"] else None,
                    "mean_precision_judged": sum(x for x, _ in per_func[p]) / len(per_func[p]),
                    "mean_recall": sum(y for _, y in per_func[p]) / len(per_func[p]),
                } for p, t in totals.items()
            },
            "functions": sample_rows,
        },
        "false_positive_names": {k: v.most_common(8) for k, v in fp_names.items()},
    }
    text = json.dumps(result, indent=1, default=list)
    if args.json_out:
        Path(args.json_out).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
