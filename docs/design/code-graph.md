# Code graph for impact and scope (spike)

**Status: experimental, opt-in.** `rr graph build|callers|reach` builds a call graph of Python and
TypeScript/JavaScript by name, labels every edge with how it was resolved, and answers "who calls
this" and "which entry points reach this". Nothing reads it yet: no gate, `rr scan --impact`
or `rr draft groom` changed.

**Result in one paragraph.** Checked against SCIP indexes on three open-source projects, the three
labels that need no guessing (`exact-local`, `imported`, `self-method`) were right on 97-100% of the
edges the index could judge and found 82-97% of the calls the index sees. The two name-guess
labels were not safe: `method-by-name` was right on 9-79% of judged edges and `ambiguous:N` on 6-15%.
Feed only the first three into impact or scope scoring; show the rest as hints, never as counts.

## Model

`rr graph build` reads the files `rr scan` reads ([folders](../folders.md)), parses them (Python:
stdlib `ast`; TypeScript/JavaScript: tree-sitter, `pip install 'riskrated[typescript]'`) and writes
`.riskrated/code-graph.json` (schema `rr-code-graph` v1). The file has no timestamps and no absolute
paths, and a rebuild of the same tree is byte-identical (checked on click, requests, hono, zx).
No network, no model.

- **Definition**: id `path::Qualified.name`, file, line range, kind (function, method, class,
  module, callback), `in_test`, entry tags. Duplicate qualified names get `#N`. `path::<module>`
  holds module-level calls and is kept only if it has an edge or an entry tag.
- **Edge**: caller id, callee id, label, call-site lines. One edge per (caller, callee, label).
- **Dropped calls** make no edge and are counted by reason in `stats.no_edge_by_reason`:
  `builtin`, `external-import`, `external-receiver`, `literal-receiver`, `shadowed-callable`,
  `import-unresolved`, `no-project-definition`, `class-without-constructor`, `external-base`,
  `method-not-found`.
- A class call resolves to `__init__` / `constructor`. Decorator calls belong to the enclosing scope.

### Labels, strongest first

| Label | Meaning |
|---|---|
| `exact-local` | bare name (or `Class.name`) bound in the same file or an enclosing scope |
| `imported` | name bound by an import (relative, absolute, alias, star, re-export through `__init__` or `export *`) to a project definition |
| `self-method` | `self.m()` / `this.m()` / `super().m()`, found on the class or its project bases |
| `function-by-name` | bare name, no binding, exactly one project function of that name |
| `method-by-name` | `x.m()` with unknown `x`, exactly one project method named `m` |
| `ambiguous:N` | `x.m()` with unknown `x` and N>1 candidates; one edge per candidate |

### Entry points

Tagged on a definition, each `declared` (from config) or found in code:
`route-decorator`, `command-decorator`, `route-registration` (TS `app.get(path, fn)`; an inline
function becomes a callback definition), `route-convention` (Next-style `route.ts` verbs),
`route-file` (public functions in files matching `[routes].globs`; declared), `console-script`
(`[project.scripts]`; declared), `main-guard` (`if __name__ == "__main__"`, on `<module>`).

### Queries

`callers TARGET --depth N`: breadth-first, each caller once at its shortest distance. Between equal
distances the chain whose weakest edge is strongest wins. `reach TARGET`: the entry points among the
callers (the target itself at depth 0 if it is one). Cycles and recursion terminate; the target is
never its own caller. `--labels` keeps only edges of those base labels; `--no-tests` drops callers in
test files. Exit 0 ok, 2 error (unknown or ambiguous target, no graph, bad label).

## Measured precision and recall

Ground truth: SCIP indexes (scip-python 0.6.8, scip-typescript 0.6.2). SCIP is a static, typed
resolver, not runtime truth; it is the best offline reference available here.
Harness: `scripts/code_graph_eval.py`. For every SCIP reference in call position (`f(`, `@f`,
tagged template, `f<T>(`) it takes (enclosing definition, referenced definition) as the truth set T.
Each graph edge is then **tp** (in T), **contradicted** (SCIP resolves the same call elsewhere) or
**unjudged** (SCIP resolves nothing there, often an untyped receiver). Precision is reported on
judged edges (tp / (tp + contradicted)) and as a lower bound (unjudged counted wrong).
Constructor edges are excluded on both sides. The harness reads only files SCIP indexed.

| Project (commit) | Indexed files | Definitions | Truth pairs T | Graph edges compared |
|---|---|---|---|---|
| click 8.2.2 (`f7cdff5`), Python | 61 | 1398 | 1417 | 3201 |
| requests 2.32.3 (`0e322af`), Python | 36 | 676 | 339 | 1099 |
| hono HEAD (`e85c476`), TypeScript, `tsconfig.build.json` (no tests, no `.tsx`) | 157 | 695 | 841 | 1344 |

### Edge precision by label (all edges, judged / lower bound)

| Label | click edges | click prec | requests edges | requests prec | hono edges | hono prec |
|---|---|---|---|---|---|---|
| `exact-local` | 171 | 97.1% / 97.1% | 54 | 98.1% / 96.3% | 438 | 100% / 100% |
| `imported` | 836 | 99.9% / 99.9% | 279 | 100% / 72.4% | 262 | 100% / 100% |
| `self-method` | 165 | 100% / 100% | 76 | 100% / 100% | 38 | 100% / 100% |
| `function-by-name` | 0 | n/a | 0 | n/a | 0 | n/a |
| `method-by-name` | 251 | 79.1% / 63.3% | 162 | 8.9% / 3.1% | 222 | 20.4% / 20.3% |
| `ambiguous:N` | 1778 | 14.5% / 5.1% | 528 | 5.6% / 0.9% | 384 | 15.4% / 14.8% |

Counts behind it (tp / contradicted / unjudged): click `exact-local` 166/5/0, `imported` 835/1/0,
`method-by-name` 159/42/50, `ambiguous` 91/537/1150. requests `exact-local` 52/1/1, `imported`
202/0/77, `method-by-name` 5/51/106, `ambiguous` 5/85/438. hono `exact-local` 438/0/0,
`imported` 262/0/0, `method-by-name` 45/176/1, `ambiguous` 57/313/14.

The 77 unjudged requests `imported` edges are mostly in tests, where scip-python leaves
`from requests.utils import x` as an unresolved local symbol; the 100% judged figure is the better
reading there. The click `exact-local` contradictions are of the kind under "Failure patterns" (three read in the source; not all five checked) `[UNVERIFIED]`.
`function-by-name` never fired in these edge sets (hono's full-repo build has 3 of them; none were
in the compared files), so it is **unmeasured** `[UNVERIFIED]`.

`ambiguous:N` by candidate count (tp of edges): click 2: 13 of 54, 3-5: 61 of 1471, 6+: 17 of 253.
requests 2: 2 of 110, 3-5: 3 of 400, 6+: 0 of 18. hono 2: 47 of 154, 3-5: 7 of 122, 6+: 3 of 108.
Even two candidates are right less than half the time.

### Recall: share of T found, cumulative by strongest matching label

| Through label | click | requests | hono |
|---|---|---|---|
| `exact-local` | 11.7% | 15.3% | 52.1% |
| + `imported` | 70.6% | 74.9% | 83.2% |
| + `self-method` | 82.3% | 97.3% | 87.8% |
| + `method-by-name` | 93.5% | 98.5% | 93.1% |
| + `ambiguous` (everything) | 99.6% (1411/1417) | 100% (339/339) | 99.9% (840/841) |

Recall of "everything" is high because `ambiguous` lists every same-name candidate; it says nothing
about usefulness. The 6 click misses: 5 calls SCIP resolved to a different definition of the same name (I read
three in the source: conditional redefinitions and same-name nested functions), 1 call through a
test class whose base class is outside the project. The hono miss: a call site the harness could
not read (`middleware/method-override/index.ts:105`).

### Sample check: callers of 60 random functions (depth 1)

Per language, 60 functions drawn at random (seed 7) from callees with at least one SCIP caller outside
test files. Compare the graph's caller set with SCIP's, by policy (which labels are kept):

| Policy | click P / R | requests P / R | hono P / R |
|---|---|---|---|
| all labels | 85.6% / 100% | 97.4% / 100% | 91.5% / 100% |
| `exact-local` + `imported` | 100% / 85.5% | 100% / 61.1% | 100% / 75.4% |
| + `self-method` | 100% / 91.5% | 100% / 95.6% | 100% / 83.9% |
| + `method-by-name` | 95.2% / 97.7% | 100% / 97.3% | 100% / 89.0% |

P is judged precision (tp / (tp + contradicted)). Lower bounds with unjudged counted wrong, "all
labels": click 57.7%, requests 40.1%, hono 90.8%. **Bias:** the sample only has functions that do
have callers, so it cannot show wrong edges into functions with none, and it favours unique names.
That is why `method-by-name` looks safe here (95-100%) but is 9-79% over all edges above. Trust the
edge table for that label, not the sample.

## Failure patterns

- **Same-name methods.** The main source of wrong edges. Contradicted `ambiguous` edges by method
  name: click `invoke` 104, `write` 96, `to_info_dict` 84, `convert` 52; requests `get` 42, `close` 28;
  hono `add` 105, `match` 102, `toString` 45.
- **Project method named like a stdlib or builtin method.** An unknown receiver that is really a
  `dict`, `list`, `Map` or file gets linked to the one project method of that name
  (`method-by-name`). hono `map` 48, `get` 42, `forEach` 38, `set` 35; click `read` 19, `update` 14;
  requests `set` 17, `items` 11, `update` 10.
- **Conditional and duplicate definitions.** click `_get_windows_console_stream` and
  `auto_wrap_for_ansi` are defined under `if WIN` / `else`; the graph and SCIP pick different
  variants. Same-name nested functions (click `Group.command.decorator` vs
  `result_callback.decorator`): by reading the source the graph was right and scip-python chose the
  other; the cause on the scip-python side is unknown.
- **Dynamic dispatch.** Invisible to both the graph and SCIP. On this repository (`rr graph build
  --root .`, 601 files, 17,497 edges), `rr graph reach src/riskrated/draft/languages.py::is_test_path
  --depth 8 --labels exact-local,imported,self-method` finds 0 entry points: `rr` reaches its command
  families through `importlib.import_module` on a string. With all labels it finds one, via an
  `ambiguous:2` edge from a script. A caller or entry-point count of zero means "none found", not
  "none".
- **Re-exports.** Handled for `from .x import y` through `__init__` chains, `import as`, star imports
  and TS `export { } from` / `export *`: hono `imported` was 262/262 with barrel files. Not handled:
  TS `paths` aliases and bare-package imports (counted as `import-unresolved`; 340 in hono's full
  build).
- **Decorators.** Decorator calls are edges from the enclosing scope. Objects that a decorator turns
  into something else (a click `Command`, a framework `app.get`) are not modelled: `@cli.command()`
  resolves `cli` to the decorated function. The effect was not measured separately `[UNVERIFIED]`.
- **Entry points** have no ground truth here. They are heuristics; on libraries they are noisy
  (click: 376 tagged, mostly test fixtures; hono full build: 1177). Their accuracy is
  `[UNVERIFIED]`.
- **SCIP limits found.** scip-python leaves some test imports unresolved and says nothing about
  untyped receivers, so 438 of requests' 528 `ambiguous` edges are "unjudged" rather than wrong.

## Recommendation

| Label | Use for impact or scope scoring? |
|---|---|
| `exact-local`, `imported`, `self-method` | **Yes.** 97-100% on judged edges in all three projects; no wrong edge in `self-method` anywhere. Together they find 82-97% of the calls SCIP sees (3-18% missed), so treat counts as a floor. |
| `function-by-name` | Not until measured `[UNVERIFIED]`. |
| `method-by-name` | **No for counts.** 9-79% right. May be shown as "possible caller", marked as a guess. |
| `ambiguous:N` | **No.** 6-15% right. Hints in a human-read list only, never in a score or a gate. |

Always report the weakest label on a chain (`Reached.weakest`); `--labels exact-local,imported,self-method`
gives the safe graph. Do not read "no entry point reaches X" as "X is unreachable"
(dynamic dispatch above).

## Limits

Python and TypeScript/JavaScript only (Rust and Go are not covered). No type inference beyond
`self`/`this`/`super` and imports. No override or interface awareness (a `self.m()` goes to the
class's own or inherited `m`, never to a subclass override). No `getattr`, `importlib`, callbacks
stored in variables or attributes. TypeScript `.tsx`/`.jsx` support was not checked against SCIP
(hono's build config excludes `.tsx`) `[UNVERIFIED]`. Two projects per language class, 60-function
samples and one SCIP version each: figures are measurements of those runs, not guarantees.
A JavaScript project and a C/Java project were not measured.

## Reproduce

Tools (npm, into `/tmp/rr-graph-eval/tools`; `scip` CLI from the sourcegraph/scip v0.10.0 release):

```
npm install --prefix /tmp/rr-graph-eval/tools @sourcegraph/scip-python @sourcegraph/scip-typescript
git clone --branch 8.2.2 https://github.com/pallets/click /tmp/rr-graph-eval/click
git clone --branch v2.32.3 https://github.com/psf/requests /tmp/rr-graph-eval/requests
git clone https://github.com/honojs/hono /tmp/rr-graph-eval/hono && git -C /tmp/rr-graph-eval/hono checkout e85c476
uv venv /tmp/rr-graph-eval/click-venv && uv pip install -p /tmp/rr-graph-eval/click-venv -e /tmp/rr-graph-eval/click
uv venv /tmp/rr-graph-eval/req-venv && uv pip install -p /tmp/rr-graph-eval/req-venv -e /tmp/rr-graph-eval/requests
```

Indexes:

```
cd /tmp/rr-graph-eval/click && PATH=/tmp/rr-graph-eval/click-venv/bin:$PATH \
  /tmp/rr-graph-eval/tools/node_modules/.bin/scip-python index . --project-name click \
  --project-version 8.2.2 --output /tmp/rr-graph-eval/click.scip
cd /tmp/rr-graph-eval/requests && PATH=/tmp/rr-graph-eval/req-venv/bin:$PATH \
  /tmp/rr-graph-eval/tools/node_modules/.bin/scip-python index . --project-name requests \
  --project-version 2.32.3 --output /tmp/rr-graph-eval/requests.scip
cd /tmp/rr-graph-eval/hono && /tmp/rr-graph-eval/tools/node_modules/.bin/scip-typescript index \
  tsconfig.build.json --no-progress-bar --output /tmp/rr-graph-eval/hono.scip
```

Comparison (from the riskrated checkout; prints a summary, `--json-out` keeps every count;
`--show-wrong LABEL` lists the contradicted edges of one label):

```
.venv/bin/python scripts/code_graph_eval.py --project /tmp/rr-graph-eval/click \
  --scip /tmp/rr-graph-eval/click.scip --scip-bin /tmp/rr-graph-eval/bin/scip \
  --language python --sample 60 --seed 7 --json-out /tmp/rr-graph-eval/click-eval.json
# same for requests (python) and hono (typescript)
```

Tests: `.venv/bin/pytest tests/graph` (invented fixtures: each label, transitive callers, entry
points, cycles, recursion, the CLI).
