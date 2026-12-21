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
`.riskrated/code-graph.json` (schema `rr-code-graph` v2; v2 added `dynamic_sites` and the `string-table` label, and an older v1 file is refused with "regenerate with `rr graph build`"). The file has no timestamps and no absolute
paths, and a rebuild of the same tree is byte-identical (checked on click, requests, hono, zx).
No network, no model.

- **Definition**: id `path::Qualified.name`, file, line range, kind (function, method, class,
  module, callback), `in_test`, entry tags. Duplicate qualified names get `#N`. `path::<module>`
  holds module-level calls and is kept only if it has an edge or an entry tag.
- **Edge**: caller id, callee id, label, call-site lines. One edge per (caller, callee, label).
- **Dynamic site**: a call whose target is a string or a value the graph cannot see (`import_module(x)`,
  `getattr(o, name)`, `obj[k]()`, `eval`). Not an edge. Listed in `dynamic_sites`:
  [Dynamic calls](#dynamic-calls).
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
| `string-table` | target named by a string that comes from a table, a literal parameter or a constant the graph can read ([Dynamic calls](#dynamic-calls)); a hint, never trusted |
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
test files. `--dynamic` lists the dynamic sites that could matter. When one could, both queries end with
`WARNING: the answer may be incomplete: K dynamic call sites could reach this`.
Exit 0 ok, 2 error (unknown or ambiguous target, no graph, bad label, old graph file).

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

## Dynamic calls

Plain version: some calls name their target in a string (`importlib.import_module(name)`,
`getattr(obj, name)()`, `HANDLERS[kind]()`). Name-based resolution cannot see them, so a caller or an
entry point can be missing. The graph now records each such call, follows it when the string comes
from a table it can read, and warns when an unresolved one could change an answer. It does not
guess: a string it cannot read stays unresolved.

### What is recorded

Every call with a non-literal target, as a `dynamic_sites` row: file, line, enclosing function
(`path::<module>` at module level), kind, the expression text (cut at 120 characters), `resolution`,
`candidates` (the strings found), `sources` (table file and line) and `targets` (definition ids).
Calls with a literal name (`import_module("x")`, `getattr(m, "f")`, `globals()["f"]`, `import("./x")`,
`H["a"]()`) are not sites; the first four still get a `string-table` edge. A TypeScript
`require("./x")` is a static import and gets neither.

| Language | Kinds |
|---|---|
| Python | `import-module` (`importlib.import_module`, `import_module`), `dunder-import`, `getattr` (called or not), `globals-subscript` (`globals()[n]`, `globals().get(n)`), `eval`, `exec`, `subscript-call` (`T[k](...)`, `T.get(k)(...)`) |
| TypeScript/JS | `dynamic-import` (`import(x)`), `require`, `computed-call` (`obj[x](...)`, `this[x](...)`), `new-function`, `eval` |

`resolution`: `resolved` (every string known, all of them followed), `partial` (some strings or
targets found, something unknown), `unresolved` (nothing followed; `eval`, `exec` and `new Function`
are always this). `rr graph build` prints "N unresolved dynamic call sites in M functions" with the
split by resolution.

### The string resolver (`graph/strings.py`)

For a non-literal string argument it returns the candidate strings, where each came from (file, line,
what) and `complete`: True only if every possible value was found. Python (`ast`) and TypeScript
(tree-sitter) backends turn each file into one language-neutral description; one solver reads it.
It follows:

- (a) module- or class-level `dict`/`list`/`tuple`/`set` literals (also annotated, `{**a, **b}`,
  tuples of tuples, `T[k]`, `T.get(k)`, `.keys()/.values()/.items()`); TS object literals, arrays,
  `new Map/Set`, `as const`;
- (b) a parameter, when every call the graph resolved with a trusted label passes a literal or a
  readable table value (positional, keyword, default); one other call, `*args`, or no call at all
  makes it incomplete;
- (c) loop variables, comprehension variables and unpacking over such tables (`for k, v in T.items()`,
  `for ... of`, `Object.entries`, `forEach`);
- (d) `Enum` members and `.value`, class constants (`C.X`, `self.X`), `Literal[...]` and TS string
  unions and enums, including through a type alias, `Optional`, `keyof typeof T`, `(typeof T)[number]`;
- (e) assignment chains inside a function (`x = T[k]`, `m = FAMILIES.get(name)`, `y = x`). Every
  assignment to a name counts, with no control flow.

A key that is a known string picks one entry; an unknown key takes every entry of the table.

**Limits (all make the result incomplete, never wrong-and-complete):** no string building
(`"a." + n`, f-strings, `%`, `join`), no function return values, no data flow through objects,
attributes of non-class values, containers filled by `append`/`update`/`x[k] = v`/`+=` (a table the file
changes in place is incomplete), no cross-file mutation, no `**kwargs`, no relative import strings in
Python, no aliasing of a table through a call. Callers the graph could not resolve are invisible to
(b). Function bodies are not executed; there is no type inference beyond annotations of the kinds in (d).

### Edges and relevance

- Import kinds: edge from the enclosing function to `path::<module>` of every project module named.
  A module outside the project makes no edge and does not make the site incomplete.
- `getattr`/`globals`: the base is a module (name looked up in it, through re-exports) or a class
  (method lookup); a name found on at least one base counts as found (modules and names come from
  separate tables, so the pairs are over-approximated); a name found on none is unknown.
- `T[k](...)` / `obj[k](...)`: edges to the functions, classes (constructor) or methods the table
  holds. An unknown member name on a class (`this[Symbol.iterator]()`) is unresolved, not "every
  member".
- Attribute calls on a module bound to a local (`mod.main()` after `mod = import_module(x)`) are not
  followed.
- All of these are `string-table` edges. `string-table` ranks between `self-method` and
  `function-by-name`, is not in the trusted set and was not measured against SCIP (SCIP does not
  resolve string imports; there is no ground truth here). Use it as a hint.
- A site is relevant to a query when it is not `resolved` and sits in a file that holds the target or
  any caller on the chain, or is an import kind and the target is exported (module, public top-level
  function or class, public method of a top-level class). `reach` with 0 entry points says whether the
  graph has dynamic sites at all and how many could reach the target.

### Measured

Sites by kind and resolution. `graph build` of each tree, `[UNVERIFIED]` for anything not read.

| Project | Sites | Kinds | Resolved / partial / unresolved | `string-table` edges |
|---|---|---|---|---|
| this repo (614 files) | 15 | subscript-call 4, getattr 4, import-module 3, exec 3, eval 1 | 5 / 1 / 9 | 58 |
| click 8.2.2 | 10 | getattr 8, dunder-import 1, globals-subscript 1 | 0 / 0 / 10 | 0 |
| requests 2.32.3 | 8 | getattr 5, exec 1, import-module 1, dunder-import 1 | 2 / 0 / 6 | 0 |
| hono e85c476 | 20 | computed-call 17, dynamic-import 2, eval 1 | 0 / 0 / 20 | 3 (literal `import('./x')`) |
| zx | 3 | computed-call 2, dynamic-import 1 | 0 / 0 / 3 | 1 (literal import) |

The other label counts of click, requests and hono are unchanged from before (same numbers as the
precision tables above). Two builds of this repo and of hono were byte-identical.

- click and hono have almost nothing to resolve: click's sites are `getattr(self._stream, name)`
  proxies, a `globals()[f'_{name}']` f-string and an f-string `__import__`; hono's are
  `client.posts[':id'].comments[cmd]()` chains, `req[type]()` with a body type parameter, and
  `eval` in a test. The two resolved sites in requests import external packages (no project edge).
  So the string-table sample of project edges comes from this repo, not from click or hono.
- This repo: `rr` routes `rr <family> ...` through `_FAMILIES` + `importlib.import_module` +
  `getattr(module, entry)` (`src/riskrated/cli.py`). Without `string-table` no call edge reaches a
  family's `main` from the router. `rr graph reach src/riskrated/graph/cli.py::main` with all labels
  finds 3 entry points: `src/riskrated/cli.py::main` (console script),
  its `<module>` (main-guard) and one script, each through `string-table -> exact-local ...`.
  With `--labels exact-local,imported,self-method` it still finds 0 and prints the WARNING (the
  trusted graph does not include hints, by design).
- Sample read: all 58 `string-table` edges on this repo were compared with the tables in the source
  (more than the 30 asked for; the tables are few). 10 `baseline.py:581` edges equal the 10 plain
  functions in `_CLASSIFIERS` (the other 2 entries are closures from calls, hence `partial`); 12
  module edges and 17 `getattr` edges at `cli.py:387/394` equal the 12 `_FAMILIES` modules, `main` on
  each and `check_main` on the 5 `_CHECK_GATES` modules; 3 at `plan/cli.py:258` equal
  `_SUBCOMMANDS`; 15 at `collectors.py:751` equal `COLLECTORS`; 1 literal `import_module` in the
  trace plugin goes to the runtime module in the same folder. All 58 matched. The `getattr` pairs are a
  cross product of module and name (the resolver keeps no pairs); here the product matched the real
  pairs only because `check_main` exists only on the gate modules. A repo whose modules all define
  both names would get extra edges `[UNVERIFIED]` on a larger project.
- One wrong-edge bug was found by the zx run and fixed: a class `this[Symbol.iterator]()` was resolved
  to every member of another class; there is a test for it.
- Not measured: precision of `string-table` on other projects; the 4 unresolved `getattr` sites on
  this repo are data-object field access (`getattr(obj, k)`), not dispatch.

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
- **Dynamic dispatch.** Invisible to SCIP and, by name, to the graph; the graph now records the sites
  and follows string tables ([Dynamic calls](#dynamic-calls)). On this repository (`rr graph build
  --root .`, 601 files, 17,497 edges), `rr graph reach src/riskrated/draft/languages.py::is_test_path
  --depth 8 --labels exact-local,imported,self-method` finds 0 entry points: `rr` reaches its command
  families through `importlib.import_module` on a string. With all labels it finds one, via an
  `ambiguous:2` edge from a script. A caller or entry-point count of zero means "none found", not
  "none". Since `string-table` the all-label query finds the entry points of `rr` for the family
  modules; the trusted-label query still finds none and says so with the WARNING.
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
| `string-table` | **Hint only.** Never in a count or a score. Edges on this repo were all correct when read against the source tables (58/58); not measured against SCIP or on other projects. |
| `function-by-name` | Not until measured `[UNVERIFIED]`. |
| `method-by-name` | **No for counts.** 9-79% right. May be shown as "possible caller", marked as a guess. |
| `ambiguous:N` | **No.** 6-15% right. Hints in a human-read list only, never in a score or a gate. |

Always report the weakest label on a chain (`Reached.weakest`); `--labels exact-local,imported,self-method`
gives the safe graph. Do not read "no entry point reaches X" as "X is unreachable"
(dynamic dispatch above).

## Limits

Python and TypeScript/JavaScript only (Rust and Go are not covered). No type inference beyond
`self`/`this`/`super` and imports. No override or interface awareness (a `self.m()` goes to the
class's own or inherited `m`, never to a subclass override). Dynamic calls are only followed through readable string tables (limits in
[Dynamic calls](#dynamic-calls)); callbacks stored in variables or attributes are not. TypeScript `.tsx`/`.jsx` support was not checked against SCIP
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

Dynamic calls: `rr graph build --root . --dynamic`, then `rr graph reach
src/riskrated/graph/cli.py::main`; same for the click and hono clones above.

Tests: `.venv/bin/pytest tests/graph` (invented fixtures: each label, transitive callers, entry
points, cycles, recursion, each dynamic kind, each string source, the CLI).
