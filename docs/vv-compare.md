# `rr vv compare`: the Rust harness against the decision lock

`rr vv compare` compares the decision tables the Rust workspace's MC/DC harness emits with the decisions lock (the solver's recorded output). It is for developers and auditors.

```bash
rr vv compare harness.json --lock riskrated.decisions.lock
```

- **Reads:** a harness JSON file (`rr-vv-harness/1`) and the lock. It never calls the solver: it evaluates the lock's expression itself.
- **Passes (exit 0)** when no harness decision disagrees with the lock.
- **Does not prove** either side is right ([details](#what-agreement-does-not-mean)).

riskrated reports evidence against checks you state. It is not a compliance or certification tool.

Technical detail below.

## What agreement does not mean

- Independent only if someone other than the code's author wrote the tables. With one human, read agreement as "not independent".
- **Analyzer extraction errors are invisible here.** The lock's expressions come from riskrated's own analyzer, so a missed condition or mis-read operator compares as right.
- Every output states both caveats and the emitter. A `hand-emitted` document is a transcription.

## Exchange format `rr-vv-harness/1`

Unknown keys are errors. Code: `riskrated.vvtags.exchange`.

```json
{"format": "rr-vv-harness/1",
 "emitter": {"name": "example-harness", "version": "0.1.0", "source": "..."},
 "decisions": [{
    "id": "example::shape_negated::shape_negated",
    "name": "d8_shape", "source": {"file": "src/shapes.rs", "line": 281},
    "conditions": ["r", "l", "p", "f"],
    "truth_table": "0001000100010111",
    "table_hash": "sha256:...",
    "criterion": "unique-cause",
    "rows": [{"label": "s1", "tag": "D8.S1", "values": [true, true, false, false], "expected": true}],
    "class": "A",
    "riskrated": {"decision": "src/app.py::decide::1", "condition_map": {"r": "A"}}
 }]}
```

- `conditions` order is the order of every `values` array.
- `truth_table` has `2^n` characters (`n` at most 16). Character `k` is the decision's value where condition `j` is `(k >> j) & 1`.
- Rows are full booleans (no "not evaluated" cell). `tag`, `table_hash` (checked when present) and `riskrated.*` hints are optional.

### How decisions are matched

`mcdc_table!` never parses the expression, and `source_hash` hashes language-specific text, so Rust and Python hashes cannot agree. The match uses the **truth table**, hashed with the harness's canonical JSON (sorted keys, no whitespace):

```text
table_hash = "sha256:" + hex(sha256(canonical_json({"n": n, "table": "<bits>"})))
```

The Rust emitter and `riskrated.vvtags.exchange.table_hash` agree. Consequences:

- **A table identifies a function, not a place.** In a non-public backend service package, 113 decisions shared the table of `A and B`. `ambiguous-match` reports it. Bind with `--bind ID=LOCK-ID`, `[vv.bind]` or `riskrated.decision`.
- **Names differ.** Compare finds the condition order (alignment) where tables agree. If several fit, it takes the one realising the most required vectors (`alignment-ambiguous`, info). Pin it with `riskrated.condition_map`.
- **Polarity.** The lock keeps `not f` as condition `f` under a `not` node (analyzer `python-ast-v3`). A truth table cannot tell an atom from its negation, so for each condition in the lock only under a `not`, names also decide:
  - Harness condition `f` mapped to the lock's `f`: `polarity-verified` (info).
  - Named `f`, but the tables agree only as `not f`, or no agreeing alignment maps them: `polarity-conflict` (**error**, `disagree`), plus `different-function` for a wrong-polarity table.
  - No harness condition has the atom's name: `polarity-unverified` (**warn**). Check by hand.

Only the first `MAX_FLIPPABLE` (4) negated atoms are probed. Negated compounds (`not (a and b)`) and comparisons (`a != b`) are unchecked. Locks from analyzers older than `python-ast-v3` have no recognised negated atoms.

## What is compared

Per matched decision:

1. The document against itself: rows vs truth table, hash, a unique-cause pair per condition.
2. Tables must agree under some alignment, else `different-function` (error) with the first differing assignment.
3. The lock's required vectors (T/F/U) against the rows. Reports: unrealised vectors (`rr-vector-not-exercised`, warn) and realised independence pairs (`harness_independence_pairs` in the JSON).
4. Notes only: `model-difference` (unique-cause vs masking), `coupling-invisible-to-harness` (lock says `shared-variable`/`value-coupled`, harness assumes free conditions), `row-count-differs`.

Statuses: `agree`, `agree-with-notes`, `disagree` (any error), `unmatched`.

```text
rr vv compare HARNESS.json --lock LOCK [--bind ID=LOCK-ID]... [--strict] [--format text|json|md] [--out FILE] [--verbose]
```

Exit: 0 no `disagree`; 1 any `disagree` (`--strict`: also any `unmatched`); 2 tool or configuration error.

## Emitting from the Rust side

An emitter for `mcdc_table!` was checked against a non-public Rust workspace; its patch and run record are not here [raw record withheld: derived from a non-public codebase]. Limits of any emitter:

- A macro lacks the spec id, so decisions are `module_path::name` and `[vv.bind]` spec-id keys never match (only emitted ids do). Bind with `--bind EMITTED-ID=LOCK-ID` or `riskrated.decision`.
- A macro cannot see row tags (`// vv: D8.S1`), so it never writes the row `tag`; Rust row tags are checked against the spec catalogue only. If an emitter sets `tag`, `rr vv check` resolves it to the lock vector the row realises.
- A macro expanding only unit tables misses integration-test rows: add one call per such test.
- A test added per table changes test counts (mutation gates).

## Not covered

- TypeScript tables.
- Any harness other than Rust's `mcdc_table!`.
- Structural equality of decision expressions.
- The MC/DC tests of a non-public backend service code base, compared once by hand.
