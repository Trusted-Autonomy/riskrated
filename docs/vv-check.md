# `rr vv check`: static cross-check of `vv:` tags

`rr vv check` checks the `// vv:` tags in your code against the register, requirements, decisions lock and a static call index. It is for developers and auditors.

Tag format: [vv-tags.md](vv-tags.md).

```python
# vv: row:FIN-01, dec:app/pricing.py::discount::1#v2
def test_member_without_coupon_gets_no_discount():
    ...
```

```bash
rr vv check --config riskrated.toml
```

- **Reads:** tags, register, requirements, lock, static call index. It never runs a test or imports project code.
- **Clean (exit 0):** the tags are consistent with the other files.
- **Does not prove** the tests are good. Reaching the code means the test can call it, not that it asserts anything.

riskrated reports evidence against checks you state. It is not a compliance or certification tool.

Technical detail below.

## What it checks

**(a) Resolution.** `row:`, `req:` and `dec:` ids must exist in the register, requirements and lock. Harness ids (`D8`, `P12.read`) must be in the spec catalogue, if configured. Errors carry `path:line:col`.

**(b) Vector claims.** `dec:ID#vN` (or a harness id bound to a vector) is looked up in the lock: exists, selected, feasible, which independence pairs. Without a vector it is a decision-level claim. A Rust `mcdc_table!` row literal (`s1 => [true, false] => true`) is evaluated against the bound decision with riskrated's own evaluator.

**(c) Static reach.** `rr map`'s static machinery asks whether a Python test tagged for a row or decision reaches its implementation. If not: *suspect tag*. Rust and TypeScript tests are not assessed.

**(d) Hygiene.** Orphans (decision gone, or `source_hash` differs from the pin), duplicate claims, and untagged items that `[vv] require` asks for.

## Finding codes

Errors unless noted. `--fail-on warn` fails on warnings.

- Resolution: `dead-id` (harness id in no spec/plan), `unresolved-id`, `orphan-decision`, `stale-decision`, `pin-mismatch` (`@hash` differs from the lock), `unknown-vector`.
- Vectors and rows: `vector-not-feasible` (warn), `row-arity-mismatch`, `row-literal-disagrees` (wrong expected outcome), `row-alignment-assumed` (info), `vector-mismatch` (Rust row tagged `dec:ID#vN` realises another vector).
- Binding: `unbound-id` (warn; info with no register/lock), `harness-ids-unchecked` (warn: no catalogue, no binding).
- Reach: `suspect-tag` and `weak-reach` (below `min_strength`), both per `[vv] suspect` (warn by default); `reach-not-assessed` (info); `reach-index-failure` (warn: file not indexed).
- Duplicates and coverage: `duplicate-claim` (warn), `duplicate-vector-claim` (info), `untagged-row` / `-decision` / `-requirement` (per `[vv] require`), `unclaimed-vector` (info; error if `require` has `vectors`), `pair-half-claimed` (warn).
- Harness trace rules: `bad-plan-id`, `uncovered-id`, `unknown-scope-id`.
- Tag text: `ignored-marker` (marker-looking text in a string, docstring or block comment; rewrite it), `uncollected-test` / `skipped-test` (Python tag on a test pytest does not collect / skips: not counted).
- From `rr vv compare` ([vv-compare.md](vv-compare.md)): `polarity-conflict` (error), `polarity-unverified` (warn), `harness-disagrees` (error).

Exit: 0 clean, 1 findings at or above the fail level, 2 tool or configuration error (including a missing explicit `--config`).

Without `--config`, `./riskrated.toml` is used when present. Other flags: `--format text|json|md`, `--out FILE`, `--verbose` (print info findings), `--limit N` (cap printed text findings), `--no-reach` (skip check (c)).

## Configuration

`[vv]` in `riskrated.toml` (all keys: docstring of `src/riskrated/vvtags/settings.py`): `roots`, `source_roots`, `exclude`, `languages`, `lock`, `lock_root`, `spec`, `plan_ids`, `scope`, `harness`, `min_strength`, `require`, `require_min_score`, `suspect`, `fail_on`, and the `[vv.bind]` table.

- Unknown keys are errors. Flags override the file.
- With no config file it runs standalone: shapes and the harness's trace rules only.
- `rr check vv` is not in `rr check all` or the baseline: the format is provisional (`SCHEMA_STATUS = "provisional"`).

## Limits of the static reach

Same as `rr map` ([how-it-maps-tests.md](how-it-maps-tests.md)): Python only, syntactic. Dynamic dispatch, autouse fixtures, monkeypatching, mocks and calls through data are missed. A missing link is a suspicion, so `suspect-tag` warns by default. Row-literal evaluation and vector lookups are exact. The reach verdict is not.

Rust and TypeScript tags resolve like Python tags, with no reach check. `rr vv compare` ingests the harness's `mcdc_table!` tables ([vv-compare.md](vv-compare.md)). That is independent only if someone other than the code's author wrote them (with one human, it is not). Analyzer extraction errors are invisible to it. Every output prints both caveats.

## What the default settings let through

What still exits 0:

- A Python test tagged for code it never reaches: warning only. Fail on it with `--suspect error` (or `[vv] suspect = "error"`) or `--fail-on warn`.
- A harness id with no `[vv].spec` and no binding is only shape-checked, so a mistyped id passes. `harness-ids-unchecked` gives the count.
- Python tags on uncollected tests (method of a class that is neither `Test*` nor a `unittest.TestCase`, nested function, `pytest.param` constant no collected decorator uses) or unconditionally skipped ones (`@pytest.mark.skip`, `@unittest.skip`) are errors. A conditionally skipped test (`skipif`) is not detected.
