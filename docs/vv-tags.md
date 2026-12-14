# `vv:` tags

A `vv:` tag is a comment that says "this test (or MC/DC table row) is evidence for that id". It is for developers.

```python
# vv: row:FIN-01, req:REQ-12
def test_total_is_rounded():
    ...
```

- `rr vv scan` lists tags and tag errors ([Commands](#commands)).
- `rr vv check` checks them against the register, requirements and lock ([vv-check.md](vv-check.md)).
- `rr vv compare` compares Rust harness tables with the lock ([vv-compare.md](vv-compare.md)).

A tag is a person's claim. Nothing verifies the test is good.

riskrated reports evidence against checks you state. It is not a compliance or certification tool. Status: provisional.

The format comes from the Rust workspace's MC/DC harness. The older `mcdc: ID vN` marker of `rr scan decisions` is separate.

Technical detail below.

## Grammar

```text
tag      := MARKER  item ("," item)*
MARKER   := "// vv:"      Rust (.rs), TypeScript (.ts, .tsx)
          | "# vv:"       Python (.py)
item     := harness-id | "row:" NAME | "req:" NAME | "dec:" LOCK-ID ["@" HEX8-64] ["#" "v" DIGITS]
harness-id := ("P" | "D") DIGITS ["b"] ("." IDENT)*          D8   D8.S1   P12.read   D1.C6.T1
```

Items are trimmed. Case-sensitive.

**Where a tag counts:**

- **Rust, TypeScript:** a comment on an `mcdc_table!` row line (`=> [` before it), or above a test, skipping blank lines, `//` comments, `#[...]` attributes. Tests: `#[test]` `fn`, `fn test_*`, a `fn` line containing ` in ` (proptest), TypeScript `it(`, `test(`, `it.each`.
- **Python:** above a `test*` function or method, a `Test*` class, or a `pytest.param(...)` row, skipping blank lines, comments and decorators.
- Unattached: `detached-tag`.

### Example

```rust
// vv: D8.S1, P12
#[test]
fn self_approval_is_refused() { ... }

mcdc_table! {
    name: d8, conditions: [r, l, p, f], decision: r && (l || (p && !f)), check: check,
    rows: {
        s1 => [true, true, false, false] => true,   // vv: D8.S1
    }
}
```

## Id forms

| Form | Resolved against | Meaning |
|---|---|---|
| `D8`, `P12` | Spec catalogue (`[vv] spec`, `plan_ids`), `[vv.bind]` | Decision or property of the Rust workspace spec. |
| `D8.S1`, `P12.read` | As above | Row or facet. A tagged child also covers its ancestors. |
| `row:FIN-01` | `[register]` | Register row. |
| `req:REQ-12` | `[requirements] path` | Requirement. |
| `dec:ID` | Decisions lock | `path::function::ordinal`, e.g. `src/shop/rules.py::can_ship::1` |
| `dec:ID#v3` | Selected vectors | The test produces vector `v3`. |
| `dec:ID@3fa9c2d1` | `source_hash` | Pin. A changed hash makes the tag stale. |

A harness id binds in this order: `[vv.bind]`; the exchange file's `riskrated.decision` hint; nearest ancestor (`D8.S1` inherits `D8`'s, decision-level only, never a vector claim). Unbound is `unbound-id` (warning; info in standalone mode), still checked against the spec catalogue.

**Criticality.** The harness classes modules A/B/C; riskrated scores rows. There is no conversion. List class A items under `[vv] require = ["rows", "decisions", "vectors"]`. `require_min_score` limits "every row needs a tag" to rows at or above a score.

**Vector ids are fragile.** A re-solve can renumber `v1..vN`. `@hash` makes a changed decision stale.

## Errors (fail closed)

Every error carries `path:line:col`.

- `near-miss-marker`: `//vv:`, `// VV:`, `// vv :`, `#vv:` (the harness ignores these).
- `empty-tag`: no ids. `empty-item`: `a,,b` or trailing comma. `malformed-id`: fits no id shape. `duplicate-id-in-tag`: one id twice. `detached-tag`: attached to no test, row or `pytest.param`. `unparseable-source`: Python file does not parse. `unreadable-file`: not UTF-8.
- `ignored-marker`: marker-looking text in a string, docstring or block comment, or before a `*/` on the same line. The harness counts it, the compiler does not. Rewrite it.
- `uncollected-test`: Python tag on a test pytest would not collect (non-`Test*`/`TestCase` class method, nested function). `skipped-test`: unconditionally skipped.

The scanner reads text only. It imports and runs nothing.

## Differences from the Rust workspace harness

- **Ids.** The harness accepts any text and reports unknown ids `DEAD`. riskrated rejects non-id text and adds `row:`, `req:`, `dec:`, which `vv-trace` calls `DEAD`. Keep them out of trees it gates.
- **Near-misses** and **markers in strings, docstrings and block comments** (`/* // vv: P1 */`) are errors. The harness counts the latter; `rr vv trace` keeps that.
- **Python** tags count only on tests pytest collects (`test*` functions, `test*` methods of `Test*` and `unittest.TestCase` classes), not skipped ones. A `pytest.param(...)` row counts inside a collected test's decorator or a constant it names. Files are read as `utf-8-sig`.
- **`rr vv trace`** ports the harness's trace tool. On the Rust workspace's own tree it printed byte-identical output [raw record withheld: derived from a non-public codebase]. It splits lines on `\n` only, trims ids with Rust's `trim` (U+001C to U+001F are *not* whitespace there), sends `UNKNOWN-PARENT` to stdout, treats a non-UTF-8 plan or scope file as empty, and exits 2 on a non-UTF-8 spec. Not ported: `--matrix`.
- **TypeScript regex literals** are recognised heuristically (after `( , = : [ ! & | ? { } ;`, a line start, or `return`). Odd constructs may confuse the lexer; the failure is a missed tag.

## Commands

```text
rr vv scan  [--root DIR] [--roots D...] [--languages L...] [--json]
rr vv check [--config riskrated.toml] [--lock ...] [--spec ... --plan-ids ... --scope ...]
            [--harness harness.json] [--require rows decisions vectors requirements]
            [--suspect warn|error|off] [--fail-on error|warn] [--no-reach]
            [--format text|json|md] [--out FILE] [--verbose] [--limit N]
rr vv compare HARNESS.json --lock LOCK [--bind ID=LOCK-ID]... [--strict] [--format text|json|md]
rr vv trace [--spec ... --plan-ids ... --scope ... --root DIR...]
rr check vv ...            # same as rr vv check; not part of `rr check all`
```

`--languages`: `python`, `rust`, `typescript`. Exit: 0 clean, 1 findings at or above the fail level, 2 tool or configuration error.

## Status

The `[vv]` table, the JSON schemas (`rr-vv-check`, `rr-vv-compare/1`, `rr-vv-harness/1`) and finding codes are provisional (`SCHEMA_STATUS = "provisional"`). The Rust harness comparison is independent only if someone other than the code's author wrote the harness tables. With one human on the project, it is not. Analyzer extraction errors are invisible to it: the lock's expressions come from riskrated's own analyzer. Every `rr vv check` and `rr vv compare` output prints both and the emitter name.
