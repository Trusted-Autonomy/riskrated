# How RiskRated scans code: decisions, vectors and the lock

This is for you if you want to know which boolean decisions your code has and which tests would prove
each condition matters. Run `rr scan decisions DIR`. It reads source only. It runs no tests, so it
cannot say whether any test covers a decision (that is `docs/how-it-traces.md`).

A **decision** is a boolean expression with at least one `and` / `or` (or a chained comparison). A lone
`if x:` is not one. Example:

```python
if user.active and (user.admin or user.owner):   # one decision, three conditions: A, B, C
    grant()
```

`rr scan decisions` prints, per decision: its id, the conditions, the minimal set of test vectors (one
row of `T`/`F` per test you need), and the vectors that cannot happen. `rr scan --update` writes those
into a **lock** (`riskrated.decisions.lock.json`); `rr scan --check` fails when code and lock disagree.

It does not: run your code, certify anything, or produce a risk score. riskrated reports evidence
against checks you state. It is not a compliance or certification tool. Status: lockfile and decision
schemas are **provisional v1** (the freeze needs two human raters).

Technical detail below.

## 1. What is read

| Item | Rule |
|---|---|
| Python | `*.py` files under the path you give |
| other languages | read only when enabled: `--languages python,rust,typescript,c,cpp` or `[scan] languages` (strict config table). Install, suffixes and limits: [languages.md](languages.md) |
| a file in a language that is not enabled, or has no analyzer | never analyzed, and **reported**: after the summary line `rr scan` prints `N source files not analysed: c (3): language not enabled (add to --languages)` for languages with an analyzer, and `N source files not analysed: go (2): no analyzer exists` for the rest (Go, C#, Java, SQL files and so on; counted by file extension, in the directories the scan reads). `rr scan --check` fails with a `[language-not-enabled]` finding for the first kind and prints only the note for the second (nothing can be enabled). `rr scan decisions` still exits 0, so read the line. `--languages go` is exit 2 (`unknown language`). A register row pointing at such a file is reported `language-not-enabled`, not as covered |
| `riskrated.toml` | **not loaded by `rr scan` by itself** (`rr trace` finds `PROJECT/riskrated.toml`). Pass `--config riskrated.toml`; without it `[scan] languages` is ignored, and an update can write a lock with 0 decisions and exit 0 |
| C and C++ | read before the preprocessor: macro bodies and every `#if` branch are read as written and marked as such; a C++ header named `.h` is read as C and fails |
| skipped directories | `.git`, `.venv`, `venv`, `node_modules`, `__pycache__`, tool caches, `build`, `dist`. **Not skipped:** `.riskrated/` and `target/` (and a `vendor/` directory was read). After `rr trace run`, `rr scan --check .` reported the instrumented copies under `.riskrated/evidence/` as new decisions or parse failures. Always pass `--include 'src/**/*.ext'`. For C and C++ that was still not enough (a `riskrated_probe.h` parse failure remained); run the trace with `--evidence-dir` outside the project (see [start-here.md](start-here.md#polyglot-and-monorepo)) |
| parsing | Python's own `ast`. Nothing is imported or executed; no network |
| a file that does not parse | a parse failure, command exits non-zero. Never silently skipped |
| scope | a list of plain dicts: `path` glob, optional `function` glob or exact `decision` id, optional `requirement_ids`. Everything outside scope goes to an exclusion log with a reason |

A Python-only scan and its lock bytes are unchanged by the other languages.

## 2. How code becomes a decision

A decision is a boolean expression with at least one `and`/`or` or a chained comparison (`0 < x < 10` is
`0 < x and x < 10`). `not` is part of the tree. The analyzer finds decisions anywhere and records the `form`:

| form | example |
|---|---|
| `if` / `while` | `if a and b:` (`elif` too) |
| `ternary` | `y = 1 if a and b else 2` |
| `assert` | `assert a and b` |
| `comprehension-filter` | `[x for x in xs if p(x) and q(x)]`; several `if`s on one `for` count as an implicit AND |
| `match-guard` | `case 1 if a and b:` |
| `return`, `assign`, `argument`, `expression-statement`, `other` | `return a and b`, `ok = a and b`, `f(a or b)`, `a and run()`; lambda bodies too |
| `sql-where` | `select(T).where(T.a == 1, or_(T.b.is_(None), T.b > now))`; `.where(a).where(b)` merge into one decision |

**SQL and related forms (`python-ast-v2`).**

* `or_`/`and_`/`not_`, `~`, `&`/`|` over boolean-like operands and multi-argument or chained `.where/.filter/.having` are decisions only in a module that imports `sqlalchemy` or `sqlmodel`.
* `any(...)`/`all(...)` over a literal list, tuple or set of two or more elements count anywhere.
* These ids carry a separate counter (`::sql1`, `::seq1`), so they did not renumber existing ids.
* The model stays two-valued with `U` for "masked". SQL's third value (NULL) is not modelled; each such decision carries a note that a WHERE keeps only rows that evaluate to true.

**Conditions.** Each decision is split into atomic conditions: the operands that are not themselves
`and`/`or`/`not`. Every `not` is a negation node, also around a plain operand (analyzer `python-ast-v3`),
so `(a and b) or (not a and c)` has three conditions `a`, `b`, `c`, not four. Conditions get ids `A`,
`B`, ... by first appearance. Two conditions with identical normalized text are one condition (recorded
as `identical-condition-repeat`); this assumes `f(x)` gives the same answer twice. So
`(a && b) || (!a && c)` has 3 conditions and 4 vectors, and in C a repeated read of a `volatile`
register (`(STATUS & 1u) && (STATUS & 1u)`) becomes `A and A` with no volatile warning (run
2026-12-14). The required-vector count can differ from a tool that counts each occurrence.

**Normalization.** Nested same-operator groups flatten (`(a and b) and c` is `a and b and c`),
single-child groups collapse, `not not x` is `x`. Operand order never changes, because it decides what
short-circuits.

**Identity.** The id is `path::qualified.function::ordinal`, for example
`access.py::require_member._dependency::3`. The `ordinal` counts decisions in that function in source
order. The `source_hash` is SHA-256 over the scheme tag `rr-expr-v1` and the normalized expression with
each condition's `ast.unparse` text.

* Formatting, comments, line numbers and quote style change neither id nor hash. Changing an operand, operator or constant does.
* Hashes were identical across Python 3.11, 3.12 and 3.13 on a scan of a non-public backend service code base (all 450 decisions).
* `ast.unparse` text could differ in future Python versions. If it does, the lock shows `changed-hash` and a human re-reviews.

**Assigned booleans.** `ok = a and b` ... `if ok:` is followed through the function when clearly safe.
All must hold:

* `ok` is assigned once and read once;
* the read comes after, and is dominated by, the assignment;
* the read is a whole branch test, a return value, or one operand of another decision (possibly under `not`);
* no name in the expression is re-bound in between.

Then the two merge into one decision (the assignment's position stays in `merged_from`). Otherwise the
decision is **kept and marked unanalyzable with a reason**, for example "`ok` is read 2 times; only a
single read is followed". Default-value idioms such as `x = a or []` are listed as `value_select` and
are exempt.

**Cap.** More than 12 conditions (configurable, hard maximum 16) is reported unanalyzable, not truncated.

## 3. How the minimal vectors are computed

Under Python's short-circuit rules, every assignment of the conditions is evaluated and the distinct
**vectors** recorded. Each condition is `T`, `F`, or `U` (never evaluated because an earlier operand
decided the result), plus the decision's outcome. `A and B` has vectors `TT`, `TF`, `FU`. `A or B` has
`FF`, `TU`, `FT`.

A condition **independently affects** the outcome if two vectors form a *pair* for it. Two criteria:

| Criterion | Rule |
|---|---|
| **masking MC/DC** (default) | the condition is evaluated and differs between the two vectors, the outcomes differ, and every *other* condition either has the same value in both or is `U` in at least one (an unevaluated condition cannot have influenced that vector) |
| **unique-cause** (option) | every condition is evaluated in both vectors and only the target differs. Under short-circuit evaluation some conditions (the left operand of `A and B`) have no such pair; they are reported as uncovered with that reason, not hidden |

(MC/DC means modified condition/decision coverage: each condition is shown to change the outcome by itself.)
These two definitions are this tool's own; for how they relate to ISO 26262 and other tools, see
[standards-and-choices.md](standards-and-choices.md#what-masking-and-unique-cause-mean-in-riskrated).
In the lock, a condition with no pair under short-circuit evaluation is reported `NO PAIR` with that
reason; it is not hidden.

The solver picks a smallest set of vectors containing a pair for every condition that has one, using an
exact depth-first search with a node budget.

* The result is labelled `minimum` if the search finished, `irreducible` (nothing can be dropped, a smaller set might exist) if the budget ran out.
* Ties break by canonical vector order, so the same input gives the same answer on every run.

Checks on the solver itself:

* every returned pair is re-verified by a structural completion argument;
* an independent brute-force oracle (`tests/decisions/mcdc_oracle.py`, no shared code) recomputes pair validity and minimality. It agrees on every expression shape up to 4 leaves (exhaustive; at 4 leaves only the two short-circuit criteria are checked) and on random trees of up to 7 leaves;
* the solver reproduces hand-derived tables for three small decisions (golden tests).

Limit: the oracle's minimum-size check is skipped when more than 16 distinct vectors would have to be searched.

## 4. Coupling and infeasible vectors

Real conditions are often not independent. Each decision gets one **coupling class**:

| class | meaning |
|---|---|
| `uncoupled` | conditions share nothing |
| `identical-condition-repeat` | the same condition occurs more than once |
| `shared-variable` | two conditions mention the same variable (`account is None or account.status != 'active'`) |
| `value-coupled` | conditions constrain each other even for unordered operands: `x > 5 and x < 3`, `x == 1 or x != 1`, `x == 1 and x == 2`, `a < b and a >= b`, `lic.p and lic.p != '*'` |

Coupling is found by comparing the operands each condition is about. For every vector, only the
conditions that were *evaluated* constrain it. Each vector gets a verdict:

| verdict | meaning |
|---|---|
| `infeasible-by-coupling` | proven impossible, constraint named (for `x > 5 and x < 3`, vector `TT`). Never selected; listed with the reason in the lock |
| `unknown` | not decided either way: a relation chain like `a < b and b < c and c < a`, orderings over strings, a vector only non-integers could satisfy when the type is unknown, or only *unordered* operands could satisfy. Used only if no feasible pair exists, and the pair is marked as relying on it |
| `feasible` | no contradiction found. This is the absence of a recognized contradiction, not proof the state is reachable |

**No total order is assumed.** Operands can be unordered (NaN, partial orders), so `x > 0 or x <= 0`
and `a < b or a >= b` can be F/F. That vector is `unknown` ("only if the operands can be unordered"),
not infeasible, and both conditions keep a pair.

* `is` / `is not` are object identity, never `==`. Two equal lists make `a is not b and a == b` true, so it is not contradictory. Identity tests relate only to each other and, for None/True/False, to comparisons against that constant (`x is None and x == 5` is infeasible).
* `==` is assumed well behaved (a custom `__eq__`/`__ne__` is invisible).
* `x or not x` is one condition seen through a negation (section 2) and is reported as a tautology whose condition never independently matters.

A condition with no pair left after removing infeasible vectors is reported **uncovered with the
reason** (for `x == 1 or x != 1`, both conditions). That is a gap for a human to disposition (dead code,
derived requirement), not a stub to fill. `x is None and x.attr` is also caught: its `T` vectors would raise.

If you ask for unique-cause on a coupled decision, the engine applies masking instead and records both
the criterion requested and the one applied, with a note.

## 5. The lockfile, drift, and the test scaffold

`rr scan --update` writes `riskrated.decisions.lock.json`: per in-scope decision, its conditions,
normalized expression, `source_hash`, vectors with feasibility, required pairs, criterion applied and
requirement links. Output is byte-identical on repeat runs (sorted keys, no timestamps, no line
numbers), so reformatting leaves it unchanged and any diff is meaningful.

`rr scan --check` re-scans and fails (exit 1) with one kind per problem (table in 5.2). A change that
alters no decision (formatting, comments, new files without decisions) is clean. Every finding is
followed by `impact:` lines naming what depends on the decision: the register rows that list its file or
function, and the `mcdc`-tagged tests that claim one of its vectors.

### 5.1 Scope from the risk register

`--register FILE` plus one of `--min-band BAND`, `--min-score N` or `--row ID` (repeatable) derives the
scope from the register instead of `--include`. Every `implementation[]` entry
(`repo/rel/path.py[::function]`) of a selected row becomes a scope entry carrying the row id.

* Bands use `riskrated.bands`: CRITICAL >= 20, HIGH >= 12, MEDIUM >= 6. An explicit `--row` is included even below the band.
* `rr scan scope ROOT ...` prints the **scope-exclusion log** (`--format text|json|md`; also `--exclusion-log FILE` on `--update`/`--check`).
* The log lists excluded rows (with score and band), implementation references that could not be resolved (outside the scanned root, not a `.py` file, missing file, function not found) and every excluded decision with the reason (below the threshold, or no register row lists its file). Nothing is excluded silently.

### 5.2 What `--check` reports, and `--impact`

| kind | meaning |
|---|---|
| `new-decision` | an in-scope decision that is not in the lock |
| `changed-hash` | the expression of a locked decision changed |
| `removed-decision` | a locked decision no longer exists (removed, renamed, or its ordinal shifted) |
| `orphaned-tag` | a test carries `mcdc: <id> vK` for a decision that no longer exists or is out of scope, or a vector number the decision no longer has |
| `stale-lock` | the lock entry differs from a fresh derivation although the hash is unchanged |
| `config-changed` | criterion, cap or analyzer version differs from the lock |
| `scope-changed` | the scope the register now implies differs from the scope in the lock |
| `unanalyzable-in-scope` | an in-scope decision the analyzer could not analyze |
| `parse-failure` | a file did not parse |
| `lock-unreviewed` | no review record names the lock's SHA-256 (`--skip-review-check` turns this off) |

Tags are found by plain text search for `mark.mcdc("<id> vK")` or `# mcdc: <id> vK` in the files under
`--tests` (default: ROOT). They are claims, not evidence (section 6).

`rr scan --impact REF [ROOT] --register FILE` maps `git diff REF` to register rows through
`implementation[]`. A bare ref is compared with the working tree; `A...B` is the merge-base diff;
`A..B` the plain range.

* A row is marked **stale** when its implementation file changed in any way, including edits that change no decision, or when a covering `pytest:` test file changed.
* `--narrow` does not stale a function row for an edit in a different function of the same file. It still does for edits inside the function, a removed function, or a module-level edit.
* The output lists changed decisions (added/removed/changed), the evidence to re-run, and changed files no row lists.
* Stale rows go to `.riskrated/stale-evidence.json` (merged with earlier runs).
* `rr scan --stale-status` clears the marker only when a run record is newer than the marker and every layer passed. A run record does not say which tests ran for which row, so a passing run clears all rows at once.
* Calls are not followed: an edit in a helper stales only the rows that list the helper's file.

### 5.3 `--update` and the review record

`rr scan --update` recomputes the lock and vectors and prints what a human must re-review (new, changed
and removed decisions, with reasons). When the lock bytes change it requires `--reviewer NAME` (or
`RR_REVIEWER`) and writes `riskrated.decisions.reviews/<UTC time>-<lock sha12>.json` next to the lock:
reviewer, time, scope, lock SHA-256 and the previous one, the re-review list, and an attestation. The
reviewer name is self-declared and not authenticated. `--dry-run` writes nothing. `--update` never edits a test.

### 5.4 Gap dispositions

`rr scan gaps ROOT --template` prints one record to fill in per static gap in the lock (an uncovered
condition, a pair that depends on an `unknown` vector, an infeasible vector, an unanalyzable decision).
`rr scan --check --dispositions riskrated.dispositions.json` then reports `gap-without-disposition`,
`invalid-disposition` (missing field, unknown kind, register row that does not list the file),
`orphaned-disposition` and `expired-waiver`.

* Kinds: `requirement-test-added`, `dead-or-deactivated-code`, `derived-requirement`, `waived` (needs `expires`).
* Every record names a reviewer, a date, how the reviewer is independent of the code, and a justification.
* A complete, in-date record for `<decision id>#decision` also answers that decision's `unanalyzable-in-scope` finding. Nothing else clears it.
* Records whose gap key contains `#authz:` or `#mutant:` belong to `rr check authz` / `rr check mutation` (`docs/how-it-checks-authz.md`, `docs/how-it-mutates-security-decisions.md`) and are not orphans here.
* The file format is **provisional v1**.
* Running the scan in CI: `docs/ci/github-actions-drift-scan.md`.

### 5.5 Test scaffold

`rr scan scaffold PATH --decision ID --req REQ` prints a pytest file with one **failing stub per
selected vector**. Each is tagged `@pytest.mark.mcdc("<decision-id> v<k>")` and
`@pytest.mark.req(...)`, plus `riskrated_scaffold` and a sentinel failure message. A stub never
satisfies anything; `find_unfilled_stubs` detects leftovers.

## 6. How a test is tied to a vector

Everything above reads source only. It says which vectors *should* be exercised, not whether any test
does. `rr trace` (Python, no-waivers mode) closes that loop: it instruments a copy of the code, records
which test produced which condition vector, then looks for an independence pair per condition. See
`docs/how-it-traces.md`, with a real run on a non-public code base [raw record withheld: derived from a
non-public codebase]. Without a trace, the only tie between a test and a vector is the `mcdc`/`req`
marker a human wrote, which is a claim, not evidence.

To find which of your existing tests touch which risk rows and decisions, see
`docs/how-it-maps-tests.md` (`rr map`). Its links are discovered candidates, never gate evidence.

## 7. What it cannot see

| Limit | Detail |
|---|---|
| SQL and bitwise forms are partly read | Read since `python-ast-v2` (section 2): SQLAlchemy `or_`/`and_`/`not_`, `~`, multi-argument and chained `.where/.filter/.having`, `&`/`\|` over boolean-like operands, `any(...)`/`all(...)` over a literal sequence. Not read: `filter_by(**kwargs)`, Django `Q` objects, SQLAlchemy `any_`/`all_` array operators, `join(on=...)`, a starred predicate tuple (listed unanalyzable). SQL is three-valued; the vectors are two-valued and each SQL decision carries a NULL note |
| `&` / `\|` outside SQL modules | count only when **both** operands are boolean by syntax (a comparison, `and`/`or`, `not`, `True`/`False`, or a nested such `&`/`\|`). `(x > 0) & (y > 0)` is read (id `::bit1`, with a note that both sides always run and that numpy/pandas use is elementwise). `flags & MASK`, `set(a) & set(b)`, `(x > 0) & mask` are not |
| very deep nesting | a failure, not a result: nesting beyond the interpreter's recursion limit makes the file a `parse-failure` ("nesting too deep to analyze"); other files are still scanned |
| cross-version stability | checked by hand, not by the suite. At `python-ast-v3` the full `rr scan decisions --format json --vectors` output of a non-public backend service code base had the same SHA-256 on Python 3.11.16, 3.12.14 and 3.13.12 [raw record withheld: derived from a non-public codebase]; no test pins it |
| decisions are per function body | a decision in a helper is its own decision at its own site; the caller is not expanded |
| dynamic behavior | `eval`/`exec`, monkeypatching, descriptors and properties with side effects, `__bool__` overrides, conditions that change between two evaluations. Calls are assumed pure and deterministic |
| side effects inside a C condition | `a-- > 0` in a `while` or `if` condition, or `(b = c)` inside `&&`, got no note from the static scan (run 2026-12-14); only the tracer taints it |
| data flow is conservative | booleans assigned more than once, read more than once, stored in attributes or tuples, or passed around are reported unanalyzable, not guessed; mutation through calls is invisible. On a non-public backend service code base 42 of 450 decisions were unanalyzable for these reasons |
| feasibility is local | constraints outside the expression (database state, other functions) are not known, so `feasible` means "no contradiction found" |
| ordinals shift | inserting a decision earlier in a function renumbers later ones; `--check` reports a removal plus a new decision (the hash shows which moved) |
| Python by default | Rust, TypeScript, C and C++ analyzers are built, opt-in, author-labelled corpora only, no miss rate claimed. JavaScript is not analyzed. `--sample`, `--census`, `--impact` and `--stale-status` read Python only. Tracers per language: [languages.md](languages.md) |
| measured miss rate is a sample | on the backend service a seeded sample of 80 logical lines (85 decisions, seed 20261001) labelled by an AI found no miss. That bounds the rate at about 3.5% (95%, rule of three), not zero, and the labeler was not an independent human. `rr scan --sample N --seed S` draws a new one |
