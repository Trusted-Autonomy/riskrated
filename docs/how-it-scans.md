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
schemas are **provisional** (lock schema v2; the freeze needs two human raters).

Technical detail below.

## 1. What is read

| Item | Rule |
|---|---|
| Python | `*.py` files under the path you give |
| other languages | read only when enabled: `--languages python,rust,typescript,c,cpp` or `[scan] languages` (strict config table). Install, suffixes and limits: [languages.md](languages.md) |
| `riskrated.toml` | loaded from the scanned directory, else the working directory, when it exists (`--config FILE` names one; a missing file is fine). `[scan] languages`, `include` and `exclude` apply; `--languages` beats the file |
| a file in a language that is not enabled, or has no analyzer | never analyzed, and **reported**: after the summary line `rr scan` prints `N source files not analysed: c (3): language not enabled (add to --languages)` for languages with an analyzer, and `N source files not analysed: java (2): no analyzer exists` for the rest (C#, SQL files and so on; counted by file extension, in the directories the scan reads). `rr scan --check` fails with a `[language-not-enabled]` finding for the first kind and prints only the note for the second (nothing can be enabled). `rr scan decisions` still exits 0, so read the line. `--languages csharp` is exit 2 (`unknown language`). A register row pointing at such a file is reported `language-not-enabled`, not as covered |
| C and C++ | read before the preprocessor: macro bodies and every `#if` branch are read as written and marked as such; a C++ header named `.h` is read as C and fails |
| skipped directories | one policy shared with `rr plan`, `rr draft`, `rr graph`, `rr authz` and `rr mutation`: `.git`, `.venv`, `node_modules`, `.riskrated`, tool caches always; `target`, `build`, `dist`, `vendor` and similar only with a build file beside them. A line `skipped by default: ...` names what was skipped. `[scan] include` / `exclude` narrow or extend it; see the next row and [folders.md](folders.md) |
| `[scan] exclude` | an entry **without `/`** is a folder name (glob allowed), skipped anywhere, and never names a file. An entry **with `/`** is a glob over the full root-relative path, matched against every folder and every file: `*` stays inside one segment, `**` crosses segments (`**/build.rs` removes every build script). A matching folder is skipped whole. `exclude` wins over `include`; an exclude outside `include` removes nothing. The summary line ends `skipped by [scan] exclude: gen (2 files), **/build.rs (3 files)` (files removed per entry, counted over all file types); an entry that removed nothing prints `note: exclude X matched no files`. `--check`, `--update`, `--scope`, `--sample`, `--census` and `--impact` all read the same policy (`--config FILE` on each). `rr trace` works from the lock, so after changing `exclude` run `rr scan --update` |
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
| `comprehension-filter` | `[x for x in xs if p(x) and q(x)]`; several `if`s on one `for` count as an implicit AND. Only the `if` clauses: `[x for x in xs or []]` has the form `other` |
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
| `value-coupled` | conditions constrain each other even for unordered operands: `x > 5 and x < 3`, `x == 1 or x != 1`, `x == 1 and x == 2`, `a < b and a >= b`, `lic.p and lic.p != '*'`. Python, Rust and TypeScript / JavaScript (the last with its own rules, below) |
| `unknown` | at least one condition's text could not be read by the language's own reader, so the scan cannot say whether the conditions are coupled. Never `uncoupled` by default: see "Unknown coupling" below |

Coupling is only ever *looked for* between two or more conditions: a decision with one condition (for
example after literal folding, section 4.1) is never `unknown`.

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

### TypeScript / JavaScript value-coupling

TypeScript and JavaScript are read with JavaScript's rules, not Python's: `==` coerces, `<` compares
strings and numbers differently, `typeof null` is `"object"`, `NaN` is unordered, `null >= 0` is true
while `null == 0` is false. The analyzer hands the solver each condition as a structure (an operand
and a test), and the solver asks one question: is there any JavaScript value that gives this vector?
It tries a finite set of candidates that covers every distinct behaviour of the operators involved
(numbers around each constant, `NaN`, `-0`, `+-Infinity`, strings that do and do not convert to numbers,
bigints, symbols, `undefined`, `null`, booleans, objects and functions that convert to each of those),
using the language's own comparison algorithms. A vector is `infeasible-by-coupling` only when no
candidate gives it. It was compared against Node itself on every test shape and candidate value
(tests/decisions/test_typescript_value_coupling.py).

What is read, per operand (an identifier, `this`, or a member chain such as `a.b`, `a?.b`, `this.#p`;
parentheses, `!`, `as` and `satisfies` are peeled; `a.b` and `a?.b` are the same operand):

| condition | example |
|---|---|
| comparison with a literal: `===`, `!==`, `==`, `!=`, `<`, `<=`, `>`, `>=` | `n > 5 && n < 3`, `kind === 'a' && kind === 'b'`, `x === null && x == undefined` |
| `typeof` against a string literal | `typeof v === 'string' && v === 5` |
| truthiness | `x === 0 && x` |
| two operands compared with each other: `===`, `==`, or an ordering, each its own family | `a < b && a >= b`, `a === b && a !== b` |

Assumptions (each can make the scan wrong for code that breaks it): reading the same operand twice
gives the same value (no getter with side effects, no `valueOf` that changes, no proxy); an object's
conversion to a primitive does not depend on the operator (`Date` and a hint-dependent
`Symbol.toPrimitive` are not modelled); `document.all` is ignored. A condition that calls a function,
awaits, assigns or updates (`++`, `delete`, `yield`) ends the stretch in which a name is one value:
operands in later conditions of the same decision are new operands, so `f() && x > 5 && g() && x < 3`
is not value-coupled.

Not modelled (such a condition is still read for shared variables, and never prunes a vector):
`in` and `instanceof`; calls and subscripts (`a[0]`, `f(x)`); template strings; bigint literals;
`NaN` and `Infinity` written as literals; string escapes; ordering against a string, `null` or a
boolean literal; `void 0`; `typeof` against a non-string; `??` and the logical assignments
(`||=`, `&&=`, `??=`) as leaves; a decision merged from an assigned boolean (`const ok = a && b; if (ok)`);
implications between different operands (`o == null && o.b`); aliasing (`const q = p`). Types are not
read, so for `x > 5 && x < 6` the vector `TT` is `unknown`, not infeasible (a value between exists only if `x` is not an integer), as in Python.

Effect on the gate: a vector the program cannot produce is not required of the tests. Short-circuit
evaluation already skips many contradictory vectors, so an exclusive pair such as
`kind === 'a' || kind === 'b'` is labelled `value-coupled` without changing what is required; only a
vector that can be reached in the truth table (for example `n >= 1 && n !== 0`: `n >= 1` true and
`n !== 0` false) is dropped, and the condition left without a pair is reported uncovered with that reason.
An existing lock keeps its vectors until `rr scan --update` (`rr scan --check` reports `stale-lock`).

A condition with no pair left after removing infeasible vectors is reported **uncovered with the
reason** (for `x == 1 or x != 1`, both conditions). That is a gap for a human to disposition (dead code,
derived requirement), not a stub to fill. `x is None and x.attr` is also caught: its `T` vectors would raise.

If you ask for unique-cause on a coupled decision, the engine applies masking instead and records both
the criterion requested and the one applied, with a note.

### Unknown coupling

`unknown` means "could not read", not "coupled". It is used **only** when at least one condition of a
decision with two or more conditions has text the language's reader could not turn into variables and
comparisons (an unexpanded macro, a token tree it cannot re-parse, a hand-built or truncated
condition). It is fail-closed:

* **Vectors**: none are pruned. Every vector stays `feasible`, exactly as for `uncoupled`; the decision keeps its full required set. `unknown` never lowers what a test set must show.
* **Criterion**: unique-cause falls back to masking, as for any coupled decision, with a note.
* **Visible**: `coupling: unknown` in `rr scan decisions` with a note naming the unread conditions; `coupling_class` and `coupling_details` in JSON; `coupling_class` plus `coupling_unread` (ids of the unread conditions) in the lock.
* **Counted**: the footer of `rr scan decisions`, `--check` and `--update` says `N decisions have unknown coupling`, and `--summary` has `unknown_coupling_decisions`. `--verbose` lists the ids.
* **Gates**: there is no new finding kind. `unknown` is a label for the reviewer: it does not by itself pass, fail or waive anything. A hash change from a changed condition is `changed-hash` as before.
* **SARIF**: unchanged; the SARIF output carries no coupling field.
* Severity order, mildest first: `uncoupled`, `identical-condition-repeat`, `shared-variable`, `value-coupled`, `unknown`.

**How variables are read.** Python conditions are read with Python's `ast`; every other language with
its own tree-sitter grammar, walking identifier nodes. Neither is a regex over the text. A name that
only introduces a binding inside the condition is not a shared variable, and the member name after
`.` / `?.` / `->` / `::` is not a variable.

| language | read as a variable (root of the chain) | not a variable |
|---|---|---|
| Python | names, attribute chains (`a.b.c` is `a`), walrus targets, call arguments | a bare-name callee (`f(x)` reads `x`), lambda parameters, comprehension targets (`x` in `any(x > 1 for x in xs)`) |
| TypeScript / JavaScript | names, `a?.b`, `a!.b`, `a as T`, `typeof a`, `a instanceof T`, `!a`, template-literal substitutions | arrow-function parameters, type names, property names, `null` / `undefined` |
| Rust | method chains by root (`a.iter().any(\|x\| ..)` is `a`), `matches!(a, ..)` argument, `if let` / `let` chains, `a?`, `a as T`, `&a`, `*a` | closure parameters, pattern bindings, type and enum paths |
| Go, Java, Kotlin, C | identifiers, selector / field / member chains by root, call arguments, casts | lambda / closure parameters; type and member names; `nil` / `null` / `true` |

**Aliasing is not modelled.** `a` and `b = a` are two names, so `a is None or b.x` is `uncoupled`,
not `shared-variable`. So are two different names for one value through a field, a reference, a
pointer or a dictionary key. `uncoupled` means "no shared name found", not "independent".

### 4.1 Constant folding of literal operands

In plain words: a condition that is just a literal (`True`, `''`, `0`, `null`) can only ever give one
answer, so it is not a thing a test can vary. Counting it as a condition made the scan ask for a test
that no program could write. Example (TypeScript): `ev.payload?.state ?? ''` was read as `A or B` with
`B` = `'' != null`. `B` can never be false, but the vector with `B` false was listed as feasible and
required. Now `B` is removed and the decision has one condition, `A`. Aliasing and constants by name
are the limits: `DEBUG` may be a constant, but the scan cannot know, so it is never folded.

**Folded** (only true literals):

| kind | examples |
|---|---|
| booleans, numbers, strings | `True`, `false`, `0`, `-1`, `0x0`, `'x'`, `''` |
| null-like | `None`, `null`, `undefined` |
| literal-only containers | `[]`, `{}`, `()`, `[1, 'x']`, `{k: 1}`, `(1, 2)` |
| strings with no substitution | Python `f'plain'`, JavaScript `` `plain` `` |
| `!`/`not`/unary minus of the above | `not None`, `!0`, `-1` |

**Not folded** (the operand stays a condition and keeps its vectors): a name even if it holds a
constant (`DEBUG`, `NaN`, `NULL`), a call (`f()`), member access (`b.c`), anything interpolated
(`` `${b}` ``, `f'{b}'`), a container with a name inside (`[b]`, `{k: b}`, `{[b]: 1}`), `void 0`,
`1 == 1` (a comparison, not a literal), and any decision in a C++ file that declares `operator&&`
or `operator||` (the operands may be class types).

**Truthiness is the language's own.**

| value | Python | JS / TS | C | Rust, Go, Java, Kotlin |
|---|---|---|---|---|
| `0`, `''`, `NaN`, `null`/`None`/`undefined`, `false` | falsy | falsy (`NaN` is a name here: not folded) | `0` falsy, other integers truthy | only `true` / `false` are literals |
| `[]`, `{}`, `()` | **falsy** | **truthy** | n/a | n/a |
| non-empty literal string / container | truthy | truthy | n/a | n/a |

So `a and []` is always false in Python (the whole decision is constant) and in JavaScript `a && []`
folds to `a`. `??` tests only `null`/`undefined`: `a ?? ''`, `a ?? 0`, `a ?? false` have a non-null
fallback; `a ?? null` and `a ?? undefined` do not.

**What happens to the decision.**

* Operands that cannot change the outcome are removed (`a and True` is `a`; `a or False` is `a`; `a && []` in JS is `a`).
* A value-select whose last operand is a literal default (`x = a or 'd'`, `a ?? ''`) drops that default: it is always what you get when nothing else is selected, so `A` true means a real operand was selected and `A` false means the default was used.
* If fewer than two conditions remain, it stays a decision with one condition (two vectors, one pair). It is not dropped: the remaining condition can still be wrong.
* If the literals decide the whole outcome (`a or True`, `a and 0`, `a && null`), the decision is **unanalyzable** with the reason `constant after folding literal operand(s) ...`. Its original conditions and hash are kept so a reviewer sees what was written. It can be dispositioned like other dead-or-deactivated code (5.4).
* Each folded decision carries a note starting `constant folded:` and a `folded` list in its JSON.
* The `source_hash` includes the folded literals, so editing `a or 'd'` to `a or 'e'` is `changed-hash`.
* **A swallowed operand is hashed too.** In `a and (b or True)` the literal decides the inner `or`, so `b` can never matter and is in no condition. Its normalized text is recorded as `b = swallowed` in `folded_operands` (and in the note) and is part of the hash, so replacing `(token or True)` with `(is_admin(user) or True)` is `changed-hash`. It is not counted as a folded literal in the footer. What the hash does not see: the swallowed operand's text equal to the text of a condition that survives elsewhere in the decision.
* Footer of `rr scan decisions`, `--check`, `--update`: `N constant operands folded in M decisions`. `--verbose` lists each folded decision id with the literals.
* Lock: `folded_operands` per entry (only when non-empty).
* **Tracing**: a folded decision is traced in every language that has a tracer. The probes still wrap every source operand; the gate drops the literal from each observation, checks it still has its folded value (a contradiction is an `INTERNAL FAULT` that fails the decision and names its id), and matches vectors over the remaining conditions. The projection is derived from the stored `folded_operands` and the same folding code, so a stale lock is drift, not projected. One case stays untraceable: a non-literal operand folded away with a decided sub-expression (`a and (b or True) and c` drops `b`), because `b` is in no condition of the lock. See `docs/how-it-traces.md` (section 4).

**Can folding drop a vector a real program needs (a false negative)?** Under the assumptions below, no:
for each folded case the folded expression equals the original on every input the survivors can take
(Python by exhaustive evaluation; JavaScript by running the original in node), and the removed vector
needed a literal to take a value the language forbids. The assumptions that can break it:

| risk | when |
|---|---|
| a shadowed name | `undefined` (sloppy-mode JavaScript can bind it), `NaN`-like names are not folded, but a C `true` redefined by a macro (`#define true 0`), a Go `true` or `false` that the file rebinds (`true := false`, a parameter named `true`), or a parameter called `undefined`, is folded as the literal it normally is: the real value can differ, and the decision is then modelled on the wrong conditions. The grammar gives no scope and the scan does not look for such a binding. Each such decision lists the literal in its note and `folded_operands`, so a reviewer can find them. Java, Kotlin and Rust treat `true` and `false` as keywords, so they cannot be rebound. Not fixed [UNVERIFIED: no scan-side check exists] |
| a swallowed operand is changed | its text is hashed (above), so a change is `changed-hash`; but the tracer treats the decision as untraceable when a test observes that operand, because it is in no condition of the lock |
| a type that overloads the operator | a C++ class with `operator&&`/`||` (only detected within the same file) or a JavaScript object with exotic coercion. `[]` and `{}` truthiness is the language default |
| a default is a real behaviour | dropping `a ?? ''` keeps A's pair (A true: a value was supplied; A false: the default was used), so a test set that never takes the default still fails to cover `A` false. What the scan no longer asks is a test where the *default itself* is false, which cannot happen |
| the tracer and the scan disagree about a literal | the probe records a folded literal with a value other than the scan's. The gate reports an `INTERNAL FAULT` naming the decision and fails it; it never reads a vector from that observation |
| a language mistake in this table | a literal the language treats differently than assumed. Each fold rule is tested per language with invented fixtures; no independent reviewer has checked them |

[UNVERIFIED]: Java was not run (no runtime in the test environment); Kotlin, Go, Rust and C folding
were checked on the parsed trees only, not by compiling and running the original expressions.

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
| `config-changed` | criterion, cap, analyzer or grammar version, language set, or the `[scan]` `include` / `exclude` lists differ from the lock (5.3 explains the last) |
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

**`[scan] include` and `exclude` are part of the lock.** The lock's `config.scan` records both lists (entries as the scan reads them, sorted; written only when either is set). `--check` reports `config-changed` when this run's lists differ from the lock's, with both lists in the message, so adding an `exclude` entry (or dropping an `include` entry) in a pull request cannot hide a file's decisions silently. A lock written before the lists were recorded has no `scan` key and is read as having none: a project with no `include` / `exclude` stays clean, one that has any gets one `config-changed` until `rr scan --update --reviewer NAME` records them. **Limit:** that same command re-records the new lists and the reviewer name is self-declared, so a person who runs it clears the finding; the lock check alone does not stop a deliberate widening of the excludes. What does: `rr baseline` (a committed, enforced baseline), which classifies an added `exclude` entry, a removed `include` entry, or a new `include` list as a loosening that needs a change record ([scoring-and-baseline.md](scoring-and-baseline.md); component `decision_lock`). Without an enforced baseline, review `riskrated.toml` and the lock diff together.

### 5.4 Gap dispositions

`rr scan gaps ROOT --template` prints one record to fill in per static gap in the lock (an uncovered
condition, a pair that depends on an `unknown` vector, an infeasible vector, an unanalyzable decision).
`rr scan --check --dispositions riskrated.dispositions.json` then reports `gap-without-disposition`,
`invalid-disposition` (missing field, unknown kind, register row that does not list the file),
`orphaned-disposition` and `expired-waiver`.

* Kinds: `requirement-test-added`, `dead-or-deactivated-code`, `derived-requirement`, `waived` (needs `expires`).
* Every record names a reviewer, a date, how the reviewer is independent of the code, and a justification.
* A complete, in-date record for `<decision id>#decision` also answers that decision's `unanalyzable-in-scope` finding. Nothing else clears it.
* Records whose gap key contains `#authz:`, `#mutant:` or `#trace:` belong to `rr check authz` / `rr check mutation` / `rr trace` (`docs/how-it-checks-authz.md`, `docs/how-it-mutates-security-decisions.md`, `docs/how-it-traces.md`) and are not orphans here.
* The file format is **provisional v1**.
* Running the scan in CI: `docs/ci/github-actions-drift-scan.md`.

### 5.5 Lock schema v2

The lock's `schema_version` is 2. What changed from 1: the `unknown` coupling class; `coupling_unread`
and `folded_operands` per entry (each only when non-empty); `config.scan` with the `[scan]` `include` and
`exclude` lists (only when either is set; a lock without it reads as having none, 5.3); and decisions with literal operands get new
hashes and condition lists (4.1), and variables are read from the parse tree, so coupling classes can
differ, mostly for TypeScript, Rust and the other non-Python languages. Because of that the whole lock
is regenerated once.

* An older lock is refused by every reader (`--check`, `rr check ...`, `rr run`) with `lock schema_version 1 is from an older riskrated (this one writes 2); regenerate it with `rr scan --update``. It is never read as if it were version 2.
* `rr scan --update` accepts an older lock, writes version 2, and records a `[lock-schema-upgrade]` re-review item plus the usual review record. The previous lock's decisions are not compared, because their hashes mean something different.
* Any other `schema_version` is unsupported and fails closed.

### 5.6 Test scaffold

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
| aliasing is not modelled | `b = a` makes two names; coupling between them is not seen, so `uncoupled` means "no shared name found" (section 4) |
| `unknown` coupling | the label means unread text, not a finding; vectors are not pruned (section 4) |
| a non-literal operand swallowed by a folded literal is untraceable | `a and (b or True) and c` drops `b` (4.1); `b` is in no condition of the lock, so the tracers cannot bind it and `rr trace run` fails the decision closed with a reason. Plain folded literals are traced |
| dynamic behavior | `eval`/`exec`, monkeypatching, descriptors and properties with side effects, `__bool__` overrides, conditions that change between two evaluations. Calls are assumed pure and deterministic |
| a stateful call repeated in one decision | `r.Next() == 1 && r.Next() == 2` (also `getchar()`, Python `next(it)`, `rand()`) reads as two equal calls, so the decision is `value-coupled` and the one vector that makes both true (`TT`) is marked `infeasible-by-coupling` and dropped from the required set. A test of the lexer-style case the code exists for is therefore not required. Not changed by the analysis: with no types and no purity information, a call cannot be told apart from a stateful one |
| side effects inside a C condition | `a-- > 0` in a `while` or `if` condition, or `(b = c)` inside `&&`, got no note from the static scan (run 2026-12-14); only the tracer taints it |
| data flow is conservative | booleans assigned more than once, read more than once, stored in attributes or tuples, or passed around are reported unanalyzable, not guessed; mutation through calls is invisible. On a non-public backend service code base 42 of 450 decisions were unanalyzable for these reasons |
| feasibility is local | constraints outside the expression (database state, other functions) are not known, so `feasible` means "no contradiction found" |
| ordinals shift | inserting a decision earlier in a function renumbers later ones; `--check` reports a removal plus a new decision (the hash shows which moved) |
| Python by default | Rust, TypeScript, C and C++ analyzers are built, opt-in, author-labelled corpora only, no miss rate claimed. JavaScript is not analyzed. `--sample`, `--census`, `--impact` and `--stale-status` read Python only. Tracers per language: [languages.md](languages.md) |
| Rust: an attribute on a struct-pattern field (grammar gap) | `Ev::Job { id, #[cfg(windows)] handle, .. } => id > 0 && check()` is valid Rust that tree-sitter-rust 0.24.2 cannot parse (the whole file gets error nodes; open upstream PRs 301 and 319 add it, none released). A file that fails to parse is retried once: only after the failure, each attribute that stands where a struct-pattern field starts (after `,` or `{`, before `name`, `ref name`, `name: pattern` or `0: pattern`) is replaced by spaces of the same length, newlines kept, so every offset, line and column is unchanged, and the file is parsed again (at most two extra parses; never when the first parse succeeds). It is accepted only if the repaired file has no error and every blanked attribute sits directly in a struct pattern; otherwise the file fails exactly as before. Each repair is **reported**: `ev.rs:9: attribute #[cfg(windows)] removed before parsing (parser gap); the field is still read as part of the pattern`, then `1 attribute stripped from struct patterns in 1 file (grammar gap)` (`parser_gaps` in `--summary` and `--format json`). The field is still read as a pattern, so the decision (`id > 0 && check()`) is found at its real line; the attribute is not part of the decision hash. `rr trace` refuses such a file (untraceable: rewriting the blanked text would drop `#[cfg(windows)]` from the program under test). A real syntax error in the same file still fails it |
| measured miss rate is a sample | on the backend service a seeded sample of 80 logical lines (85 decisions, seed 20261001) labelled by an AI found no miss. That bounds the rate at about 3.5% (95%, rule of three), not zero, and the labeler was not an independent human. `rr scan --sample N --seed S` draws a new one |

### Removing the struct-pattern attribute note once upstream is fixed

When a released `tree-sitter-rust` parses an attribute on a struct-pattern field (check with
`rr scan decisions` on the example above after bumping the pin; a PyPI release newer than 0.24.2
is needed; none existed when this was written):

1. Raise the pin in `pyproject.toml` (`tree-sitter-rust>=0.24,<0.25`) to the fixed release.
2. Delete `_repair_field_attributes` and its helpers in `src/riskrated/decisions/analyzer_rust.py`,
   the `stripped` attribute and the `parsegaps.report` call, the refusal in
   `tracing/langs/_rust_rewrite.py`, `src/riskrated/decisions/parsegaps.py` with its use in
   `scan.py` and `cli.py`, and `tests/decisions/test_rust_attribute_gap.py`.
3. Nothing in the lock changes: a decision's id and hash come from the decision's own text, not from the pattern around it (the same decision with and without the attribute has the same hash, checked on the example above).
