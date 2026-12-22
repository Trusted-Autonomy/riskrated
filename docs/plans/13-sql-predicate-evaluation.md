---
type: plan
title: Phase 10 - SQL predicate evaluation
description: Plan to replace the waiver for database-evaluated SQL decisions with evidence that executes, from the project's own tests (coverage) and from generated logic checks on fake data. Planned, nothing built.
tags: [assurance, mcdc, sql, sqlalchemy, tracing, test-generation, phase-10]
timestamp: 2026-12-21
---

# Phase 10: SQL predicate evaluation

Numbering: this is Phase 10 of the plan of plans (file `13-...`; `00-plan-of-plans.md` row 10). `PLAN.md` tracks it as phase `v0.0.0.21`.

Status: **planned. The evaluation is not built; only the waiver it would replace is (0.1.0a5).** Anything not run is marked `[UNVERIFIED]`. Day estimates are rough guesses `[UNVERIFIED]`.

Plain version: some of the most dangerous conditions in a service are not in Python. They are in the `.where(...)` of a database query, for example "only this organisation's rows" or "not deleted". The database decides row by row, so riskrated's tracer never sees a value and cannot say whether the tests exercised each condition. Today those decisions are excused by a waiver. This plan adds two kinds of evidence that can replace the waiver: (A) what the project's own tests actually made the database evaluate, and (B) a generated test that runs the real query against fake rows built to hit every required case.

Technical detail below. All examples are invented.

## 1. Why

A missing condition in a query is a classic data-leak bug. Invented example:

```python
def list_documents(session, org_id):
    return session.scalars(
        select(Document).where(
            Document.org_id == org_id,        # tenant filter
            Document.deleted_at.is_(None),    # soft-delete filter
            or_(Document.status == "published", Document.owner_id == user_id),
        )
    ).all()
```

Delete the first line and every ordinary test still passes if its data lives in one organisation. The leak shows only with two organisations in the table.

What exists today (`docs/how-it-scans.md` section 2, `docs/how-it-traces.md` limits row for SQL predicates):

* The Python analyzer reads these as decisions: `sql-where`, and the `::sql` forms (`_where_like` recognises `.where/.filter/.having` calls in a module that imports `sqlalchemy` or `sqlmodel`; `_sql_compound` recognises `or_`/`and_`/`not_`, `~`, `&`/`|`). Chained and multi-argument `.where` merge into one decision with one leaf per argument.
* The model is two-valued with `U` for "masked". SQL's third value (NULL) is not modelled; each decision carries a note that a WHERE keeps only rows that evaluate to true.
* They are **untraceable**: the database evaluates each leaf per row, no Python value exists to record. The gate reports each with that reason and stays red.

The waiver (the way out today, built for 0.1.0a5): kind `waived` in the shared disposition file under the key `<decision id>#trace:database-evaluated` (`docs/how-it-traces.md`, section "Waiving a database-evaluated decision"; fields: reviewer, justification, `expires` within 180 days, `source_hash` pin). It is limited to decisions whose only reason for being untraceable is "database-evaluated", is bound to the source hash (an edit to the query voids it), and expires. A waiver is an opinion of a person, not evidence. This phase makes evidence the better path.

## 2. Two different things to verify

They answer different questions and are built and reported separately.

| | (A) Coverage evidence | (B) Logic check on fake data |
|---|---|---|
| Question | Did our own tests make the database evaluate every leaf both ways, independently? | Does the written predicate behave as the boolean model says? |
| Data | rows the project's tests created | rows riskrated generates |
| Runs where | during the project's test run (a hook) | in the project's CI, as a committed generated test |
| Needs existing tests | yes | no |
| Proves | the tests have the MC/DC structure | the query text matches its model, on the real dialect |
| Does not prove | the query is right | the application passes the right parameters; that any project test covers it |

### 2.1 (A) Coverage evidence from the project's tests

Idea: after a test runs a statement, evaluate each leaf condition per row, over the rows the statement ranged over, to learn which truth vectors the test data produced.

Design sketch `[UNVERIFIED]`:

1. A pytest plugin (the existing tracer's pytest side) registers SQLAlchemy event listeners on the `Engine` class: `before_cursor_execute` (statement text, parameters, context) and `after_cursor_execute`/`after_execute` (the Core `Executable` and its result). The compiled statement gives the `FROM`/`JOIN` list, the `WHERE` leaves as expression objects, and the bound parameters.
2. For a recorded statement matched to a decision id (by source file and line of the call site, taken from the stack at execution, then by the statement's leaf text), build a probe `SELECT <leaf_1> AS c1, <leaf_2> AS c2, ... FROM <same froms and joins>` using the same compiled leaves and the same parameter values. Join `ON` conditions are kept in the probe `FROM`, not treated as leaves.
3. Run the probe on the **same connection and transaction** as the statement, so it sees exactly the rows the test data created, including uncommitted ones. Read-only: a `SELECT` with no side effects; refuse to probe if the statement is not a `select`, `update` or `delete` with a plain `WHERE`.
4. Reduce each probe row to a truth vector over the leaves and record the **set of distinct vectors** and, per vector, a count. Row values are never stored (section 6.3).
5. Handle `update`/`delete` by probing the same froms; for `INSERT ... SELECT` and CTEs see section 8.

**Three-valued logic.** A SQL leaf is TRUE, FALSE or NULL (unknown). `WHERE` keeps a row only if the whole condition is TRUE; NULL filters like FALSE, but `NOT NULL` is still NULL, so NULL is not a synonym for false inside `not_`, and `x != 1 OR y = 2` behaves differently for NULL than for FALSE. Extension of the existing model, proposed:

* Leaf values become `T`, `F`, `N` (null), plus the existing `U` (masked by short-circuit; SQL does not short-circuit, so `U` occurs only in the Python model and is never observed here: every leaf is evaluated per row).
* The decision outcome is `T`, `F` or `N`; the filter sees `N` as not kept. Gate outcome for pairing is **kept** (`T`) versus **not kept** (`F` or `N`). That keeps the contract of the existing two-valued pair: an independence pair for leaf *c* is two vectors that differ in *c* and in the kept/not-kept outcome, with the other leaves fixed.
* Fixed means equal over the three values: a pair that moves another leaf from F to N does not count as "other leaves held fixed", because `NOT`/`<>` can turn that into a different outcome path.
* A leaf that can never be `N` (a `NOT NULL` column compared with a constant) cannot show `N`; the generator records "N infeasible by schema" for it rather than asking for it.
* Option kept open (O3): also require, per leaf that can be `N`, a pair TRUE vs NULL in addition to TRUE vs FALSE. Cost: more rows. Benefit: catches the `col != 'x'` leaf that silently drops NULL rows. Default proposal: required only for leaves under `not_` or `!=`/`NOT IN`; otherwise TRUE vs FALSE is enough. Owner decision.

Lock and gate: the lock already lists required vectors per decision; `N` adds values to a column only for SQL decisions, which is a schema bump (section 5).

### 2.2 (B) Logic check with fake data, generated

For each required MC/DC vector, riskrated builds a row (and parent rows for foreign keys) that satisfies it, inserts into a throwaway schema, runs the **real statement**, and asserts the row comes back if and only if the boolean model says the outcome is true.

Steps `[UNVERIFIED]`:

1. **Schema.** `Base.metadata.create_all(engine)` from the project's own SQLAlchemy metadata, into an in-memory SQLite database (phase 1) or a throwaway Postgres schema in a service container (phase 2). Never a project database URL (section 6).
2. **Solver.** A small solver over column types for the simple leaf forms. For each leaf and each wanted value (T, F, N) it picks a column value:

| Leaf | T | F | N |
|---|---|---|---|
| `col = const` | const | a different value of the column type | NULL (nullable only) |
| `col != const` | different value | const | NULL |
| `col IS NULL` / `IS NOT NULL` | NULL / non-null | non-null / NULL | never |
| `col > param`, `<`, `>=`, `<=` | param plus one step of the type | param (or minus one step) | NULL |
| `col IN (...)` / `NOT IN` | first member | a value not in the list | NULL (note: `NOT IN` with a NULL in the list is never TRUE) |
| `col LIKE 'p%'` | `p` plus filler | filler that cannot match | NULL |
| `col = other_col` | equal values | different values | NULL in one |

   Parameters: the statement's bound parameters are taken from the call site where they are constants; where they are variables (`org_id`), the generated test supplies two distinct invented values (`org_id` and `other_org`). The test calls the function under test **only when it is a pure query builder**; otherwise it executes the statement text built from the source expression (section 8, Q4).
3. **Row assembly.** One row per required vector, with other columns filled by a type default (`NOT NULL` text gets a fixed string, integers fixed ints, UUIDs derived from a seed, datetimes from a fixed epoch constant, never the clock). Leaves that share a column (`age > 18` and `age < 65`) are solved jointly; an unsatisfiable vector is reported as **infeasible by solver** (maps to the existing `infeasible` vector class, with the proof text), not silently dropped.
4. **Parents.** For each foreign key in a needed row, insert a parent row first (recursively; solver-minimal values). Cycles and self-references use a nullable column or are reported as unsolved.
5. **Run and assert.** One statement execution against all rows of a pair (so the filter acts over both and the `id` identifies each), compare returned ids to the model's expected set. The test fails if a row is returned that should not be (a leaf that is missing or too loose: the tenant leak) or is missing that should be.
6. **Output.** A generated test file the project commits and runs in its own CI, like `rr pattern apply` (`docs/how-it-generates-patterns.md`): header with the decision id, source hash and generator version, the rows as plain literals (not generated at test time), one test per decision. `rr scan --check` fails the "evidence is current" rule if the source hash in the header no longer matches. The evidence is a test that executes; riskrated does not run it itself in the gate, it reads its result like any test result (`rr run`).

**What (B) proves.** On those rows, in that dialect, the written predicate returns exactly the rows its boolean model says. In particular it proves a tenant filter is present and applied to the right column: a row of `other_org` is not returned. Dialect included: SQLite and Postgres can differ (collation, `LIKE` case, integer division, NULL ordering).

**What (B) does not prove.**
* That the application passes the right parameter (`org_id` from the session, not from the request). That is a different bug; (A) or an authorization test sees it.
* That any project test covers the decision. That is (A).
* Anything on rows it did not build: data that violates a constraint the metadata does not declare, triggers, row-level security policies and views in the real database, collations different from the CI database.
* The result for a dialect other than the one it ran on.

**Why (B) is attractive for a reader who is not a database person.** Most projects have few tests that create the awkward rows (a deleted document in another organisation that is also published). (B) builds them. It needs no existing test data and no production data, and it verifies a tenant filter for real, against a real database engine rather than reading the SQL text. Its limits are the cases where a made-up row cannot be made legal or the leaf is not a plain comparison:

* **NOT NULL and foreign-key constraints.** A vector asking for `org_id` NULL cannot be inserted if the column is `NOT NULL`: reported "N infeasible by schema". A foreign key needs a parent row whose own constraints must be met; deep chains cost rows.
* **Enums.** Solved from the declared members (F: a different member); a `CHECK` constraint or a domain type outside the metadata is unknown to the solver.
* **JSON and array operators** (`->>`, `@>`, `ANY(array)`): not in the simple set; solver unsolved in phase 1 and 2, reported not evaluated.
* **Dialect functions** (`lower()`, `date_trunc`, `similarity`, full-text search): need per-function inverse rules or are unsolved.
* **Time-dependent leaves** (`now()`, `current_date`, `created_at > now() - interval`): the solver can use a value relative to a frozen time only if the statement takes the time as a parameter; a raw `now()` is not frozen by the client, so the decision is reported not evaluated unless it is replaced by a parameter, or phase 2 uses a transaction-level fake clock `[UNVERIFIED]`.
* **Correlated subqueries** (`EXISTS (select ... where child.doc_id = Document.id)`) and **CTEs**: the leaf's value depends on other tables; phase 1 does not solve them; they are reported not evaluated, listed in the report as the remaining waivable class.

## 3. Scope ladder

Each phase has an observable acceptance that can be checked by someone who did not write it. Days are rough `[UNVERIFIED]`.

| Phase | Scope | Done means | Days |
|---|---|---|---|
| 10.1 | SQLAlchemy 2.0 Core and ORM `select`, `update`, `delete`; leaves `col = const/param`, `IS NULL`, `col > param`; SQLite only; (B) and the (A) hook | on an invented app of at least 12 statements (a `Document` table with `org_id`, `deleted_at`, `status`, an `Org` parent, a `User` table), `rr scan` + generated test + `rr run` turn every decision whose leaves are in this set from `untraceable` to `evaluated`; removing the `org_id` leaf from the source makes the generated test fail (checked by a test of the tool, not by hand); (A) records vectors for the project's own tests in the same app | 15 to 20 |
| 10.2 | Postgres in a CI service container; `IN`, `LIKE/ILIKE`, `NOT IN`, enums, `NOT NULL` handling, `col = other_col`; join froms | the same app runs on Postgres in CI; one case where SQLite and Postgres disagree is detected (e.g. `LIKE` case sensitivity) and shown in the report; unsolved leaves listed by reason | 10 to 15 |
| 10.3 | Raw SQL strings (`text("...")`, `cursor.execute("...")`) via a SQL parser (`sqlglot` or `sqlparse` `[UNVERIFIED]` which; dialect-aware) | a raw-SQL twin of the invented app gives identical decisions and vectors to the ORM version; a string built by concatenation is **not** guessed and is reported unanalyzable with its line | 10 to 15 |
| 10.4 | Other ORMs (Django QuerySet and `Q` objects, others) as separate analyzers | one ORM done at a time, each with its own analyzer id and corpus, no change to the shared evaluation core; Django first because `Q` objects are a closed algebra | 15 to 20 each |

Phases 10.1 to 10.3 are one release train. 10.4 is separate planning per ORM.

## 4. Gate integration

* A decision is in one of: `untraceable (database-evaluated)` (today), `waived`, **`evaluated`** (new). `evaluated` needs valid evidence: (B) with a passing, current generated test for every required pair, or (A) with the pairs seen in the recorded vectors, or both. Either alone satisfies the gate for the pairs it covers; the report says which source supplied each pair. (A)-only for a pair that (B) cannot solve is allowed and labelled.
* A waived decision that now has valid evidence is reported `evaluated`, and its waiver is flagged `removable` (a warning that lists the dispositions to delete; never auto-deleted). An expired waiver on an evaluated decision is not a failure.
* Evidence validity: the generated test header's source hash equals the current statement hash, the generator version is current, the test passed in the last run, and the run is recorded in the results `rr run` already stores.
* **Schema and lock changes expected** `[UNVERIFIED]`: lock schema 2 to 3 (one-time regenerate, as in the previous bump): per-decision `evaluation` block (`mode: database`, dialects, leaf kinds, vector values may be `T/F/N`, infeasible-by-schema reasons); the evidence file format for (A) (`riskrated-sql-vectors/1`, vectors and counts only); the generated test header. The trace result gains a `source` per pair (`python-trace`, `sql-probe`, `sql-generated`).
* **Report prints**, per decision: id, leaves, each pair with its source, any leaf `not evaluated` with the reason from the list in section 2.2, and a summary line `N SQL decisions: E evaluated, W waived (R removable), X not evaluated`. The existing "untraceable" wording is kept for decisions with no evidence.
* **Determinism.** Fixed seeds for any generated identifier (UUIDs from a hash of decision id and row label); rows inserted and compared sorted by primary key; datetimes from constants, never the wall clock; the solver iterates columns in declaration order; generated files byte-identical for the same source and generator version (a test of the tool asserts this).
* A gate failure from (B) means a real query-vs-model mismatch. The report says so plainly and names the row that was returned (by its label, such as `row[org=other, deleted=no]`), never its values.

## 5. Interaction with existing pieces

* MC/DC pairing, masking and unique-cause logic stay in one place; SQL adds the `N` value and the kept/not-kept outcome mapping, not a second pairing engine.
* `rr scan gaps --template` lists SQL pairs as gaps with the new reason `database-evaluated: no evidence`.
* Mutation (`docs/how-it-mutates-security-decisions.md`): a dropped `.where` leaf is a natural mutant. Evidence (B) should kill it; adding that to the mutation catalogue is an acceptance item for 10.1 `[UNVERIFIED]`.
* Data map and `rr check authz`: unchanged.

## 6. Security and data handling

1. **No production database URL, ever.** (A) probes the engine the test already uses; (B) builds its own SQLite file or schema and has no setting that takes a URL. If the Postgres test URL contains a host that is not loopback or a CI service name, the generated test refuses to run unless an explicit environment variable naming a throwaway schema is set `[UNVERIFIED how best to check]`.
2. **Probes are read-only** `SELECT`s inside the test's own transaction, run on the same connection. They never commit and never open another connection. A probe that errors is recorded as `probe-error` with the exception class only, and the statement's own result is untouched.
3. **Never log row data.** Vectors and counts only. Parameter values are not stored; only their kind and whether they were NULL. The evidence file has no column values and no table row identifiers. Test failure messages use row labels, not data.
4. The probe adds work to every test statement; it is off unless `rr run --sql-evidence` (or the config) is on, and it is bounded: at most a configured number of rows per statement (default 1000, sorted by primary key) is probed, and truncation is recorded `[UNVERIFIED default]`.
5. Fake data uses invented values only (`org-a`, `org-b`), never copied from the project.

## 7. Tests for the tool itself

* Solver unit tests: each leaf form, each wanted value, nullable and not-nullable columns, joint leaves on one column, an unsatisfiable pair.
* Three-valued logic table tests for `and_`, `or_`, `not_` with `N`.
* An invented corpus app (`Document`, `Org`, `User`) with the correct query, and versions with a dropped tenant leaf, a dropped soft-delete leaf, `or_` replaced by `and_`, and `==` replaced by `!=`: (B) must fail each mutant and pass the original.
* Determinism test: generate twice, byte-compare.
* A decision whose leaf is unsupported is reported `not evaluated` with the exact reason, never `evaluated`.

## 8. Risks and open questions

1. **Matching a statement to a decision id (A).** The call-site line may differ from the `.where` line in a builder that is assembled in one function and executed in another; the stack at execution time may be inside a framework. Fallback: match by compiled leaf text. Ambiguity (same leaf text in two decisions) must be reported, not guessed.
2. **ORM-level rewriting.** SQLAlchemy `with_loader_criteria`, global filters, `Query.enable_assertions` and soft-delete mixins add conditions the source does not show. The compiled statement has them, the decision does not. Do we treat them as extra leaves or ignore them? Proposal: report them as "leaves added by the framework" in the probe and require nothing about them.
3. **NULL policy (O3 above).** Is TRUE vs NULL required per nullable leaf, or only under negation? Needs an owner decision and one worked example in the docs.
4. **Parameters from application code (B).** Running the function under test needs fixtures; running only the statement text loses the connection to the source. Whether (B) imports the project's function (needs the project's session and settings) or recompiles the extracted expression is open.
5. **Non-simple leaves are common in real code.** The spike (section 9) measures it. If the solved share is low, (B) is worth less than expected and (A) carries the plan.
6. **SQLite vs Postgres drift.** A check that passes on SQLite may fail on Postgres (type affinity, `LIKE`, boolean columns). 10.1 labels evidence with its dialect and the project's real dialect may differ; the gate must not accept SQLite evidence for a Postgres project without saying so.
7. **Check constraints, triggers, defaults and row-level security** are outside the metadata, or applied only by migrations. `create_all` does not reproduce migrations. Option: build the schema from the project's alembic migrations instead `[UNVERIFIED feasibility]`.
8. **Solver blow-up and unsatisfiable vectors.** Many leaves on one column, or `col = a AND col = b` (a contradiction), give infeasible vectors; the existing infeasible-vector handling needs a proof text per case.
9. **Async engines and sessions.** SQLAlchemy `AsyncEngine` events go through the sync engine; probes must run on the same connection without crossing the greenlet bridge unsafely `[UNVERIFIED]`.
10. **Probe cost and side effects.** Probing `UPDATE ... RETURNING`, `SELECT ... FOR UPDATE` or functions with side effects (`nextval`) can change state. The probe must strip locking and never call a volatile function; statements containing one are skipped and reported.
11. **Maintenance burden of generated tests.** A source edit voids the evidence and a developer must regenerate. A noisy regenerate loop will cause waivers to come back. Measure on the spike's app.
12. **Qualified-statement claim.** Passing (B) is not a claim that the service is free of tenant leaks (it does not prove the parameter or that every query is analysed). Wording must say so everywhere the result is printed.
13. **Licensing and dependencies.** A SQL parser (10.3) and any Postgres driver are new dependencies; both must be optional extras with licences reviewed (`docs/third-party-licences.md`).

## 9. First spike (2 days) `[UNVERIFIED]`

Goal: one number, plus a list of the leaves that failed and why.

* Build one invented SQLAlchemy 2.0 app (in a scratch directory outside the repo until the owner agrees to add it as a corpus): tables `Org`, `User`, `Document(org_id, owner_id, deleted_at, status, title, created_at)`, plus `Comment` with a foreign key to `Document`; 20 query functions of the kinds real services have (list by tenant, fetch by id and tenant, soft delete, search by title, visibility `or_`, date window, a join, one `EXISTS`, one JSON column, one `now()`, one `ILIKE`).
* Day 1: run the existing scan to count the SQL decisions and leaves; write the solver for the table in 2.2 and a throwaway SQLite harness that inserts rows per vector and runs the statements; no output format yet.
* Day 2: measure. Report: (1) decisions and leaves found; (2) leaves the solver handled; (3) vectors infeasible by schema; (4) vectors solved where the statement ran and matched the model; (5) the three mutants of the tenant filter detected; (6) the leaves left, grouped by reason. Also record how (A)'s statement matching behaved on three of the tests (risk 1).
* Decision rule: if (B) solves at least 60 percent of leaf-decisions and catches all mutants, start 10.1; if under 30 percent, restructure around (A) first. Thresholds are guesses `[UNVERIFIED]`; the owner sets them.
* The spike writes nothing into the repository except its note under `docs/design/` (or the plan revision).

## 10. Open items for the owner

* O-S1: NULL policy (risk 3).
* O-S2: whether (B) may import project code (risk 4).
* O-S3: whether a SQLite-only evidence class is acceptable to the gate for a Postgres project (risk 6), and at which tier.
* O-S4: whether the waiver for database-evaluated decisions stays at all once 10.2 is done, or becomes a fallback for the listed unsupported classes only.
