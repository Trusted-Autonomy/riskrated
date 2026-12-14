---
type: plan
title: Phase 2 - Decision engine
description: Extract compound boolean decisions (Python first, then Rust and TypeScript), compute MC/DC vectors, scaffold test stubs, link decisions to requirements, and run a deterministic CI drift and change-impact scan.
tags: [assurance, mcdc, static-analysis, tree-sitter, phase-2]
timestamp: 2026-10-11
---

# Phase 2: Decision engine

Revised after the red team review (`99-red-team-review.md`, themes T2, T5, T6, T7, T10).

## 1. Goal and why now

Turn the hand-written MC/DC tables (two authorization gates and a three-condition product-scope decision) into something a machine derives, tags and re-checks. After this phase, a compound authorization decision is an addressable object with a stable ID, a requirement link, a derived vector table, tagged tests, and a CI check that notices when the code changes under it.

Structural coverage finds gaps in requirements-based tests; it does not prove correctness. This phase therefore derives *what structure must be exercised*, and ties each decision to a requirement so a gap can be dispositioned (section 5), never just filled with a generated stub.

## 2. Scope and non-goals

In scope: decision IR, analyzers, MC/DC vector computation, test scaffolds (a starting aid only), tagging convention, requirement links, lockfile, static drift and change-impact scan (`scan --check`, `scan --update`), scope-exclusion log.

Not in scope: running tests or measuring what executed (phase 4), waivers (phase 3), discovering which decisions deserve MC/DC beyond a register-driven scope (phase 5).

**Status (T4, T4s, T5, T6 partial).** The language registry, the Rust analyzer (`rust-ts-v1`) and the TypeScript analyzer (`typescript-ts-v1`) are built; see `docs/languages.md`. The Rust spike is a conditional go; the TypeScript analyzer is built on the same grammar family and method. Both corpora are author-labelled (57 Rust files, 52 TypeScript files), no miss rate is claimed, the labelling-by-someone-else requirement below is still open and the Rust and TypeScript v1.0 claims are withheld. T4's pinned grammar commit and hash, the real-Rust-repo sample, T6's real-world TypeScript sample, the optional-chaining rule for `?.`, the source-rewriting spike and any Rust or TypeScript tracer are not done. JavaScript is not analyzed.

**Delivery order (release gate A first).** The Python analyzer and everything that depends only on it (T1 to T3, T7 to T16) are the gate-A deliverable. The Rust analyzer (T5) and TypeScript analyzer (T6) each start with a time-boxed spike and have their **own go/no-go** before full build. Rust remains a v1.0 requirement (per the owner's instruction; decision D-A on parallel versus sequenced start is open, so spikes may begin early). TypeScript is a v1.0 analyzer; its tracer is Phase 4c.

## 3. Inputs

- The three hand-derived tables in the first adopter's service's tests and security map: **golden fixtures**. The engine must derive the same required pair sets. They are independent of the solver because a human derived them before the solver existed.
- Phase 1b register schema (`decisions[]`, `requirements[]` links) and the control baseline.

## 4. Definitions (so reviewers can challenge them)

- **Condition:** an atomic boolean subexpression containing no binary boolean operator (`and`, `or`, `&&`, `||`). **A condition may contain a unary NOT.** `not (a and b)` is a decision whose negation is handled by the expression tree, not a separate condition.
- **Chained comparisons** (`a < b < c`) hide an implicit AND with short-circuit. They are expanded into conditions (`a < b`, `b < c`) with that AND in the tree. Comparisons are never treated as atomic when chained.
- **Decision:** any boolean expression with at least one binary boolean operator, whether or not it directly controls a branch. This includes `if`, `while`, ternary, guard, `assert`, match guard, `&&`/`||` as control flow, **and non-branching uses** such as `return a and b` and `ok = a and b` followed by `if ok`. For intermediate booleans the analyzer either follows the data flow within the function (single assignment, no intervening mutation) and merges the expression into the consuming decision, or marks the decision `unanalyzable` with the reason. It never silently ignores it.
- **Criterion, per project, default masking MC/DC.** Each condition must be shown to independently affect the outcome. Other conditions may be masked by short-circuit evaluation. **Unique-cause MC/DC** (all other conditions held fixed) is the strict option and is available only where no strongly coupled conditions exist.
- **Coupling classes** (each decision is classified; the class selects the analysis):
  1. *Uncoupled:* all conditions independent. Both criteria apply.
  2. *Identical-condition repeat* (the same condition text twice): unique-cause is impossible. Masking applies, and the repeated occurrences are treated as one condition for pair purposes with the reasoning shown.
  3. *Shared-variable* (same variable or operand in different conditions, e.g. `x > 0 or y > x`): masking applies; vectors are checked for feasibility.
  4. *Value-coupled* (conditions that constrain each other, e.g. `x > 5 and x < 3`, `x > 0 or x <= 0`): some vectors are infeasible. Detected by same-operand comparison analysis. Infeasible vectors are reported, not silently dropped (see feasibility, below).
- **Feasibility note per vector.** Every vector carries `feasible`, `infeasible-by-coupling` (with the constraint that rules it out) or `unknown`. A required pair that depends on an infeasible vector routes to a gap disposition (section 5) instead of failing silently or being passed.
- **Language semantics are part of the analysis.** Evaluation order and short-circuiting differ (Python `and`/`or`; Rust `&&`/`||`, `if let` chains; TypeScript `&&`/`||`/`??` and optional chaining). Optional chaining and `??` are treated as decisions only when they guard a consequence; each analyzer documents its rule.

## 5. Formal pair selection and gap disposition

For a decision with conditions `c_1..c_n` and outcome `d`, a **vector** is `(v_1..v_n, d)` where `v_i` is `T`, `F` or `U` (unevaluated because of short-circuit). The expression tree plus the language's short-circuit model determine which `v_i` are `U`.

- **Unique-cause pair for `c_i`:** two feasible vectors where `v_i` is `T` in one and `F` in the other, every other condition has the same value in both (all evaluated, none `U`), and `d` differs.
- **Masking pair for `c_i`:** two feasible vectors where `v_i` is `T` in one and `F` in the other, both evaluated, `d` differs, and for every other condition `c_j` either `v_j` is equal in both **or** `c_j` is `U` (masked) in at least one of the two vectors **and** the tree shows that change in `c_j` could not have produced the difference in `d` (i.e. `c_j` is masked by the evaluation of other conditions in that vector). `U` never compares equal to a value; it is only allowed through the masking rule above, and the check uses the expression structure, not just the vector.
- **Where pairs come from:** a pair may be drawn from two separate tests (phase 4 checks each vector comes from a passing test), but each vector must come from a single evaluation of the decision.
- **Set selection:** the solver returns an **irreducible** set (no vector can be removed without losing a pair for some condition). It does not claim a minimum, because a minimum is a set-cover problem; if the engine can prove minimum for small `n` by exhaustive search it says so, otherwise it says "irreducible".
- **Independent oracle.** A separate brute-force verifier, written without importing the solver, recomputes from the truth table whether a candidate vector set satisfies the criterion. It lives outside the package's solver module and is part of the phase 1a oracle approach (`07-tool-qualification-plan.md`).

**Gap disposition record.** When a required pair has no real test, or depends on an infeasible vector, the register links a record with exactly one kind: `requirement-test-added` (a reviewed requirements-based test now covers it), `dead-or-deactivated-code` (the code is removed, or justified as defensive with a reachability argument), `derived-requirement` (a new requirement is recorded and tested), or `waived` (phase 3 waiver). Records carry reviewer, date and independence statement.

**Scaffolds are a starting aid.** The generated stubs fail by default and **do not satisfy any gate**. A vector is satisfied only when a reviewed test replaces the stub and cites the requirement ID of the decision.

## 6. Interfaces produced

**Decision IR (language neutral):** `Decision{id, language, path, span, function, expression_tree, conditions[], consequence, coupling_class, analyzable (bool plus reason), source_hash, requirement_ids[]}` with `Condition{id, text, normalized}`.

**Stable ID:** `<path>::<qualified-function>::<ordinal>` plus `source_hash` over the normalized expression. The ID survives reformatting and unrelated edits; a change to the expression changes `source_hash`, which is what makes the drift scan work.

**Lockfile** `riskrated.decisions.lock.json`: per in-scope decision, the conditions, the derived vector set with feasibility notes, the required pairs, the criterion used, `source_hash`, and `requirement_ids`. Committed, reviewed in PRs, and part of the control baseline (a weakened criterion or scope is a loosening).

**Test tag convention** (any language, machine readable): `mcdc: <decision-id> v<k>` plus `req: <requirement-id>` as a pytest marker, a Rust attribute macro or doc tag, and a vitest annotation. Replaces the comment-only tables.

**Scope-exclusion log:** every decision or file excluded from scope (by path, band or `unanalyzable`) is listed with the reason in every report. Exclusions are visible, never silent.

**CLI:** `rr decisions list|show`, `rr mcdc table <id>`, `rr mcdc scaffold <id>`, `rr scan --check` (CI), `rr scan --update`, `rr scan --impact <ref>`, `rr scan --sample <n>` (random-sample miss-rate audit).

**Analyzer plugin interface:** `extract(source, path) -> list[Decision]`, `semantics: ShortCircuitModel`. A new language is one plugin plus fixtures. Plugins are allowlisted by hash (`08-library-threat-model.md`).

## 7. Work breakdown

| Task | Description | Acceptance check |
|---|---|---|
| T1 | Decision IR, expression tree, canonical normalization and hashing | Reformatting a file does not change IDs or hashes |
| T2 | MC/DC solver per section 5: truth-table enumeration, short-circuit model, `U` handling, both criteria, irreducible set, feasibility notes. Performance cap on conditions per decision (see section 10a) | Matches the three golden fixtures exactly; property test: every returned set satisfies the criterion |
| T2b | Independent brute-force oracle (no imports from the solver), run in CI against the solver on generated expression trees | Oracle and solver agree on all trees up to the cap; any disagreement fails |
| T3 | Python analyzer (`ast`): if/while/ternary/assert/comprehension filters/match guards/`not`/chained comparisons expanded, plus returned and assigned booleans with data-flow merge or `unanalyzable` | Golden fixtures plus a first-adopter corpus; each of the new decision forms has a fixture |
| T4 | tree-sitter base: grammar pinning by commit and hash, reproducible grammar build, query runner, shared expression-tree builder, parse-failure-rate gate | Grammars loaded by pinned hash; unparseable in-scope file fails closed |
| T4s | Spikes (time-boxed): Rust and TypeScript analyzer feasibility, including macro and optional-chaining handling | Each spike ends in a recorded go/no-go for T5 and T6 |
| T5 | Rust analyzer (after go): `&&`, `||`, `!`, `if let` and let-chains, `match` guards, `matches!`, returned booleans | Fixture corpus including a real Rust repo sample; macro-hidden decisions marked `unanalyzable` |
| T6 | TypeScript analyzer (after go): `&&`, `||`, `??`, ternary, optional chaining rule, returned booleans | Fixture corpus including a second adopter's TypeScript sample |
| T7 | Coupling classification and feasibility notes (identical, shared-variable, value-coupled; same-operand comparison detection) | Fixture per class; infeasible vector reported with its constraint |
| T8 | Lockfile writer and reader, deterministic output | Byte-identical on repeat runs |
| T9 | Scope selection (register rows at or above a configured tier, or explicit) plus the scope-exclusion log | Unit tests with a fake register; every exclusion appears in the report |
| T10 | Requirement links: `requirement_ids` per scoped decision, gate that every scoped decision cites at least one, `req:` tag convention | Scoped decision without a requirement fails |
| T11 | Test scaffold generator (pytest, Rust, vitest) emitting one failing stub per vector; stubs carry a "not satisfying" marker | Unfilled or marker-bearing stubs never satisfy a gate |
| T12 | Drift scan `--check`: new in-scope decision, changed `source_hash`, removed decision, orphaned tag, stale lock; downstream impact printed | Each drift kind has a fixture and a distinct message; exit 1 |
| T13 | Change-impact analysis `--impact`: map changed files and symbols (not only decision hashes) to register rows, tests and evidence; mark affected evidence **stale until re-run**; a function body, dependency or config change inside a row's `implementation[]` triggers it | Fixture: a non-decision edit in a row's file marks that row's evidence stale |
| T14 | `--update`: recompute lock and vectors, list what a human must re-review, and **record the review** (reviewer, time, scope). Never changes tests or waivers itself | Review record required before the lock change merges |
| T15 | Gap disposition records and the register link; random-sample audit `--sample` that reports a measured miss rate | Missing disposition fails; sample report produced on the first adopter's service |
| T16 | Docs and a CI recipe for GitHub Actions; CI time budget measured | Sample repo gets drift-scan CI in under 15 minutes; budget met (section 8) |

## 8. Verification of this phase

Library risk rows seeded (scores per the phase 1b rubric; independent re-score pending):

| ID | Risk | Score |
|---|---|---|
| LIB-10 | Analyzer misses a decision form (including returned or assigned booleans, chained comparisons, NOT), so an authorization decision is silently unscoped or mis-modeled | 20 |
| LIB-11 | Solver returns a vector set that does not actually satisfy the criterion, or mishandles unevaluated conditions | 20 |
| LIB-12 | Normalization collision: a changed expression keeps the same hash, drift scan stays green | 20 |
| LIB-13 | Language semantics wrong (short-circuit, evaluation order), or an infeasible vector is treated as reachable | 16 |
| LIB-14 | A scope exclusion or `unanalyzable` marking hides a real authorization decision and nothing reports it | 16 |
| LIB-15 | A non-decision change (function body, dependency, config) leaves stale evidence trusted | 16 |

Independent checks, not only unit tests:

1. **Independent oracle (T2b):** a brute-force verifier that does not import the solver recomputes criterion satisfaction from the truth table. It is checked into the oracle corpus described in `07-tool-qualification-plan.md`.
2. **Hand-derived golden fixtures:** the three human tables are independent of the solver by construction.
3. Cross-check the Python analyzer against a second method on the first-adopter corpus (compare decision sets from `ast` and a tree-sitter Python parse).
4. **Measured miss rate:** `scan --sample` draws a random sample of boolean expressions, a reviewer labels which are decisions, and the report states the miss rate with its sample size. "Zero missed" is claimed only for the labeled fixture set, never in general.
5. Differential tests of Rust and TypeScript analyzers against samples labeled by someone other than the analyzer's author.
6. **Self-application** (supplementary, never the independent check): the engine runs on its own source, including the waiver validator; the tables are compared with hand-derived ones from a different author.

## 9. Exit criteria

**Gate A (Python usable):**
1. All three golden fixtures derived exactly by the solver; the independent oracle agrees with the solver on all generated trees.
2. Python analyzer passes its labeled corpus with zero missed decisions on that set, and `scan --sample` on the first adopter's service reports a measured miss rate with sample size.
3. Drift scan detects each drift kind and a non-decision change-impact case in CI on a sample repo, and is clean on a no-op change.
4. Scope-exclusion log and requirement-link gate work end to end on the first adopter's service.
5. LIB-10 to LIB-15 have both evidence layers.
6. The first adopter's service runs `scan --check` in CI within the time budget: PR drift scan under 3 minutes on the first adopter's service; full `--sample` audit nightly, not on PRs.

**Gate D contribution (multi-language v1.0):** Rust and TypeScript analyzers each pass their own go/no-go after their spikes, pass labeled corpora labeled by someone other than the author, and report a measured miss rate with sample size. A "no-go" on either is recorded with the reason and blocks the v1.0 claim for that language.

## 10. Risks and open questions

| # | Risk | Mitigation |
|---|---|---|
| a | The condition cap blocks real code | See 10a: it is a performance and review-effort limit. Over-cap decisions are `unanalyzable`; they fail only when in scope; each is listed in the scope-exclusion log |
| b | tree-sitter grammar updates change node names | Pinned grammars, reproducible build, fixture corpora per grammar version |
| c | Rust macros hide decisions | Analyzer sees written source, not expansion; macro-heavy code is `unanalyzable`, which fails closed when in scope |
| d | Masking versus unique-cause is a regulatory choice | Per-project config, recorded in the lockfile and the report; changing it is a loosening under the control baseline |
| e | Data-flow merging is wrong for aliased or mutated booleans | Conservative rule (single assignment, no intervening mutation); anything else is `unanalyzable` |
| f | Rust and TypeScript spikes come back no-go | Recorded; v1.0 claim for that language is withheld rather than weakened |
| g | Timeline pressure moves Rust ahead of the Python gate (D-A open) | Spikes may start early; the full Rust build is sequenced after gate A unless the owner decides otherwise |

### 10a. Condition cap (replaces an earlier unsupported justification)

The earlier text justified a 12-condition cap by citing standards practice. That claim had no basis and is removed. The cap is a **performance and review-effort limit**: truth-table enumeration at 12 conditions is cheap, but the vector sets become too large for a human to review, and test effort grows with them. The cap is configurable. A decision over the cap is `unanalyzable`. When code is restructured only to fit a cap, the change requires a **re-verification note** (what changed, why behavior is preserved, which tests were re-run), because restructuring alters the code under verification.

## 11. Size and ordering

Size L for the Python path, plus Rust and TypeScript analyzers each sized M after their go decisions. Rough estimates (agent-assisted person-weeks, low confidence, replaced by phase 1a actuals): Python path 5 to 8; Rust analyzer 3 to 5; TypeScript analyzer 3 to 5. **Stop rule:** if actuals pass 1.5 times the high estimate, stop and re-plan.

Order: T1, T2 and T2b first (pure logic), then T3, then T7 to T16 on the Python path (gate A). T4 and the spikes T4s can start in parallel with T3. T5 and T6 follow their go decisions. Depends on Phase 1b (register schema, baseline, requirement links); it does not depend on Phase 3.
