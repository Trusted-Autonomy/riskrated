---
type: plan
title: Phase 4 - MC/DC verification by tracing
description: Structural gap analysis by condition-level tracing of real test runs, Python first (no-waivers mode), with Rust (4b) and TypeScript (4c) as separate go/no-go sub-phases and waiver integration after phase 3.
tags: [assurance, mcdc, instrumentation, coverage, phase-4]
timestamp: 2026-10-11
---

# Phase 4: MC/DC verification by tracing (structural gap analysis)

Revised after the red team review (`99-red-team-review.md`, themes T3, T5, T7, T10).

## 1. Goal and why now

Phase 2 says which vectors a decision needs and which requirement it serves. This phase checks, from observed execution, whether tests produced them. Citation ("test X covers vector 2") can rot or lie. Tracing records, for every evaluation of an in-scope decision during a test, which conditions were evaluated and to what, and which test caused it. The gate then looks for an independence pair per condition in observed data.

**What the gate claims, precisely.** It reports **structural gaps**: conditions whose independent effect no passing test has demonstrated. It does not prove the code correct, and a clean result does not mean requirements-based testing is complete. Every gap is dispositioned (section 3), never just filled. Observation is also not assertion; the mutation check (section 3) addresses that for the decisions where it matters most.

## 2. Scope and non-goals

In scope: Python tracer (pytest plugin) as the gate-A deliverable in **no-waivers mode**; evidence store; structural gap gate; gap dispositions; mutation check; per-decision report; later waiver integration (after Phase 3); Rust tracer (4b) and TypeScript tracer (4c) each as a separate sub-phase with its own go/no-go.

Not in scope: general line or branch coverage, tracing code outside in-scope decisions, MC/DC for compiled C and C++ (native tool output can feed the same evidence format later).

**Sequencing.** Phase 4 for Python **ships before Phase 3**. In no-waivers mode every `MISSING` condition fails; there is no waived outcome. Waiver application is added after Phase 3 reaches gate B (T9). Rust (4b) and TypeScript (4c) tracing start with spikes and are v1.0 (gate D) items; Rust stays in v1.0 per the owner (decision D-A on start timing is open).

## 3. Design

**Python tracer.** At import time a hook rewrites only modules that contain in-scope decisions (from the lockfile). Each atomic condition is wrapped in a probe that records its value and returns it unchanged, preserving evaluation order, short-circuiting and side effects:

```
a or b      ->   probe(D, 0, a) or probe(D, 1, b)       # b only recorded if reached
```

The probe takes the condition's value once, records its truthiness **at most once** (computed a single time and cached, never by calling `__bool__` or `__len__` twice), and returns the original object. The whole decision outcome is recorded by wrapping the decision expression. A vector is `(c0, c1, ..., outcome)` with `U` (unevaluated) for conditions not reached. Traces are keyed by pytest node ID, written per worker and merged, so `pytest-xdist` works.

**Two runs, not one.** (a) The **final test suite runs uninstrumented** and must pass. (b) A **separate tracing run** executes the rewritten modules. The pass/fail result of every test must be identical between (a) and (b); any difference fails the gate (LIB-34). Coverage is therefore stated to be **source-level**, and the report includes a source-to-compiled traceability note per language (CPython bytecode for Python; LLVM for Rust; the `tsc` or `esbuild` output for TypeScript) saying what the claim does and does not cover.

**Evidence store.** `.riskrated/evidence/<run-id>/` containing trace files, test results (JUnit XML), and a run record. The run record binds: git SHA, **hashes of the test files**, the **environment lock** (interpreter, OS, resolved dependency hashes), the lockfile hash, the config hash, the control-baseline hash, the tool version and the tracer hook version. **Each trace file is hash-bound to the run id and the hook version**, so a trace from another run, an older hook, or a hand-written file is rejected. The gate reads only a run record whose bindings all match the current tree; a missing, stale or mismatched record is a failure, and in CI a missing record is always a failure.

**Flake policy.** Any test used as half of a pair is rerun (default 3 times). A mixed result (pass and fail) fails the gate for the decision and flags the test. A test that passes only some of the time never supplies a pair.

**Structural gap gate.** For each in-scope decision and each condition, using the formal pair definitions in `02-decision-engine.md` section 5 (masking default, unique-cause optional): find two observed vectors, each from a **passing** test and each from a single evaluation, that form a pair. Output per condition: the pair with test IDs, or `MISSING`. In no-waivers mode `MISSING` fails. Each gap needs a **gap disposition record** (`requirement-test-added`, `dead-or-deactivated-code`, `derived-requirement`, or `waived` once Phase 3 exists). Tests that satisfy a pair must carry a `req:` tag for the decision's requirement; a bare generated scaffold never counts. After Phase 3 (T9), a validated waiver converts `MISSING` to `WAIVED(waiver-id)`, listed prominently in every report.

**Mutation check (assertion check).** A condition can be executed without any test asserting on the result. The check negates one condition at a time in a sandbox copy and requires at least one tagged test to fail. It is **mandatory for CRITICAL decisions that sit in an authorization path**, and off by default elsewhere (opt-in per decision or tier). The mandatory policy is switched on only after a **runtime-measuring spike (T2)** shows a bounded, cached design (mutants per decision, per-mutant test selection, cache key) that fits the CI budget; the measured numbers are recorded before the policy is enforced. Results appear as a separate mutation score and as a gate failure for mandatory decisions.

**Trace integrity against forgery and contamination.** The tracer hook is a privileged position in every test run. It runs in an isolated interpreter configuration with a cleared `PYTHONPATH` and no `sitecustomize`, loads only an allowlisted, hash-pinned entry point, and the gate's seeded-fault suite (section 6) proves that duplicated, reordered, cross-test-contaminated or forged traces cannot create a pair.

## 4. Interfaces produced

CLI: `rr mcdc run` (runs configured test commands twice, uninstrumented then traced), `rr mcdc check`, `rr mcdc report`, `rr mcdc mutate <decision-id>`, `rr mcdc disposition <decision-id>`.
pytest plugin entry point `riskrated-pytest` (opt-in via `-p`, allowlisted by hash). Evidence file format v1 (documented, language neutral, so native tools can feed it).
Config: `[mcdc] criterion = "masking"`, `scope_tier`, `mutation = "critical-auth|all|off"`, `flake_reruns = 3`, `waivers = "off|on"` (off until Phase 3). All of these are in the control baseline; weakening any is a loosening.

## 5. Work breakdown

| Task | Description | Acceptance check |
|---|---|---|
| T1 | Spike (4b): Rust MC/DC tooling status (LLVM source-based MC/DC and its toolchain requirements at implementation time, not assumed) with a working demo on a sample crate | Recorded go/no-go for 4b |
| T1c | Spike (4c): TypeScript rewriting approach with vitest (tree-sitter spans with sourcemap preservation versus a Babel plugin) | Recorded go/no-go for 4c |
| T2 | Spike: mutation check runtime, measured on the three golden decisions and a larger sample; bounded and cached design | Numbers recorded; policy decision made before mandatory enforcement |
| T3 | Python rewriter preserving semantics (and/or/not, ternary, walrus, async, comprehensions); truthiness recorded once | Differential test: rewritten module behaves identically on a large corpus including side-effect ordering and objects with side-effecting `__bool__` |
| T4 | pytest plugin: scope from lockfile, trace per node ID, xdist merge, isolated interpreter configuration | Two-worker run equals single-worker run |
| T5 | Evidence format v1 and store; run records bound to SHA, test-file hashes, environment lock, config and baseline hashes; trace hash binding to run id and hook version | Stale, mismatched or foreign trace rejected; missing record fails in CI |
| T6 | Two-run protocol (uninstrumented final pass plus separate tracing run) and result comparison | A test whose outcome differs between runs fails the gate |
| T7 | Structural gap gate and per-decision report, `req:` tag requirement, gap disposition records | Three golden decisions pass with retagged, reviewed tests; a bare scaffold does not satisfy a pair |
| T8 | Flake policy (reruns, mixed result fails, flaky test flagged) | Flaky-test fixture never supplies a pair |
| T9 | Waiver integration (after Phase 3 gate B): valid waiver converts `MISSING` to `WAIVED`; expired, revoked, mismatched-hash waivers do not | Matrix of waiver states; `waivers = "off"` still rejects all waivers |
| T10 | Mutation check (Python): sandbox mutants, per-mutant test selection, cache; mandatory for CRITICAL authorization-path decisions once T2 is done | Deleting an assertion from a covering test flips the mutation result; budget met |
| T11 | Performance budget and caching: instrument only in-scope modules; measured overhead | PR gate under 10 minutes on the first adopter's service; breakdown documented |
| T12 | Docs, CI recipe, retag the tests of the three golden decisions in the first adopter's service with `req:` tags | License server structural gap gate passes in CI (no-waivers mode) |
| T13 | 4b Rust tracer per T1, after go | Same golden semantics on a Rust sample; own exit review |
| T14 | 4c TypeScript tracer per T1c, after go | Same golden semantics on a TS sample; own exit review |

## 6. Verification of this phase

Library risk rows (scores per the phase 1b rubric; independent re-score pending):

| ID | Risk | Score |
|---|---|---|
| LIB-30 | Instrumentation changes program behavior (order, side effects, exceptions, truthiness evaluated more than once) | 20 |
| LIB-31 | Tracer misses evaluations (xdist crash, async, threads, forks, stale `.pyc`), or wrongly merges traces so a pair looks present falsely | 20 |
| LIB-32 | Gate passes on a stale, mismatched or forged run record or trace | 20 |
| LIB-33 | Executed-but-not-asserted vector counted as coverage | 15 (mitigated for CRITICAL authorization decisions by the mandatory mutation check; remains open elsewhere) |
| LIB-34 | Instrumented run passes while the uninstrumented run fails, or the reverse | 16 |

**Seeded-fault suites, both directions.** *Missing direction:* deleting any single covering test among the golden decisions turns the gate red. *False-present direction:* duplicated, reordered, cross-test-contaminated and forged traces, and a trace from a different run or hook version, must **not** create a pair. Both suites run in CI.

**Compatibility matrix:** stale `.pyc` caches after an edit; an xdist worker crashing mid-run (lost trace must not become a present pair); subprocess and fork paths; probes that must not swallow exceptions; interaction with pytest assertion rewriting and `pytest-asyncio`.

**Other checks:** differential execution of instrumented and original code on a large corpus; a brute-force oracle (independent of the tracer and the solver) recomputes pairs from raw traces; the uninstrumented/instrumented outcome comparison runs on every CI build.

## 7. Exit criteria

**Gate A contribution (Python, no-waivers mode):**
1. Both seeded-fault suites pass: 100% of single-test deletions among the golden decisions turn the gate red, and 0 forged, duplicated, reordered or contaminated traces create a pair.
2. Differential execution shows zero behavioral difference on the corpus, and the uninstrumented and traced runs produce identical pass/fail results.
3. License server runs `mcdc run` and `mcdc check` in CI; the three golden decisions pass from traces, with `req:` tags and reviewed tests, not citations or generated scaffolds. PR budget met (T11).
4. Mutation spike (T2) recorded; mandatory mutation enforced for CRITICAL authorization-path decisions, or the reason it is not yet enforceable is recorded and tracked.
5. LIB-30 to LIB-34 have both evidence layers.

**Later:** waiver integration (T9) passes its state matrix after Phase 3 gate B. **Gate D contribution:** 4b (Rust) and 4c (TypeScript) each pass their own go/no-go and exit review. A no-go is recorded with the reason and withholds the v1.0 claim for that language; it is never silently downgraded.

## 8. Risks and open questions

| # | Risk | Mitigation |
|---|---|---|
| a | Rust MC/DC tooling is unstable or nightly-only | T1 decides; fallback is source rewriting through the Phase 2 analyzer; no-go is recorded |
| b | Async, threads and process pools lose traces | Per-process writes merged at exit; unsupported shapes fail closed; a lost trace can only produce a missing pair, and the reverse-direction fault suite guards the opposite error |
| c | Import hook conflicts with other hooks (coverage, pytest assertion rewriting) | Ordered hook, compatibility matrix in section 6 |
| d | Mutation check too slow for CI | T2 measures first; bounded, cached design; mandatory only where the budget allows |
| e | Structural gaps are filled mechanically without understanding | Gap disposition records need a reviewer and independence statement; scaffolds never satisfy a gate |
| f | Source-level coverage differs from deployed object code | Reported as a limitation with a traceability note per language; uninstrumented final pass |
| g | Phase 4 Python depends on Phase 1b and Phase 2 only; waivers arrive later | No-waivers mode makes that explicit; `waivers = "off"` is the default until gate B |

## 9. Size and ordering

Rough estimates (agent-assisted person-weeks, low confidence, replaced by phase 1a actuals): Python path 5 to 8; Rust tracer (4b) 4 to 8; TypeScript tracer (4c) 3 to 6. **Stop rule:** if actuals pass 1.5 times the high estimate for a sub-phase, stop and re-plan it.

Order: spikes T1, T1c, T2 first and in parallel with T3. The Python path (T3 to T8, T10 to T12) is the critical path to gate A. T9 waits for Phase 3 gate B. T13 and T14 follow their go decisions and can run in parallel after gate A unless the owner directs otherwise (D-A).
