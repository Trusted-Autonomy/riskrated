---
type: plan
title: Tool qualification plan
description: Classifies each component of the library by use case and impact of an undetected defect, assigns a rigor level, defines independent oracles and the frozen mutation corpus, and states what the library does and does not claim.
tags: [assurance, tool-qualification, independence, oracle, plan]
timestamp: 2026-10-11
---

# Tool qualification plan

## 1. Goal and why now

The library replaces human review with gates. A defect that makes a gate pass when it should fail hides every defect downstream, so the library is a verification tool whose own trustworthiness has to be argued, not assumed. Self-application (the library checking itself) shares the author's blind spots and cannot be the whole argument. This plan fixes what each component may be trusted for, how its defects would be detected by something other than itself, and what evidence a consumer receives so they can build their own qualification argument. It starts in Phase 1a, because the first gates ship there.

## 2. Scope and non-goals

In scope: component classification, rigor derivation, independence rule, independent oracles, the frozen mutation corpus and its checker, the per-release evidence bundle, problem reports and baselining, the matrix to LIB risk rows.

Not in scope: certification of the library for any regulated credit. **Explicit non-claim: this library is not qualified for certification credit, and nothing it produces may be presented as qualified-tool output.** A consumer who needs that must run their own qualification using the evidence bundle in section 5, with their own authority. No standard clause numbers are cited anywhere in this plan.

## 3. Inputs

- `99-red-team-review.md` theme T3 (REL-1, AUTO-8, AERO-3, AERO-12, FIN-R11, FIN-R12).
- `00-plan-of-plans.md` section 5 rules 1, 9, 10.
- The per-phase LIB risk rows in plans 01 to 06 and the new rows in `99` section 4.

## 4. Classification and rigor

### 4.1 Derivation rule (a heuristic, stated plainly)

For each component and each use case, record:

- **Impact:** what happens if the component has an undetected defect. `I3` = can hide a defect in a consumer's software or let an unauthorized change through (false green, forged waiver). `I2` = can degrade the quality of a decision a human then still makes (noisy or misleading output). `I1` = inconvenience only.
- **Detection:** how likely the defect is to be caught by something other than the component itself. `D1` = an independent mechanism will almost certainly catch it. `D2` = partial (for example a human reviews the output). `D3` = nothing downstream would notice.

**Rigor level:** `I3 with D3` = **R3**; `I3 with D2` or `I2 with D3` = **R2**; everything else = **R1**. Any component whose only detection mechanism is itself is **D3**. This is a project heuristic, not an equivalent of any external level scheme. The rule may be changed only through a baseline change record.

Rigor tiers drive requirements:

| Level | Requirements |
|---|---|
| R3 | Independent oracle by a different author; frozen corpus cases; mutation score recorded; independent review under the independence rule; two-person release approval when `min_signers` allows |
| R2 | Independent oracle or independent review of the test set; corpus cases for each known failure mode |
| R1 | Normal tests and review |

### 4.2 Components

| Component | Use case | Impact of undetected defect | Detection today | Rigor | Phase |
|---|---|---|---|---|---|
| Gate (coverage, traceability, schema, baseline) | Decides pass or fail in CI | I3: false green hides uncovered risk | D3 until the oracle exists | **R3** | 1a, 1b |
| Report generator | Produces the evidence an auditor reads | I3: report diverges from reality or accepts a fail-open run | D3 | **R3** | 1b |
| Solver (MC/DC vector computation) | Derives required vectors and independence pairs | I3: wrong vectors, unreachable or insufficient | D2 (golden fixtures, brute-force oracle) | **R3** | 2 |
| Analyzers (Python, Rust, TypeScript) | Find decisions | I3: a missed authorization decision is never scoped | D3 for misses | **R3** | 2 |
| Tracer | Records which vectors real tests produced | I3: false pair accepted, or behavior changed by instrumentation | D2 (uninstrumented pass) | **R3** | 4, 4b, 4c |
| Signer and verifier (waivers, baseline, revocation) | Enforces human-only approvals | I3: forged or extended waiver accepted | D3 | **R3** | 3 |
| Scanner and rule packs | Propose candidate risks | I2: misses mean false assurance, but humans still own the register and no completeness claim is made | D2 | **R2** | 5 |
| LLM layer | Drafts triage text and pack proposals | I2: can anchor humans or silently reduce detection; never decides a gate | D2 | **R2** | 6 |

Components classified R3 may not be changed in a way that lowers their rigor without a baseline change record.

## 5. Interfaces produced

**Independence rule (binding):** an oracle author or reviewer is independent only if they are neither the author of the component nor an AI agent working under the author's identity. For R3 components an AI agent cannot be the independent party. While only one human exists (O8), R3 components carry a printed residual-risk statement and the oracle is authored by a different agent session only as an interim, labeled **not independent**.

**Independent oracle per component**

| Component | Independent oracle |
|---|---|
| Gates | The frozen mutation corpus checker (section 5.1) |
| Report generator | The checker recomputes the headline counts from the register and run records and compares to the report; deliberately falsified reports must be rejected |
| Solver | Brute-force enumeration from the raw truth table that shares no code with the solver; hand-derived tables for the three first-adopter decisions written by a different author |
| Analyzers | Hand-labeled corpora by a labeler other than the analyzer author, plus a measured miss rate on a random sample; cross-check of the Python analyzer against a second parse |
| Tracer | Uninstrumented pass compared to instrumented; seeded faults in both directions (deleted covering test must turn red; duplicated, reordered, contaminated or forged traces must not create a pair) |
| Signer and verifier | A sandbox adversarial pass (threats in `08-library-threat-model.md`) run by someone other than the implementer, plus canonicalization fuzz vectors |
| Scanner and packs | Held-out rows, seeded-defect corpus, third-party labels (recorded in phase 5) |
| LLM layer | Import-boundary test, planted-secret egress test, held-out human corpus, human audit sample of model rejections |

### 5.1 The frozen mutation corpus and its checker

- **Corpus:** a directory of cases, each a small registered scenario made deliberately wrong in one way: dead citation, wrong score, missing layer, status `covered` with no evidence, stale run record, missing run record, baseline loosened, tampered waiver, expired waiver, revoked-key waiver, duplicated trace, forged trace, report with edited counts, and so on. Each case declares the gate that must fail and the expected exit code.
- **Checker:** a standalone script of roughly 100 lines with only standard-library imports, kept **outside the package**, never imported by it, never refactored with it, and changed only through a baseline change record reviewed under the independence rule. It runs every gate on every case and fails if any gate returns green on a case marked red, or returns red on a clean control case.
- **Freezing:** the corpus and checker are hashed in the control baseline. Adding a case is a tightening; removing or editing one is a loosening.
- **Growth rule:** every escaped defect and every adversarial-pass finding adds a case before the fix merges.

### 5.2 Per-release qualification-evidence bundle

Published with each release and signed once Phase 3 exists (digest-only until then):

1. Component classification table at that version, with rigor levels.
2. Tool operational requirements: what each component promises, its inputs, outputs, and stated limits.
3. Test and oracle results: pass counts, mutation score per R3 component, corpus run output, uninstrumented-versus-instrumented comparison.
4. Independence statement per R3 component: authors, oracle authors, reviewer, and whether the independence rule was met or the interim label applies.
5. Known problems list from the problem-report log.
6. Baseline hash, lockfile hash, SBOM, dependency and grammar pin list.
7. Non-claim statement (section 2), reproduced verbatim.

### 5.3 Problem reports and baselining

- Every defect, near miss and adversarial finding becomes a numbered problem report: component, version, description, impact, detection, disposition, fix commit, corpus case added.
- Each release is baselined: tagged commit, lockfile and baseline hashes, bundle digest. Versions consumers pin by hash.
- A change to an R3 component requires re-running its oracle and the full corpus before merge; the bundle records it.

## 6. Verification of this phase

Library risk rows seeded for the qualification process itself:

| ID | Risk | Score |
|---|---|---|
| LIB-01 | Gate false green | 25 |
| LIB-04 | Report diverges from reality | 15 |
| LIB-35 | Oracle shares authorship or code with the component it checks, so both fail the same way | 20 |
| LIB-36 | Corpus or checker weakened or dropped without notice | 20 |

LIB-35 and LIB-36 are scored by the 1b rubric once it exists; the baseline covers LIB-36.

### Verification matrix: component to LIB rows

| Component | LIB rows |
|---|---|
| Gate | LIB-01, LIB-02, LIB-03, LIB-05, LIB-08, LIB-09, LIB-36 |
| Report generator | LIB-04, LIB-06 |
| Solver and analyzers | LIB-10, LIB-11, LIB-12, LIB-13, LIB-44 |
| Tracer | LIB-30, LIB-31, LIB-32, LIB-33, LIB-34 |
| Signer and verifier | LIB-07, LIB-20, LIB-21, LIB-22, LIB-23, LIB-24 |
| Scanner and packs | LIB-40, LIB-41, LIB-42, LIB-43, LIB-44 |
| LLM layer | LIB-50, LIB-51, LIB-52, LIB-53 |
| Qualification process | LIB-35, LIB-36 |

## 7. Exit criteria

1. Phase 1a: the mutation corpus checker exists, is outside the package, and every 1a gate goes red on every red case and green on every control case.
2. Classification table reviewed and adopted into the baseline; changing a rigor level is a loosening.
3. Each R3 component has a named independent oracle with an independence statement, or the interim label is printed.
4. The first release publishes the evidence bundle with all seven items.
5. Problem-report log exists and the growth rule has been exercised at least once.

## 8. Risks and open questions

| # | Risk | Mitigation |
|---|---|---|
| a | Only one human exists, so independence cannot be met (O8) | Interim label printed in reports and bundles; residual risk named, not hidden |
| b | A consumer treats the evidence bundle as qualification | Verbatim non-claim in the bundle and every report header |
| c | The corpus drifts from real failure modes | Growth rule; adversarial passes add cases |
| d | The rigor heuristic is gamed to lower a level | Rigor level is in the control baseline; lowering is a loosening |
| e | AI-played review of this plan is not real practitioner review | Open item O9 before any external claim |

## 9. Size and ordering

Size S for the plan's artifacts, spread across phases. Order: classification table and corpus checker with Phase 1a; report oracle with 1b; solver and analyzer oracles with Phase 2; signer oracle with Phase 3; tracer oracle with Phase 4; scanner and LLM oracles with phases 5 and 6; first evidence bundle at Gate A.
