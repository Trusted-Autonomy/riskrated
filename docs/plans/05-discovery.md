---
type: plan
title: Phase 5 - Discovery
description: Deterministic rule packs and a scanner that find code and features needing full V&V, emit hazard statements and draft register rows, and cover finance, auth, audit, concurrency, data integrity, security and agent-execution reliability. Gives no completeness claim.
tags: [assurance, discovery, rule-packs, static-analysis, phase-5]
timestamp: 2026-10-11
---

# Phase 5: Discovery

## 1. Goal and why now

Today a human has to notice that a payment-callback tier mapping or a session secret's strength needs a risk row. This phase makes the library propose those candidates from the code, deterministically, so risk identification stops depending on who happened to be reading that file. It reuses the phase 2 decision IR (a compound guard in front of a deny is a strong signal) and writes into the phase 1b register as `proposed` rows.

**What discovery is not.** Discovery is a prompt to look, not a proof that everything else is safe. It gives **no completeness claim**, and every report says so in its header. The only completeness-flavored control is the shape gate in section 3 (compound guards outside every register row).

**Release gate.** This phase belongs to release gate C ("Discovery"). It starts when Phases 1b and 2 (Python) exit. HIGH-suppression needs Phase 3 (see section 3); until Phase 3 exits, that path is disabled with a hard fail.

## 2. Scope and non-goals

In scope: rule pack format and loader, signal matchers, scorer, hazard statements, scanner, candidate output, draft-row proposal, disposition and backlog gates, suppression control, seven shipped packs, pack ownership and lifecycle, measurement against held-out rows, a seeded-defect corpus and a second repo.

Not in scope: any LLM (phase 6), auto-accepting rows, fixing findings, runtime or dynamic analysis, a full threat-analysis method (see the threat-scenario record below for what is and is not claimed).

## 3. Design

**Rule pack** (YAML, schema-validated, content-hashed, versioned): `id, focus_area, version, owner, review_cadence, description, references[]` (CWE, OWASP, ISO 26262 and DO-178C hazard guide words, FMEA failure modes, SOX or COSO control categories, where applicable), `signals[]`, `defaults{domain, likelihood_range, impact_range, required_layers}`.

**Hazard statement per rule.** Every rule emits, with each finding, a `hazard` (the undesired event in one sentence), a `failure_mode` (how the code could produce it) and a `harm_type` (aligned to the scoring model's impact classes). A rule with no hazard statement fails pack validation. This turns the output from a lint list into hazard identification input: the finding says which hazard it instantiates.

**Signal kinds:** `identifier` (name patterns with weight), `call` (callee patterns), `import`, `decorator-or-route`, `path-glob`, `ast-query` (tree-sitter query for Rust and TypeScript, `ast` pattern for Python), `compound-guard` (a phase 2 decision whose consequence is deny, raise or early return), `write-in-transaction`, `external-effect-before-check`. Every signal states a rationale string, which is printed with the finding.

**Safety of packs as data.** Packs are declarative, never code. Regexes run under a time limit and a length cap (or a linear-time engine); tree-sitter queries are validated and run under a time and node budget. A pack that exceeds a budget on the fixture corpus fails validation, and at scan time a budget overrun fails closed for that file (reported, not skipped).

**Scoring.** Candidate score = weighted sum of fired signals, mapped to a *suggested* impact class and likelihood range from the pack defaults (phase 1b scoring model). The suggestion is advisory: a human sets the final values when accepting.

**Output.** `candidates.json` (stable IDs, evidence spans, fired signals, hazard statements), and `rr discover --propose` appends draft rows with `status: proposed`. A `proposed` row is excluded from the coverage gates so an unreviewed row cannot block, but it is **not invisible**:

- **Disposition requirement.** Every candidate whose suggested tier is HIGH or CRITICAL must be dispositioned within a configured period (default 30 days): accepted into the register, or rejected with a reason **signed** under the phase 3 machinery. Past the period the gate warns, then fails.
- **Backlog gate.** The count and the oldest age of undispositioned `proposed` rows are printed in the header of every report, with warn and fail thresholds. A growing backlog cannot hide behind a green run.

**Shape gate (the one completeness-flavored check).** Any decision of the shape "compound expression guarding a deny or raise" (phase 2 IR) that sits outside the `implementation[]` paths of every register row is reported, and fails past a configured count. It does not prove completeness; it makes the most dangerous unscoped shape visible.

**Suppression.** A line or file suppression needs a reason and is bound by hash to the exact source span and the pack version, so editing the span or upgrading the pack invalidates it. Suppressions are counted in every report; a rising count against the control baseline fails without a signed approval. Suppressing a candidate whose suggested tier is HIGH or CRITICAL requires a phase 3 signed `discovery-suppression` record. **Phase 5 depends on Phase 3 for this path: until Phase 3 exits, HIGH and CRITICAL suppression is disabled and any attempt fails the gate hard.** Lower tiers go through normal review. The tier used for the threshold comes from the signed pack score, not from the suppressed line's own claim, so renaming a variable cannot lower it.

**Control baseline.** Pack pins and hashes, recall floors, the minimum-score threshold and the suppression count are recorded in the phase 1b control baseline. Removing a rule or pack, lowering a floor or raising a threshold is a loosening change and needs a change record. **Recall floors only ratchet upward.**

**Pack lifecycle.** Every pack has a named owner and a review cadence (default every 6 months, and on any change to a referenced framework). A pack version change follows semantic versioning with a changelog. A deprecated pack stays loadable for a stated period. A consumer pinned to an old hash gets a **warning** past the max age (default 6 months) and a **failure** past the hard limit (default 12 months), so staleness cannot persist silently.

**Optional threat-scenario record (security rows).** A `security` row may carry `threat_scenario{asset, threat, attack_feasibility, impact}`. A documented table maps attack feasibility to the scoring model's likelihood so security rows are not scored by gut feel. This is an input to scoring, **not** a threat-analysis method: the library does not claim to enumerate threats, assets or attack paths, and the docs say so.

**Shipped packs (seven focus areas):**

| Pack | Looks for |
|---|---|
| finance | Float or non-Decimal money; currency minor units and mixed-currency arithmetic; unspecified rounding mode; idempotency enforced only by a key parameter instead of a database unique constraint; webhook signature checks, timestamp tolerance and event-ID dedupe; out-of-order and replayed events; refund and chargeback reversal paths; ledger rows updated or deleted (should be append-only); balance change and ledger entry not in one transaction; read-then-write without a row lock; hold or reservation lifecycle with no expiry; missing reconciliation job or break handling; dev or test payment paths reachable in production; credit or entitlement writes |
| auth | Token validation and issuance, authorization guards, tenant isolation, session handling, compound guards on identity or role (MC/DC candidates) |
| audit | Audit-log write paths, mutable audit stores, state changes with no event, log redaction |
| concurrency | Check-then-act, missing locks or transactions, lost updates, double spend, async lifecycle and cancellation, retry storms |
| data-integrity | Migrations, destructive schema operations, missing constraints, backup and restore paths, schema drift |
| security | Injection, unsafe deserialization, SSRF, secret handling, crypto misuse, input validation at trust boundaries, dependency and supply-chain touchpoints |
| agent-execution | Determinism and reliability in agent-driven flows: nondeterminism (time, random, model output) in control flow, retries without idempotency, unbounded loops or tool-call budgets, side effects before an approval gate, missing checkpoint or resume, illegal state-machine transitions, human-approval bypass paths, untrusted text reaching tool-privilege boundaries, runs that cannot be replayed |

**Standards mapping.** Each rule cites at least one external reference so a reviewer from any of the four industries can see why it exists. Guide-word prompts (no, more, less, early, late, other-than) from HAZOP are used when authoring rules, not at scan time. No clause numbers are cited unless verified.

## 4. Interfaces produced

CLI: `rr discover [--packs ..] [--propose] [--since <ref>]`, `rr packs list|show|validate|age`, `rr check backlog`, `rr check shape`.
Files: `riskrated/packs/*.yaml` (project-local or shipped), `candidates.json`, config `[discovery] packs, min_suggested_score, paths, disposition_days, backlog_warn, backlog_fail, pack_max_age_warn, pack_max_age_fail`. All of these keys are covered by the control baseline.
`--since <ref>` limits to changed files for fast CI.

## 5. Work breakdown

| Task | Description | Acceptance check |
|---|---|---|
| T1 | Pack schema, loader, hashing, version pinning in config, owner and cadence fields, hazard statement requirement | Unknown fields rejected; rule without hazard fails; pack hash recorded in reports and baseline |
| T2 | Signal matchers for Python | Fixture per signal kind, positive and negative |
| T3 | Signal matchers for Rust and TypeScript through tree-sitter (after the phase 2 go/no-go for each language) | Same fixtures per language |
| T4 | `compound-guard` signal on top of the phase 2 IR | Finds the two authorization-gate decisions in the first adopter's service |
| T5 | Scorer and suggestion mapping | Deterministic, golden-file tests |
| T6 | Candidate output, `--propose` row writer (`status: proposed`), disposition and backlog gates, report header | Aged HIGH candidate warns then fails; backlog count printed in header |
| T7 | Suppression: span and pack-version binding, counting, rising-count gate, HIGH path disabled-with-hard-fail until Phase 3, signed `discovery-suppression` after | Agent cannot suppress a HIGH candidate by comment or by renaming; edited span invalidates suppression |
| T8 | Shape gate for compound guards outside every row | Fixture with an unlisted guard fails past the count |
| T9 | Regex and query safety: time and length limits, node budgets, fail-closed overrun | Catastrophic-pattern pack rejected; overrun reported per file |
| T10 | `finance` pack with every rule in section 3, `auth` and `audit` packs | Fixtures and measurement (T15) |
| T11 | `concurrency` and `data-integrity` packs | Same |
| T12 | `security` pack and the optional threat-scenario record with the feasibility-to-likelihood table | Each rule cites CWE; non-claims stated in docs |
| T13 | `agent-execution` pack | Fixtures from agent-orchestration code (e.g. a sample of workflow and task runners) |
| T14 | Pack lifecycle: owners, cadence, deprecation, max-age check (warn then fail), baseline integration, ratchet-only floors | Aged pack warns then fails; lowering a floor needs a change record |
| T15 | Measurement harness (section 6) | Report generated by the library with intervals |
| T16 | Performance: incremental scan, cache by file hash, CI time budget | Budget met (section 7) |
| T17 | Docs: how to write a pack, how to triage candidates, what discovery does not claim | A pack written from the doc by someone new |

## 6. Verification of this phase

Library risk rows seeded:

| ID | Risk | Score |
|---|---|---|
| LIB-40 | Scanner misses a high-risk area, giving false assurance that nothing else needs V&V | 20 |
| LIB-41 | Noise: precision so low that humans stop reading output | 15 |
| LIB-42 | Suppression used to hide a real finding (comment, rename, pack edit, or rising count) | 20 |
| LIB-43 | Regex or query in a pack causes denial of service or a silent skip on large input | 12 |
| LIB-44 | Discovery output is read as a completeness claim | 16 |

**Measurement, designed so it cannot be circular:**

1. **Held-out rows.** Before any pack is tuned, a random subset of the first adopter's service's CRITICAL and HIGH rows is set aside and not used for tuning. Recall is computed on the held-out set, and again on the tuning set, and both are reported.
2. **Intervals, not points.** Recall and precision are reported with a confidence interval and the sample size. A floor is stated on the interval's lower bound.
3. **Seeded-defect corpus.** A corpus built from historical incident fixes recorded in the register's dated mitigation history: the pre-fix code is restored in a scratch copy, and the scanner must flag it. This tests detection of defects nobody tuned against.
4. **Second repo, third-party labeled.** A repo other than the first adopter's service (a Rust crate or a TypeScript service) is labeled by someone who did not write the packs. **No pack is called shipped until this is done.**
5. **Precision sampling method.** A random or stratified sample of fired candidates, minimum size stated before sampling, two labelers on a subset with agreement (inter-rater) reported.
6. Floors ratchet upward only and live in the control baseline.

Targets are set after the first measurement, then ratcheted.

## 7. Exit criteria

1. Recall on held-out CRITICAL and HIGH first-adopter rows has a lower confidence bound at or above the recorded floor (first target for the point estimate: 90%); precision measured and published with its interval.
2. Seeded-defect corpus recall published; the second repo labeled by a third party and measured.
3. Seven packs shipped, every rule with a hazard statement, a standards reference and positive plus negative fixtures, and every pack with a named owner.
4. Suppression control proven against an agent in the phase 3 sandbox; before Phase 3 exits, HIGH suppression is demonstrably disabled with a hard fail.
5. Backlog, disposition, shape and pack-age gates each proven red on a fixture.
6. CI time budget: `discover --since` on a PR within 3 minutes and a full scan of a mid-size repo within 10 minutes on the first adopter's service (adjust only by a baseline change record).
7. LIB-40 to LIB-44 have both evidence layers.

## 8. Risks and open questions

| # | Risk | Mitigation |
|---|---|---|
| a | Pattern matching cannot capture business-logic risk | The packs flag *where* to look; the register stays human-owned. Limits stated in every report |
| b | Packs overfit to the first adopter's service | Held-out rows, seeded-defect corpus, and a second third-party-labeled repo before exit |
| c | Agent-execution pack has no mature external standard | Document its derivation (FMEA and HAZOP applied to workflow engines) and mark rule maturity per rule |
| d | Rule volume leads to alert fatigue | Min-score threshold, grouping by file and focus area, `--since` for PRs |
| e | A third-party labeler is not available (single-owner program) | Open item O8; until resolved, packs ship as "provisional" and the report says so |
| f | Pack owners lapse | Cadence check fails the pack-age gate; ownership listed in the report |

## 9. Size and ordering

Size L (rough estimate 8-12 agent-assisted person-weeks, low confidence; stop and re-plan if actuals pass 1.5x the high end). Order: T1 to T5 first, then T6 to T9, then packs T10 to T13 in parallel, then T14 to T17.
