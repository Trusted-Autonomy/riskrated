---
type: review
title: Red team review of the plan set and dispositions
description: Findings from five role-based reviewers (reliability, aerospace, automotive, finance, infosec), grouped into themes, with a disposition for every finding and the resulting plan changes.
tags: [assurance, red-team, review, plan]
timestamp: 2026-10-11
---

# Red team review: findings and dispositions

## 0. Read this first: what this review is and is not

The five reviewers were **AI-played roles** (head of reliability; engineering leads for aerospace, automotive, finance, infosec), each given the plan files and no conclusions from the author. They are useful for coverage and adversarial pressure. They are **not** practitioners who hold the real accountability. Three reviewers (aerospace, automotive, infosec) did not read the existing first-adopter `vv/` code, so their claims about it are unchecked; the reliability reviewer did read it and its claims about the code match what the plan author saw (about 1,450 lines in `vv/`, `generate_traceability_matrix.py` at 250 lines, string-prefix evidence checks). None of the reviewers cited clause numbers, and the plans must not either. Before any external compliance or certification claim, real practitioners must review (open item O9).

Also note: no finding was rejected outright. Eleven were modified, and two of those also had a part deferred. Zero rejections from role-played reviewers who share a framing with the author is a reason for some skepticism, not comfort.

## 1. Totals

| Reviewer | Findings | Blockers |
|---|---|---|
| Reliability (REL) | 21 | 2 |
| Aerospace (AERO) | 15 | 3 |
| Automotive (AUTO) | 19 | 4 |
| Finance (FIN-R) | 16 | 3 |
| Infosec (SEC-R) | 15 | 3 |
| **Total** | **86** | **15** |

Disposition key: **A** accepted as asked, **M** modified (what changed is stated), **D** part deferred.

## 2. Themes and decisions

### T1. Controlled changes to the gate's own settings (the cheapest bypass)

Findings: SEC-R2, AUTO-3, AERO-2 (edit control), AERO-11, FIN-R1, FIN-R8, FIN-R13, SEC-R15, REL-20.
Five of five reviewers hit this from different sides: lowering a likelihood, flipping `status`, raising a band threshold, deleting a rule, resetting a recall floor, weakening the criterion, or editing the lockfile turns the gate green with no waiver involved.

**Decision (A):** a **control baseline**, delivered in Phase 1b, not Phase 3. `riskrated.baseline.json` records hashes of: config, bands, profile and scoring model, pack pins and hashes, recall floors, MC/DC criterion and scope, decision lockfile, signer allowlist, trust-root pin identifier, enforcement mode, mutation setting. `check baseline` compares the PR head against the baseline **on the protected base branch**. Changes are classified **tightening** (normal review) or **loosening** (a lowered score or band, row removal, status downgrade, pack or rule removal, lowered floor, weaker criterion or scope, `mutation=off`, mode downgrade). A loosening needs a change record with approver, reason and date. Before Phase 3 the approval is a protected-branch human review and the report labels it **unsigned**; Phase 3 upgrades it to a signature under the trust machinery. Recall floors may only ratchet up. Every report opens with the baseline deltas.

### T2. Trust inputs must not come from the code under test

Findings: SEC-R1, SEC-R8, SEC-R9, SEC-R12, AUTO-14, FIN-R16.

**Decision (A):** policy, allowlist, trust-root pin, mode, revocation source, plugins and gate workflow are read from the **protected base branch** or an **out-of-band pin** (CI organization secret or protected ruleset), never from the PR head. The gate runs only in a protected workflow whose command line is fixed and loaded from the base branch (no `pull_request_target` misuse). Layer `command` entries, plugins and entry points are code and sit under the same rule; plugins are allowlisted by hash. The gate runs with a minimal environment (isolated interpreter flags, cleared `PYTHONPATH`, no `sitecustomize`). CI detection does not rely on one environment variable. New document `08-library-threat-model.md` adds threats W8 to W11 (policy tampering, register and pack tampering, malicious fork PR, CI runner compromise) to W1 to W7.

### T3. Tool qualification, independence and the circular dogfooding problem

Findings: REL-1, AUTO-8, AERO-3, AERO-12, FIN-R11, FIN-R12, AUTO-16, REL-19.

**Decision (A, with M on release signing and process mapping):**
1. New `07-tool-qualification-plan.md`: classify each component (gate, solver, tracer, scanner, signer/verifier, report generator, LLM layer) by use case, impact of an undetected defect, and detection means; derive a rigor level per component; state in writing that the library is **not claimed qualified for certification credit**, and what evidence it ships so a consumer can build its own qualification argument.
2. An **independent oracle** per tool, authored by someone other than the tool's author: a frozen **mutation corpus** of deliberately broken registers, evidence sets and traces, checked by a small standalone script outside the package that is never refactored with it. Every gate must go red on every corpus case. Phase 1a exit cites it.
3. **Independence is defined:** a reviewer or oracle author is independent only if they are neither the code author nor an AI agent working under the author's identity. For CRITICAL library rows, an AI agent cannot be the independent party.
4. Self-application of the engine stays, but as a supplementary check, never as the independent one.

### T4. Scoring model and the claim that bands equal DAL

Findings: AUTO-1, AUTO-2, AERO-2, AUTO-4, FIN-R8, REL-20.

**Decision (M):** the plan stops claiming "same idea as DAL". Scoring model **v2 (`impact-led`)** ships in Phase 1b as an opt-in; the first adopter's service stays on `legacy-product` (likelihood x impact thresholds) until calibrated, which keeps Phase 1a parity exact.
- `impact_class` (anchored by harm type: financial, security/confidentiality, data integrity, availability, legal/compliance, safety where relevant) sets the **minimum rigor tier**.
- `likelihood` (anchored: exposure and failure or attack feasibility) and optional `detectability` may **raise** the tier by at most one level. They can never lower it below the impact tier. Lowering a likelihood therefore cannot silently lower required evidence.
- `controllability` is optional and pack-defined (it matters for the agent-execution pack, where a human approval gate is the control); excluded from the core model with that reason recorded.
- Each row records `rater`, `rated_on`, `rationale`. Band comes from a documented lookup matrix, not thresholds on a product.
- The **profile is a method table** (method x tier x highly-recommended / recommended / not applicable), with a recorded rationale for any "not highly recommended" cell. Methods: requirement-based tests, verification tests, validation scenarios, structural coverage tier (none, statement, decision, MC/DC), mutation check, review independence, fault injection or chaos. A tier lacking a validation layer needs a stated reason.
- **Milestone 1.2 (schema freeze) is gated on calibration:** all 34 first-adopter rows re-scored by two raters, disagreements recorded. A second human rater is needed (O8).

### T5. Requirements layer: structural coverage finds gaps, it does not prove correctness

Findings: AERO-1, AUTO-12, AERO-14.

**Decision (M):** an optional `requirements` layer in the schema (IDs, requirement-to-decision, requirement-to-test links). It is **mandatory for MC/DC-scoped decisions** (each cites a requirement ID) and demanded by the profile for HIGH and above; optional elsewhere. The MC/DC gate is renamed **structural gap analysis**. Each missing pair needs a **gap disposition**: add a requirement-based test, classify the code as dead or deactivated and remove or justify it, record a derived requirement, or file a waiver. Generated scaffolds are a starting aid and **do not satisfy the gate** until a requirement is cited and a reviewed test replaces the stub. A "never-true" waiver must cite an analysis reference and a reachability or defensive-code argument.

### T6. MC/DC technical corrections (Phase 2)

Findings: AERO-4, AERO-5, AERO-6, AERO-7, REL-6, REL-5 (analyzer scope).

**Decision (A):**
- A condition may contain a unary NOT. Chained comparisons expand to conditions with an implicit AND.
- Decisions include non-branching boolean expressions (`return a and b`, `ok = a and b` then `if ok`); data flow through intermediate booleans is either tracked or the decision is `unanalyzable`.
- Coupling classes are defined (identical condition, shared variable, value-coupled such as `x>5 and x<3`); each class names which analysis applies; same-operand comparisons are detected; every vector gets a feasibility note; infeasible vectors route to analysis, never to silent failure.
- Replace "minimal" with "irreducible" (or prove minimum). Pair selection is specified formally for masking and for unique-cause, including how unevaluated (`None`) conditions compare and whether a pair may come from separate tests. The oracle is independent of the solver.
- Remove the unsupported claim about standards practice for the 12-condition cap. The cap is a performance and review-effort limit; refactoring to fit it requires a re-verification note.
- `unanalyzable` fails only when in scope. Every scope exclusion is logged in the report. "Zero missed" is replaced by "zero missed on the labeled set plus a measured miss rate on a random sample".

### T7. Tracing and evidence integrity (Phases 1b and 4)

Findings: AERO-8, AERO-10, REL-9, REL-10, AUTO-10, AUTO-11, AERO-15, SEC-R12 (trace forgery).

**Decision (A, REL-10 M):**
- The probe records truthiness at most once and caches it. The final test suite is also run **uninstrumented** and must pass there; tracing is a separate run whose pass/fail results must match. The report states that coverage is source-level and includes a source-to-compiled traceability note per language.
- Seeded faults in **both** directions: deleting a covering test turns the gate red, and duplicated, reordered, cross-test-contaminated or forged traces must **not** create a pair. The compatibility matrix includes stale `.pyc` caches and xdist worker crashes.
- Run records bind to git SHA, test-file hashes, environment lock and config hashes. Traces are hash-bound to the run and hook version. A flake policy applies: tests used as a pair are repeated, and mixed results fail.
- **Mutation check is mandatory for CRITICAL decisions in an authorization path** (M: after a spike measures runtime and a bounded, cached design is chosen; default off elsewhere).
- Change-impact analysis: changed files and symbols map to rows, tests and evidence, and mark affected evidence stale until re-run. `scan --update` records who reviewed what.

### T8. Reports as evidence

Findings: FIN-R2, REL-3, AERO-9, REL-16, AUTO-7, FIN-R14, AUTO-16, REL-15, AUTO-5.

**Decision (A):**
- In CI, a **missing run record fails** (no conditional check). `--skip-tests` reports are marked non-evidential in the header and refused in CI.
- Each report ships with an attestation (digest, SHA, CI run ID, tool version) published to write-once storage with a stated retention period; signed once Phase 3 exists. Test seeds, retry and flake counts are recorded.
- Determinism is defined precisely: verdicts, ordered findings and input hashes are byte-identical; the run-evidence block is excluded and the rule says so. A double-run CI test enforces it.
- Report v2 is an **assurance case**: top claim per scope, sub-claims per row, arguments linking evidence to claims, assumptions, out-of-scope declarations, residual risk, active waivers and acceptances.
- A KRI section: bypass and `--allow-*` use, active/expiring/overdue waivers and acceptances, `proposed` backlog age and count, coverage by band, score changes, baseline loosenings, break-glass events, with thresholds, owners and trend.
- `proposed` rows are not invisible: a backlog count and age gate (warn, then fail). Each discovery rule emits a **hazard statement and failure mode**; every HIGH or CRITICAL candidate must be dispositioned (accept, or reject with a signed reason) within a defined period.
- Review records, baselines and release records are stored work products (checklist, reviewer, independence statement, findings).

### T9. Waivers, trust root and break-glass (Phase 3 rework)

Findings: SEC-R3, R4, R5, R6, R7, R9, R10, R11, AUTO-13, FIN-R6, FIN-R7, FIN-R10, REL-7, REL-8, SEC-R7.

**Decision (A; AUTO-13 and FIN-R6 M):**
- **Spike T1 becomes a design gate for the whole phase.** The verifier parses the SSH signature blob and security-key flags itself; both user-presence and user-verification bits are required; keys created without verify-required or with no-touch-required are rejected. The plan states which part comes from `ssh-keygen` and which from our own parser, and asserts nothing about flag handling until T1 confirms it.
- Distinct signature namespaces per artifact (waiver, allowlist change, mode or baseline change, revocation list, risk acceptance). The verifier checks against the allowlist's key, never the fingerprint inside the record. The trust-root key is never a waiver signer.
- Strict parsing: reject duplicate keys, unknown fields and non-integer numbers; sign canonical bytes; the consumer uses the same parsed object the verifier used; `schema_version` and `kind` are inside the signed bytes; fuzz vectors added.
- Timestamps come from **host-side facts** (the PR merge time or first-parent merge on a branch with force-push disabled, verified), never author or committer dates. Squash, rebase and amend fixtures are tested. An independent timestamp (a countersigned log or an RFC 3161-style token) is evaluated in a spike.
- Revocation: a root-signed minimum serial is pinned out of band; time comes from a trusted source in addition to the local clock; the 24-hour window is documented as residual risk; `revocation_source` is immutable per T2. Branch-protection verification is **audit evidence, not a control against W1**; it uses a read-only token that is not the agent's.
- The interactive-only TTY guard is removed from the control list and exit criteria (it stays as a courtesy).
- **One unified break-glass**: a trust-root-signed record, dual-approved when two approvers exist, time-boxed, publicly logged, shown as a report banner, counted as a KRI, with mandatory post-hoc review. It covers both a key compromise recovery and an outage of the revocation host or GitHub API (distinct "unavailable" exit code).
- Bootstrap ceremony and root key custody (offline hardware, never on a machine an agent can reach, succession) are specified. **O5 blocks the Phase 3 design freeze.**
- A `min_signers` policy (2 for HIGH and CRITICAL) with requester/approver split, non-empty rationale and evidence. In a single-owner program this cannot be met; the policy still ships, the report prints the residual risk loudly while it is set to 1.
- A signed **risk-acceptance record** (owner, approver, compensating control, expiry, recertification) is added, and the `discovery-suppression` kind is defined. Phase 3 is resized **L**.

### T10. Phasing, sizing and adoption

Findings: REL-2, REL-4, REL-5, REL-7, REL-12, REL-13, REL-14, REL-17, REL-18, REL-21, AUTO-17, AUTO-18, FIN-R12.

**Decision (A; REL-5 M):**
- **Phase 1 splits:** 1a = pure extraction with an adapter for the legacy `covering_tests` format, byte-identical gate output, parity on exit code and the full problem list (this includes porting `generate_traceability_matrix.py`, which no plan covered); 1b = new checks, schema v1, scoring model, baseline, report v2.
- **Release gates:** A "Python usable" = 1a + 1b + 2 (Python) + 4 (Python, no-waivers mode). B "Trusted" = Phase 3 complete and baseline signing upgraded. C "Discovery" = Phase 5 (Python and packs); HIGH-suppression is disabled until B. D "Multi-language v1.0" = Rust and TypeScript analyzers and the Rust tracer each pass their own go/no-go after their spikes; TypeScript tracing may follow as 4c.
- **Conflict with your earlier instruction, for your decision (D-A):** you asked for Rust "out of the gate". The reliability reviewer recommended deferring Rust and TypeScript until Python is complete end to end. The plan keeps Rust and TypeScript in v1.0 but sequences them after gate A, with spikes started early. Say if you want Rust analyzer work to run in parallel from the start instead.
- Phase 4 gets a no-waivers mode and ships before Phase 3. Phase 5 depends on Phase 3 for HIGH suppression or disables it with a hard fail. Phase 6 is **deferrable** and starts only after Phase 5 has run on real PRs for an agreed period with a noise measurement.
- Rough effort ranges (agent-assisted person-weeks, low confidence, to be replaced by Phase 1a actuals): 1a 2-3; 1b 3-4; 2 (Python) 5-8; Rust and TypeScript analyzers 3-5 each; 3 6-10; 4 (Python) 5-8, Rust tracer 4-8, TypeScript tracer 3-6; 5 8-12; 6 4-6. Each phase gets a **stop rule**: if actuals pass 1.5x the high estimate, stop and re-plan.
- Adoption: a **staged mode** (report-only for a stated period, then enforce, recorded in the report); a **baseline-and-ratchet mode** so a legacy repo does not fail everything on day one; a pilot with a team that did not write the library is an exit criterion; CI time budgets are numeric (PR gate under 10 minutes on the first adopter's service, phase-specific budgets in phases 2, 4, 5).
- Supply chain and supplier risk: hash-pinned install in consumers verified out of the PR's control; reproducible grammar builds with recorded hashes; SBOM per release; signed releases; scheduled dependency and grammar pin refresh; grammar quality gate (parse failure rate, fail closed on unparseable in-scope files); vulnerability-response SLA; fork right. Source escrow is deferred (D).
- Packs have a named owner and review cadence, a deprecation policy and a max age on pinned packs (warn, then fail).

### T11. Discovery quality and the finance pack

Findings: AUTO-5, AUTO-6, REL-11, FIN-R9, FIN-R15, AERO-13, AUTO-15, SEC-R15.

**Decision (A; AUTO-15 M):**
- Recall is no longer measured only against rows the same team wrote. Rows are **held out before tuning**; recall is reported with a confidence interval, not a point; a **seeded-defect corpus** built from historical incident fixes recorded in the register's mitigation history is added; a second repo is labeled by a third party before any pack is called shipped. Precision uses a defined sampling method (random or stratified, minimum size, two labelers on a subset). The report states plainly that **discovery gives no completeness claim**.
- A gate on decisions of a given syntactic shape (a compound expression guarding a deny or raise) that sit **outside every register row**.
- Finance pack rules added: float or non-Decimal money; currency minor units and mixed-currency arithmetic; unspecified rounding; idempotency enforced by a database unique constraint, not only a key parameter; webhook signature, timestamp tolerance and event-ID dedupe; out-of-order and replayed events; refund and chargeback reversal; ledger updates or deletes (should be append-only); balance and ledger entry not in one transaction; read-then-write without a row lock; hold or reservation lifecycle with no expiry; missing reconciliation job or break handling; dev or test payment paths reachable in production.
- Security rows may carry an optional **threat-scenario record** (asset, threat, attack feasibility, impact) with a defined feasibility-to-likelihood mapping, and the docs state what the library does not claim (it is not a full threat-analysis method).
- Suppressions are hash-bound to the span and pack version, reported by count, and a rising count fails without a signed approval.

### T12. LLM layer entry gate

Findings: FIN-R3, FIN-R4, FIN-R5, AUTO-9, AUTO-19, SEC-R14.

**Decision (A):** a **Phase 6 entry gate** before any build: a model-inventory record and tier, an intended-use statement, independent validation with acceptance thresholds set before measurement (agreement with humans, quote-hallucination rate), revalidation on any model or prompt change, reviewer-override logging, and a vendor and data-egress assessment (retention, training use, sub-processors, region, exit) plus a project data-classification check. Pack fixtures must be human-written or independently sourced; model-drafted packs are tested against a held-out human-built corpus. Model-suggested scores are hidden until the human enters their own (or both are recorded). **No candidate is dismissed on a model verdict alone**; a random audit sample of model-rejected candidates is human-reviewed and the miss rate recorded. `allow_paths` is under the control baseline, a path denylist (keys, env, `.git`) overrides it, an in-tenant endpoint is supported, and `llm-log` defaults to gitignored with stated retention and access rules. LIB-53 is raised.

## 3. Full disposition table

| ID | Disp | Theme | | ID | Disp | Theme |
|---|---|---|---|---|---|---|
| REL-1 | A | T3 | | AUTO-1 | A | T4 |
| REL-2 | A | T10 | | AUTO-2 | A | T4 |
| REL-3 | A | T8 | | AUTO-3 | A | T1 |
| REL-4 | A | T10 | | AUTO-4 | A | T4 |
| REL-5 | M | T10 (D-A) | | AUTO-5 | A | T8, T11 |
| REL-6 | A | T6 | | AUTO-6 | A | T11 |
| REL-7 | M | T9, T10 | | AUTO-7 | A | T8 |
| REL-8 | A | T9 | | AUTO-8 | A | T3 |
| REL-9 | A | T7 | | AUTO-9 | A | T12 |
| REL-10 | M | T7 | | AUTO-10 | A | T7 |
| REL-11 | A | T11 | | AUTO-11 | A | T7 |
| REL-12 | A | T10 | | AUTO-12 | M | T5 |
| REL-13 | A | T10 | | AUTO-13 | M | T9 |
| REL-14 | A | T10 | | AUTO-14 | A | T2 |
| REL-15 | A | T8 | | AUTO-15 | M | T11 |
| REL-16 | A | T8 | | AUTO-16 | M | T3, T8 (process-model mapping deferred) |
| REL-17 | A | T10 | | AUTO-17 | A | T10 |
| REL-18 | A | T10 | | AUTO-18 | A | T10 |
| REL-19 | M | T3, O9 | | AUTO-19 | A | T12 |
| REL-20 | A | T4 | | AERO-1 | A | T5 |
| REL-21 | A | T10 | | AERO-2 | M | T4 |
| SEC-R1 | A | T2 | | AERO-3 | A | T3 |
| SEC-R2 | A | T1 | | AERO-4 | A | T6 |
| SEC-R3 | A | T9 | | AERO-5 | A | T6 |
| SEC-R4 | A | T9 | | AERO-6 | A | T6 |
| SEC-R5 | A | T9 | | AERO-7 | A | T6 |
| SEC-R6 | A | T9 | | AERO-8 | A | T7 |
| SEC-R7 | A | T9 | | AERO-9 | A | T8 |
| SEC-R8 | A | T2 | | AERO-10 | A | T7 |
| SEC-R9 | A | T2, T9 | | AERO-11 | A | T1 |
| SEC-R10 | A | T9 | | AERO-12 | A | T3 |
| SEC-R11 | A | T9 | | AERO-13 | A | T11 |
| SEC-R12 | A | T2, T7 | | AERO-14 | A | T5 |
| SEC-R13 | A | T10 | | AERO-15 | A | T7 |
| SEC-R14 | A | T12 | | FIN-R1 | A | T1 |
| SEC-R15 | A | T1, T11 | | FIN-R2 | A | T8 |
| FIN-R3 | A | T12 | | FIN-R4 | A | T12 |
| FIN-R5 | A | T12 | | FIN-R6 | M | T9 |
| FIN-R7 | A | T9 | | FIN-R8 | A | T1, T4 |
| FIN-R9 | A | T11 | | FIN-R10 | A | T9 |
| FIN-R11 | A | T3 | | FIN-R12 | M/D | T3, T10 (escrow deferred) |
| FIN-R13 | A | T1 | | FIN-R14 | A | T8 |
| FIN-R15 | A | T11 | | FIN-R16 | A | T2, T9 |

Counts (checked against this table): 86 findings; 75 accepted, 11 modified. Two of the 11 also have a deferred part (AUTO-16: process-model mapping; FIN-R12: source escrow).

## 4. New artifacts and risk rows introduced by this review

New documents: `07-tool-qualification-plan.md`, `08-library-threat-model.md` (W1 to W11, library-level threats).

New or changed library risk rows (scored with the 1b rubric; independent re-score pending, O8):

| ID | Risk | Score | Phase |
|---|---|---|---|
| LIB-05 | Control baseline (bands, profile, mode, packs, floors, criterion, lockfile) lowered without a controlled change | 25 | 1b |
| LIB-06 | A fail-open, skipped-tests or stale report is accepted as evidence | 20 | 1b |
| LIB-07 | Trust inputs read from the PR head | 25 | 3 |
| LIB-08 | Config command, plugin or entry point runs attacker code inside the gate | 20 | 1b, 3 |
| LIB-09 | Scoring model miscalibrated, so rigor is under-assigned | 16 | 1b |
| LIB-14, LIB-15 | Added while revising plan 02 (see that file for the exact risks and scores) | see 02 | 2 |
| LIB-35 | Oracle shares authorship or code with the component it checks, so both fail the same way | 20 | all (defined in 07) |
| LIB-36 | Oracle corpus or checker weakened or dropped without notice | 20 | all (defined in 07) |
| LIB-24 | Single signer rubber-stamps, or sole key custodian is unavailable | 16 | 3 |
| LIB-34 | Instrumented run passes while the uninstrumented run fails | 16 | 4 |
| LIB-44 | Discovery is read as a completeness claim | 16 | 5 |
| LIB-53 | (raised from 16) Model-drafted pack or model verdict silently reduces detection | 20 | 6 |

## 5. Decisions and inputs needed from the owner

| # | Item | Why it matters |
|---|---|---|
| D-A | Rust timing: keep it in v1.0 sequenced after the Python gate (plan default), or start it in parallel now | The reviewer advice conflicts with your instruction |
| D-B | Scoring direction: impact-led v2 with likelihood only able to raise rigor (plan default), or keep likelihood x impact | Freezes the schema at milestone 1.2 |
| O8 | A second human rater and an independent reviewer | Calibration, two-signer policy and independence rules all need a second person |
| O9 | Real practitioner review before any external compliance claim | Reviews so far were AI-played roles |

## 6. Plan change list (applied in this revision)

| File | Change |
|---|---|
| 00 | Requirements R15 to R22 for the new themes; phases 1a/1b/4b/4c; release gates A to D; effort ranges and stop rules; independence definition; new documents; open items O8, O9, D-A, D-B; review process updated |
| 01 | Split into 1a and 1b; scoring model v2, profile as method table, requirements layer, control baseline, report v2 (assurance case, KRIs, attestation); oracle corpus; staged and ratchet modes; traceability matrix port; milestone 1.2 gated on calibration |
| 02 | Definitions corrected (T6); formal pair selection; coupling classes; `unanalyzable` handling and scope-exclusion log; change-impact analysis; Python gate first, Rust and TypeScript with go/no-go |
| 03 | Design-gate spike; namespaces; strict parsing; host-side timestamps; revocation pins; unified break-glass; ceremony; `min_signers`; risk-acceptance and suppression kinds; threats W8 to W11; resized L |
| 04 | Uninstrumented run; reverse-direction seeded faults; run-record binding; flake policy; mandatory mutation for CRITICAL after spike; no-waivers mode; gap dispositions and requirement links; 4b/4c |
| 05 | Hazard statements; disposition gate and backlog gate; held-out and seeded-defect measurement; finance pack rules; threat-scenario record; suppression binding; owners and deprecation; Phase 3 dependency |
| 06 | Entry gate; human-written fixtures; model scores hidden; no dismissal on model verdict; audit sample; egress hardening; deferrable start condition |
| 07, 08 | New |
