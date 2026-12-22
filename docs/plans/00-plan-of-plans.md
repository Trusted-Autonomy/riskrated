Revision 8 (2026-12-22): adds Phase 10, SQL predicate evaluation (`13-sql-predicate-evaluation.md`; the file number 13 was free because the former plan 13 was folded into plan 11), tracked in `PLAN.md` as `v0.0.0.21`. Plan-file numbers and phase numbers differ (file 09 is phase 7, file 12 is phase 9, file 13 is phase 10); `PLAN.md` phases `v0.0.0.N` are a third, separate sequence.

Revision 7 (2026-12-13): adopts Apache-2.0 for the whole repository, superseding revision 6 (PolyForm Noncommercial plus a commercial license).

---
type: plan
title: Plan of plans for the risk-graded assurance library
description: Master plan that defines the library's requirements, phase decomposition, release gates, dependencies, cross-cutting rules and review process. Each phase has its own plan file. Revision 2, after the red team review.
tags: [assurance, v-and-v, mcdc, risk-register, plan]
timestamp: 2026-10-11
---

# Plan of plans

Name: `riskrated` (package and repo, GitHub Trusted-Autonomy/riskrated; the product is written RiskRated). The CLI is `rr`, with `riskrated` as a long-form alias. Paths, namespaces and extras use the full name.

Revision 2 (2026-10-11): incorporates the red team review in `99-red-team-review.md` (86 findings, every one dispositioned). Two new documents join the set: `07-tool-qualification-plan.md` and `08-library-threat-model.md`.

Revision 3 (2026-10-21): adds Phase 7, the standards layer (`09-standards-layer.md`), requirements R23 to R25, decision D10 and open items O10 to O13, from the owner's request to unify the generic V&V work with this plan. The first consumer after Gate A is the first adopter's service (R3); until then the first adopter's service's `vv/` directory is frozen as the parity baseline.

Revision 4 (2026-11-22): adds Phase 8 (`11-languages-and-register-drafting.md`), the ordered plan for model-drafted registers and the TypeScript, C++, Rust, JavaScript languages. It changes no earlier decision; it asks the owner to decide L1 to L8 (plan 11 section 8), including whether to waive the Phase 6 start condition for drafting.

Revision 5 (2026-11-22): owner decisions. (1) The repo will be public under the MIT license [superseded by revision 6: PolyForm Noncommercial] (the `LICENSE` file is on branch `chore/mit-license`). This supersedes D7 (private repo), O2 (license terms for the first adopter) and O3 (read-only token for a private dependency); the remaining work is a pre-publication review of `docs/` for private names and customer-derived data. (2) Phase 6 start condition is waived for register drafting (plan 11, L1). (3) Fine-tuning stays out until knowledge injection has been measured and the red team in plan 11 section 10 is answered (L2). (4) Providers are configurable, API key and `claude -p` both (L4).

Revision 6 (2026-11-30): owner decision. The license is the PolyForm Noncommercial License 1.0.0 plus a separate commercial license, not MIT. This supersedes the MIT decision in revision 5. Reason: free for noncommercial use, paid for commercial use, with the option to relicense later versions because the owner holds the copyright. Nothing was published under MIT. A contributor license agreement is needed before outside contributions are accepted, so the owner can keep relicensing. Business Source License 1.1 was considered and not chosen: its usage terms are free text and each release converts to open source on a date.

Implementation status (2026-10-22, on `impl/integration`, PR #2; updated 2026-11-23): Phase 1a/1b, the decision engine, tracing, `rr map`, the `// vv:` tag cross-check (D11) and the NIST SSDF plan-and-recommend loop (D12, D13) are built. Each area had an independent AI review; blockers were fixed and re-verified by a second reviewer. These are AI reviews, not the human practitioner review the plan still requires (O8, O9, O12). Rust and TypeScript decision analyzers (language registry plus `rust-ts-v1`): built, labelled only by their author, no miss rate claimed, no Rust or TypeScript tracer, and the third-party labelling requirement is still open, so the Rust and TypeScript v1.0 claims are withheld (see `docs/languages.md`). `rr draft` (model-drafted register proposals, plan 11 stage A) and `rr review` (advisory test review) are built, opt-in and never evidence. Not built: Phase 3 waivers, Phase 5 discovery, Phase 6 model layer, and every standard after NIST SSDF. The NIST SSDF pack is an unreviewed draft: every clause mapping is UNVERIFIED.

## 1. What this is

A reusable library that does three things for any software project:

1. **Finds** the features and code paths that need full verification and validation (V&V), by risk, using deterministic rules.
2. **Grades** each one: the impact of a failure sets a minimum rigor tier, and the tier selects a table of required methods and evidence. This is a risk-graded heuristic that produces DAL-style outputs. It is not claimed to be equivalent to DAL, ASIL, SIL, EAL or any model-tiering regime.
3. **Proves** the evidence exists and is real: a risk register, coverage and traceability gates, structural gap analysis (MC/DC, Modified Condition/Decision Coverage) for compound authorization decisions, and a generated assurance-case report that re-runs everything instead of quoting stale numbers.

It generalizes the V&V framework in the first adopter's service's `vv/` directory (risk register, coverage gate, traceability gate, traceability matrix generator, compliance report generator) and its three hand-written MC/DC tables (two authorization gates and a product-scope decision).

What it does **not** claim: completeness of discovery (it points to where to look, it does not prove nothing else matters), correctness of the software it checks (structural coverage finds gaps in requirements-based tests, it does not replace them), or qualification for certification credit (see `07-tool-qualification-plan.md`).

## 2. Requirements (traceable to phases)

| ID | Requirement | Source | Phase |
|---|---|---|---|
| R1 | Project-agnostic risk register, schema-validated, with configurable bands and a tier-to-evidence profile | user, existing `vv/` | 1b |
| R2 | Coverage gate, traceability gate (dead citations, unscoped tests), generated report that re-runs suites | existing `vv/` | 1a, 1b |
| R3 | The first adopter's service consumes the library with no loss of function (parity with its `vv/` directory, exit code and full problem list) | user | 1a |
| R4 | Extract compound boolean decisions from Python (strong, `ast`), Rust and TypeScript (tree-sitter), extensible to C# and C++ | user | 2 |
| R5 | Compute MC/DC vectors (masking MC/DC default, unique-cause option), emit test scaffolds, tag tests to vectors | user | 2 |
| R6 | Deterministic static regression scan for CI: recompute vectors, detect drift, report downstream impact, no LLM | user | 2 |
| R7 | Human-only waivers for conditions that "can never occur in real use"; AI agents must not be able to create or extend them | user | 3 |
| R8 | Waiver enforcement is configurable: layered (default), crypto only, or branch protection only | user | 3 |
| R9 | Central key revocation with an effective-from date; fail closed | user | 3 |
| R10 | Structural gap analysis proven by condition-level tracing of real test runs, not by citation | user | 4, 4b, 4c |
| R11 | Deterministic rule packs find candidate V&V features across: finance, auth, audit, concurrency, data-integrity, security, agent-execution reliability and determinism | user | 5 |
| R12 | Opt-in LLM triage of candidates and LLM-drafted new rule packs, never in the CI gate path | user | 6 |
| R13 | Repo in the `Trusted-Autonomy` GitHub org | user | repo setup |
| R14 | The library applies its own discipline to itself (own register, own gates in CI), supplemented by independent oracles | this plan | all |
| R15 | **Control baseline:** bands, profile, scoring model, pack pins, recall floors, MC/DC criterion and scope, lockfile, allowlist, trust-root pin, enforcement mode and mutation setting are hash-recorded and compared against the protected base branch; loosening needs a change record (signed once Phase 3 exists) | red team T1 | 1b, 3 |
| R16 | **Trust inputs from the base branch:** policy, allowlist, trust-root pin, plugins and the gate workflow are read from the protected base branch or an out-of-band pin, never from the PR under test | red team T2 | 1b, 3 |
| R17 | **Tool qualification and independence:** component classification, independent oracle per component, frozen mutation corpus, explicit non-claim of certification credit | red team T3 | 1a onward, `07` |
| R18 | **Impact-led scoring:** impact class sets the minimum rigor tier; likelihood and detectability may raise it by at most one tier and never lower it; profile is a method table; calibrated by two raters | red team T4 | 1b |
| R19 | **Requirements layer and gap disposition:** MC/DC-scoped decisions cite a requirement; every missing pair gets a recorded disposition; scaffolds never satisfy a gate by themselves | red team T5 | 1b, 2, 4 |
| R20 | **Report as assurance case:** claims, arguments, evidence, assumptions, residual risk, KRIs, attestation to write-once storage; missing run record fails in CI; skip-tests reports are non-evidential | red team T8 | 1b |
| R21 | **Staged and ratchet adoption:** report-only period then enforce; baseline-and-ratchet mode for legacy code; pilot with a team that did not write the library; numeric CI time budgets | red team T10 | 1b onward |
| R22 | **Supplier and supply chain:** hash-pinned installs verified outside the PR's control, reproducible grammar builds, SBOM, signed releases, scheduled pin refresh, vulnerability-response SLA, fork right | red team T10 | 1a onward |
| R23 | **Standard packs as data:** classification by the standard's own method (table lookup over named inputs), obligations per class, evidence period, no new gate engine | owner 2026-10-21 | 7, schema hooks in 1b |
| R24 | **Constitution and clause ledger:** every clause of an ingested standard is `compiled`, `judgment` or `out_of_scope` with reason; an undisposed clause fails the gate; paraphrase and hash only, never verbatim copyrighted text | owner 2026-10-21 | 7 |
| R25 | **Governance emitter and agent-assisted report:** compiled rules emitted for Trusted Autonomy one-way (`rr` never imports TA); agent assessment is labelled, never in the gate path, never independent for CRITICAL rows; reports read "evidence against", never "compliant" | owner 2026-10-21 | 7 |

## 3. Phases, release gates and dependencies

Phase 1 is split in two. Phase 4 is split by language.

| Phase | Plan file | Contents | Can start when |
|---|---|---|---|
| 1a Extraction | `01-core-framework.md` | Pure extraction of the first adopter's service's `vv/` directory with an adapter for the legacy `covering_tests` format; port of its traceability matrix generator; byte-identical gate output; independent oracle corpus | now |
| 1b New core | `01-core-framework.md` | Schema v1, impact-led scoring, method-table profile, requirements layer, control baseline, report v2, staged and ratchet modes; milestone 1.2 schema freeze, gated on two-rater calibration of the 34 first-adopter rows | 1a exit |
| 2 Decision engine | `02-decision-engine.md` | Python analyzer first (the gate), then Rust and TypeScript analyzers each with its own go/no-go | milestone 1.2 |
| 3 Waivers and trust | `03-waivers-and-trust.md` | Signed waivers, trust root, break-glass, risk acceptance; baseline signing upgrade; design gate: spike T1 (and open item O5) | milestone 1.2; runs parallel with 2 |
| 4 MC/DC verification, Python | `04-mcdc-verification.md` | Tracer, gate, mutation check, **no-waivers mode** so it ships before Phase 3 | Phase 2 Python analyzer exit |
| 4b Rust tracing | `04-mcdc-verification.md` | Rust tooling spike, then tracer | Phase 2 Rust analyzer go |
| 4c TypeScript tracing | `04-mcdc-verification.md` | Rewriting spike, then tracer | Phase 2 TypeScript analyzer go |
| 5 Discovery | `05-discovery.md` | Rule packs, scanner; HIGH-level suppression needs Phase 3, otherwise it is disabled with a hard fail | Phases 1b and 2 (Python) exit |
| 6 LLM layer | `06-llm-layer.md` | **Deferrable.** Starts only after Phase 5 has run on real pull requests for an agreed period with a noise measurement, and after its entry gate is satisfied | Phase 5 exit plus start condition |
| 7 Standards layer | `09-standards-layer.md` | Constitution and clause ledger, compiler, standard packs (table-valued classification, evidence period, overlays), Trusted Autonomy emitter, agent-assisted report. Schema hooks (7-T0) go into milestone 1.2 | Gate A for the build; 7-T0 before milestone 1.2 |
| 8 Model-drafted registers and more languages | `11-languages-and-register-drafting.md` (Part A: the staged plan; Part B: the drafting design record, folded in from the former plan 13 on 2026-12-09) | Provider abstraction with Claude first, validated drafts of risk rows, PR reviewer, local-model stages; then decision analysis and tracing for TypeScript, C++, Rust, JavaScript in that order. The Phase 6 start condition was waived for drafting (owner decision L1, 2026-11-22); stage A (`rr draft`) is built | Stage B: now; each language after its own spike |
| 9 GDPR and personal-data testing | `12-gdpr-and-privacy-testing.md` | Personal-data labels and flow checks in the data map, a candidate finder, test pattern packs for data-subject rights, a `gdpr` pack, personal-data outcomes and a prompt scrubber. Built for evaluation use (P0 to P7, P9); P8, harm-to-people scoring, is not built. Regime-neutral: other privacy laws are added as data. No compliance claim | Built; the pack stays a draft until a reviewer who is not the owner signs it (O14); P8 needs two raters |
| 10 SQL predicate evaluation | `13-sql-predicate-evaluation.md` | Planned. Evidence for database-evaluated `.where` decisions: coverage from the project's tests, and generated fake-data logic checks. Starts with a 2-day spike. | Phase 4 Python tracer |

```
 1a --> 1b --> (milestone 1.2) --+--> 2 Python --> 4 Python (no-waivers mode) --> [Gate A]
                                 |        |
                                 |        +--> 2 Rust --go--> 4b ----+
                                 |        +--> 2 TypeScript --go--> 4c ---> [Gate D]
                                 |
                                 +--> 3 Waivers and trust --> [Gate B] --> waivers wired into 4
                                 |
                  1b + 2 Python --> 5 Discovery --> [Gate C] --> 6 LLM (deferrable)
                  (5 needs 3 for HIGH suppression, else that path is disabled)
```

### Release gates

| Gate | Name | Requires |
|---|---|---|
| A | Python usable | 1a, 1b, 2 (Python), 4 (Python, no-waivers mode); first-adopter service runs all gates in CI |
| B | Trusted | Phase 3 complete, baseline signing upgraded, waivers wired into Phase 4, adversarial pass logged |
| C | Discovery | Phase 5 on Python plus the packs; HIGH suppression enabled only if B has passed; held-out and seeded-defect recall measured |
| D | Multi-language v1.0 | Rust and TypeScript analyzers and the Rust tracer each pass their own go/no-go after their spikes; TypeScript tracing may follow as 4c; D-A governs timing |

### Effort ranges and stop rule

Rough, agent-assisted person-weeks, low confidence. They are placeholders to be replaced by Phase 1a actuals.

| Work | Estimate |
|---|---|
| 1a | 2 to 3 |
| 1b | 3 to 4 |
| 2 (Python) | 5 to 8 |
| 2 (Rust analyzer) | 3 to 5 |
| 2 (TypeScript analyzer) | 3 to 5 |
| 3 | 6 to 10 (sized L) |
| 4 (Python) | 5 to 8 |
| 4b (Rust tracer) | 4 to 8 |
| 4c (TypeScript tracer) | 3 to 6 |
| 5 | 8 to 12 |
| 6 | 4 to 6 |

**Stop rule:** when actuals for a work item pass 1.5 times the top of its range, stop, record why, and re-plan with the owner before continuing.

## 4. Settled decisions

| # | Decision | Reason |
|---|---|---|
| D1 | Build in layers: framework first, discovery second | Everything hangs off the register and config model; lowest risk first |
| D2 | One Python package with plugin entry points (language analyzers, evidence resolvers, rule packs, report formats); plugins are code and are allowlisted by hash | Existing code is Python; avoids multi-repo overhead; plugins are a trust boundary (R16) |
| D3 | Python analysis via stdlib `ast`; Rust and TypeScript via tree-sitter; C# and C++ later behind the same analyzer interface | Exact parsing for the home language, one baseline for the rest |
| D4 | Detection is deterministic rule packs; LLM is opt-in triage plus LLM-drafted packs reviewed by a human and committed as plain YAML | CI gates must be reproducible; a model never decides a gate |
| D5 | Structural gap analysis goes all the way to condition-level tracing of real runs, plus an uninstrumented pass | Citation alone cannot tell if a test truly exercises a vector; instrumented code is not the shipped code |
| D6 | Waivers are human-only, signed, hardware-backed where possible, with configurable layering and central revocation using effective-from dates | Agents commit under the user's identity, so authorship proves nothing |
| D7 | Repo lives in the `Trusted-Autonomy` GitHub org (owner decision 2026-10-21); no `ta-` prefix | user |
| D8 | Gate settings are themselves controlled: the control baseline (R15) ships in Phase 1b, not Phase 3, with approval unsigned until Phase 3 upgrades it | Five of five reviewers found lowering a score, band or floor to be the cheapest bypass |
| D9 | Scoring is impact-led (R18); likelihood can only raise the tier. **Confirmed by the owner 2026-10-22 (D-B closed)**: impact-led is the default for new projects; the legacy likelihood-times-impact model stays a selectable profile for parity (the first adopter's service stays on legacy until a second human rater calibrates, O8) | red team T4, owner |
| D10 | Standards are an optional layer (Phase 7) over the same gate engine: a constitution of clauses compiles to profile, gates, report template and Trusted Autonomy rules. No compliance claim; no model in the compile or gate path; schema hooks land before milestone 1.2 (`09-standards-layer.md` 4.3) | owner request 2026-10-21 |
| D11 | **O10 closed 2026-10-22:** the Rust harness the harness crate stays as the independent MC/DC oracle; its `// vv:` tag format is adopted in riskrated and a static cross-check component compares tags, riskrated's solver and the harness output | owner |
| D12 | **O11 closed 2026-10-22:** NIST SSDF (SP 800-218) is the first open standard the Phase 7 compiler is proven on; other standards are recorded as future with a how-to-add guide | owner |
| D13 | **Plan-and-recommend loop (owner request 2026-10-22):** scan the project (decisions, tests, register) and produce an editable recommended coverage plan for a chosen standard; the edited plan is input guidance for generation (scaffolds, proposed rows, report). Nothing generated counts as evidence. A model question per test ("Is this test reducing risk?") for coverage plus quality reporting is **future work**, recorded in `docs/future/test-quality-model-advice.md`; it stays advisory and outside the gate path (D4) |

## 5. Cross-cutting rules (apply to every phase)

1. **Dogfood, then check independently.** The library has its own `risk_register.yaml`. Its worst failure is a gate that goes green when it should be red, scored CRITICAL. Self-application is supplementary only; each component also has an independent oracle (see `07-tool-qualification-plan.md`).
2. **Schema versioning.** Register, lockfile, waiver, revocation list, baseline and rule pack each carry `schema_version`. Any change ships with a migration and a test that loads the previous version's fixture.
3. **Determinism, defined precisely.** Byte-identical across runs: gate verdicts, ordered findings, and the hashes of every input. Excluded and labeled: the run-evidence block (timings, test output ordering, seeds, retry counts). A double-run CI test enforces this in every phase.
4. **Fail closed.** Unparseable in-scope file, unresolved citation, **missing run record in CI**, unreachable revocation list, expired waiver, unknown schema version, baseline loosening without a change record: all fail the gate. `--allow-*` flags are for local use only; the gate must not rely on one environment variable to detect CI. `--skip-tests` reports are non-evidential and refused in CI.
5. **Control baseline.** Settings that decide what the gate requires are hash-recorded in `riskrated.baseline.json` and compared against the protected base branch. Loosenings need a change record with approver, reason and date; recall floors only ratchet up. Reports open with the baseline deltas.
6. **Trust inputs from the base branch.** Policy, allowlist, trust-root pin, enforcement mode, revocation source, plugins and the gate workflow come from the protected base branch or an out-of-band pin. The gate runs in a protected workflow with a fixed command line and a minimal environment.
7. **Uninstrumented pass.** Tracing runs on rewritten code, so the final test suite must also pass uninstrumented, and the two runs' pass/fail results must match. Coverage is source-level and the report says so.
8. **Supply chain.** Dependencies pinned with hashes, verified out of the PR's control. Tree-sitter grammars pinned by commit and hash with reproducible builds. SBOM and signed releases. No network access in gate commands except the revocation fetch.
9. **Tool qualification.** Each component is classified in `07-tool-qualification-plan.md`, with an independent oracle written by someone other than the component's author. The library is not claimed qualified for certification credit.
10. **Independence, defined.** A reviewer or oracle author is independent only if they are neither the author of the code under review nor an AI agent working under the author's identity. For CRITICAL library rows, an AI agent cannot be the independent party.
11. **Library-level threats.** `08-library-threat-model.md` holds threats W1 to W11. Plugins, layer commands and config are code and treated as a trust boundary.
12. **Docs as OKF.** Documentation is markdown with YAML frontmatter (`type` required), one concept per file, cross-linked.

## 6. Structure every phase plan follows

1. Goal and why now
2. Scope and non-goals
3. Inputs (existing code or documents to reuse)
4. Interfaces produced (CLI, file formats, Python API)
5. Work breakdown (tasks `T1..Tn`, each with acceptance checks)
6. Verification of this phase (how it tests itself, its own risk rows, its independent oracle)
7. Exit criteria (measurable, with a numeric CI time budget where a CI step is added)
8. Risks and open questions
9. Size and ordering notes

## 7. Review process

1. **Plan red team (done, revision 2).** Five reviewers from reliability, aerospace, automotive, finance and infosec. These were **AI-played roles**, not practitioners who hold real accountability; three of them did not read the existing code. Findings and dispositions are in `99-red-team-review.md`. Real practitioner review is **open item O9** and is required before any external compliance or certification claim.
2. **Phase exit review** at the end of each phase: exit criteria evidence produced by the library's own report, one independent reviewer under the independence definition in section 5. Review records, baselines and release records are stored work products (checklist, reviewer, independence statement, findings).
3. **Adversarial pass** before Phase 3 and Phase 4 ship: a dedicated attempt to forge a waiver, bypass a gate, tamper with the baseline, or make a gate green falsely. Results become register rows, not anecdotes.
4. **Pilot:** a team that did not write the library adopts it before Gate A is declared (R21).

## 8. Open items and owner decisions

| # | Item | Owner | Blocks |
|---|---|---|---|
| O1 | Done: repo `Trusted-Autonomy/riskrated` exists; no `ta-` prefix | user | none |
| O2 | Closed 2026-12-13: Apache-2.0 adopted (revision 7). Still open: a check that IP ownership is consistent with how the code is written | user and counsel | publishing the repo to consumers |
| O3 | Superseded: a public repository needs no install credential (usage guide section 5.2 covers private forks) | user | none |
| O4 | Which hardware keys exist for waiver signing (FIDO2 / YubiKey / Touch ID) | user | Phase 3 design freeze |
| O5 | Where the central revocation list lives; who holds the trust root key, its custody, bootstrap ceremony and succession | user | Phase 3 design freeze |
| O6 | Rust MC/DC tooling status at implementation time (verify, do not assume) | Phase 4b spike | Phase 4b |
| O7 | Claude model, budget, vendor and data-egress assessment for the LLM layer | user | Phase 6 entry gate |
| O8 | A second human: rater for scoring calibration, independent reviewer, and second signer. While absent, `min_signers` stays at 1 and every report prints the residual risk | user | milestone 1.2, Phase 3 |
| O9 | Real practitioner review (aerospace, automotive, finance, infosec) before any external compliance claim | user | external claims |
| D-A | Rust timing: keep it in v1.0 sequenced after the Python gate (plan default), or start analyzer work in parallel from the beginning. The reliability review advised deferring Rust and TypeScript; the earlier owner instruction was Rust "out of the gate" | user | Phase 2 scheduling |
| D-B | Closed 2026-10-22: impact-led default (D9) | user | none |
| O10 | Closed 2026-10-22 (D11). Built as `src/riskrated/vvtags/` (`rr vv scan\|check\|compare\|trace`); see `docs/vv-tags.md`, `docs/vv-check.md`, `docs/vv-compare.md` | user | none |
| O11 | Open part: who supplies licensed copies of copyrighted standards (ISO, RTCA, IEC, AICPA, PCI SSC) for pack authoring. The first-standard question is closed (D12: NIST SSDF) | user | Phase 7 non-open packs |
| O12 | Healthcare: an AI-played review is done (`10-healthcare-review.md`, 13 findings, applied to Phase 7). A real regulatory practitioner must still review the severity scale, classification logic, clause paraphrases, residual-risk acceptance workflow, report as a controlled record, PHI position for any model vendor, and the non-claim wording before a healthcare pack is trusted | user | Phase 7 healthcare pack |
| O13 | Closed 2026-10-21: the repo lives in the `Trusted-Autonomy` GitHub org (owner decision) | user | none |
| O14 | GDPR and personal-data testing (Phase 9, `12-gdpr-and-privacy-testing.md`): **P0 decided 2026-12-01: GDPR first, built regime-neutral so other laws are data.** Still open: an independent data protection reviewer for the data-map labels, the regime profile, the `gdpr` pack and the harm-to-people scoring, and a second rater for the measurements. **2026-11-30: the owner is the initial reviewer, which is not independent (section 5, rule 10); until counsel or a data protection officer reviews, the pack stays a draft and says so** | user | Phase 9 step P6 (as more than a draft), P8 |
