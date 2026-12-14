---
type: plan
title: Phase 7 - Standards layer (standard to constitution to compiled profile, gates and governance rules)
description: Optional layer that ingests a regulatory or industry standard as a constitution of clauses, compiles it into a riskrated profile, scoring inputs, gates, report template and Trusted Autonomy governance rules, and produces an agent-assisted report of evidence against that standard. Never claims compliance.
tags: [assurance, standards, constitution, compiler, healthcare, automotive, aerospace, fintech, phase-7]
timestamp: 2026-10-21
---

# Phase 7: Standards layer

Status: proposed, 2026-10-21, from the owner's request to unify the generification of the first adopter's service's `vv/` directory with this plan. Not yet red-teamed by this plan's process (see section 8).

## 1. Goal and why now

Phases 1 to 6 make the gates project-agnostic and keep the scoring and method tables in config. They stop short of the next step the owner wants: take a published standard (ISO 26262, DO-178C, IEC 62304 with ISO 14971, SOC 2, PCI DSS, and similar), turn it into a **constitution**, and have the library compile that into the profile, the gates and the governance rules, then run an agent-assisted report against it.

Why before Gate B, as a design input only: the schema freeze at milestone 1.2 (D-B) fixes the row shape. If rows cannot carry the standard's own classification inputs or clause links by then, Phase 7 becomes a breaking schema change. Section 4.3 lists the hooks that must be in 1.2. The Phase 7 build itself starts after Gate A.

## 2. Scope and non-goals

In scope: constitution format, clause ledger, compiler, standard packs (data), multi-field classification, evidence-over-period, agent-assisted assessment of judgment clauses, an emitter that writes Trusted Autonomy governance rules, a standard-specific report template, a healthcare review gap fill.

Not in scope: any claim of compliance, certification credit or qualified-tool status (rule 9 of the plan of plans stays); shipping verbatim text of a copyrighted standard; replacing the DAL-style heuristic (it remains the default; a standard pack is opt-in); OIDC or anything outside assurance.

## 3. Inputs (reuse, do not duplicate)

- Phase 1b: lookup matrix (5.3), method-table profile (5.4), requirements layer (5.5), control baseline (5.6), assurance-case report (5.7). A standard pack is data over these; it adds no second gate engine.
- Phase 5: rule-pack format and loader. A standard pack reuses the pack envelope (`id, version, owner, references[]`, content hash).
- Phase 3: waivers and trust root, for human-only approval of the compiled mapping.
- Phase 6: the opt-in LLM boundary (D4). Agent assistance here follows the same rule: never in the gate path.
- Trusted Autonomy (separate repo, optional consumer): `.ta/constitution.toml` with `extends`, `[[validate]]` steps, the `PolicyDocument` cascade and the hash-chained audit log. This library must not depend on TA; TA calls `rr` (section 4.5).

## 4. Design

### 4.1 Standard pack

Data only (YAML, schema-validated, hashed, versioned, `schema_version`). It declares:

- `classification`: named inputs with scales and a **table-valued** rule mapping inputs to a class. Examples the schema must express, to be verified against the licensed texts: S x E x C table to ASIL (automotive); failure-condition severity alone to DAL (aerospace); for healthcare, the IEC 62304 Amendment 1 three-step decision per software item (can the software contribute to a hazardous situation, is risk acceptable after controls external to the software, then severity of the worst harm) giving class A, B or C, plus a manufacturer-defined severity x probability acceptability matrix for risk control (ISO 14971), where the manufacturer's scale comes from its risk management plan and is imported, not shipped as the standard's own (the healthcare review corrected an earlier "severity alone" example); control-to-criterion mapping with no score (SOC 2, PCI DSS).
- `obligations`: per class, the required methods at HR, R or NA, extending the 5.4 method table with: structural coverage criterion, verifier independence level, evidence kind and **evidence period** (point in time or over a window, for SOC 2 Type II style controls).
- `clauses`: see 4.2.
- `report`: section template for the standard's assurance case.

Scoring stays impact-led by default (R18). A standard pack replaces the classification by the standard's own method **only for rows that opt into that pack**, and the report states which method classified each row.

### 4.2 Constitution and clause ledger

A constitution is the ingested form of a standard: one record per clause with `clause_id`, a **paraphrase** (never verbatim text of a copyrighted standard), a hash of the licensed source passage held outside the repo, and exactly one disposition:

| Disposition | Meaning |
|---|---|
| `compiled` | Mapped to a machine rule (a gate, a profile cell, a schema constraint) |
| `judgment` | Needs a human or agent-assisted assessment; carries a rubric |
| `out_of_scope` | With a recorded reason and approver |

A clause with no disposition fails `rr check standard`. Nothing is silently dropped.

### 4.3 Schema hooks required by milestone 1.2

Cheap now, breaking later:

1. Row `classification` as an open object keyed by the pack's input names, with the legacy `likelihood` and `impact` as one instance.
2. `[matrix]` accepts N named inputs, not only impact class x likelihood.
3. Row `clauses[]` (optional links to clause ids) and a register-level `standards[]` (pack id, version, hash).
4. Evidence entries carry an optional `period` (start, end).
5. Profile cells accept `independence` and `evidence_period` attributes.
6. From the healthcare review (`10-healthcare-review.md` section 2, items a to l), reserved now so the freeze does not break: typed relations between rows and a row `kind` (hazard, hazardous situation, harm, control); `acceptance` object; `benefit_risk_ref`; row `risk_domain` and `linked_rows[]` (safety vs security); `soup[]` object; `change` object linking changed files to rows; `evidence.level` and `evidence.purpose`; row `source` and `reopened_by` events; pack `retention_min`; per-item class with `external_controls[]`; `clauses[].authority`, `edition`, `retrieved_on`.

### 4.4 Compiler

`rr standard compile <constitution>` produces, deterministically, the same inputs the rest of the library already consumes: config (`[matrix]`, `[profile.*]`), baseline entries, a gate set, a report template, and a **coverage statement** (clauses by disposition). The output is byte-identical across runs and is hashed into the control baseline, so loosening it needs a change record (R15). Compilation never calls a model.

Authoring the constitution from a standard may use an agent (section 4.6); the compiler consumes only the reviewed, committed YAML.

### 4.5 Governance emitter (Trusted Autonomy)

An output plugin (`rr emit ta`) writes governance rules from the compiled pack: `[[validate]]` steps that run `rr check ...`, rules that require human approval when a change touches code cited by a row at or above a given class, and a stage gate before apply. TA stays optional and one-way: it invokes `rr`; `rr` never imports TA. Emitted files carry the pack hash so drift is detectable.

### 4.6 Agent-assisted report

The report has three labelled parts: **tool-computed facts** (gate verdicts, coverage, trace), **agent-assessed** answers to `judgment` clauses with the agent's cited evidence and a mandatory human disposition, and **not assessable**. The agent cannot create or change a row, score, status, waiver or disposition. Independence follows plan rule 10: an AI agent is never the independent party for a CRITICAL row, and the report prints the independence level actually achieved. The report title is "Evidence against <pack> <version>", never "compliant".

## 5. Work breakdown

| Task | Acceptance |
|---|---|
| 7-T0 Schema hooks into milestone 1.2 (4.3) | Previous-version fixture still loads; legacy profile parity unchanged |
| 7-T1 Pack and constitution schema, `rr check standard` | A constitution with an undisposed clause fails; oracle corpus gains the case |
| 7-T2 Compiler, deterministic | Double-run test byte-identical; compiled output equals a hand-written golden |
| 7-T3 `fintech-generic` pack reproducing the 1a and legacy behavior | Same verdicts and problem list on the 34 first-adopter rows |
| 7-T4 Generality proof: an ASIL-style table-lookup pack and a severity-only DAL-style pack, each added with **zero engine code change** | Both load, classify a fixture set to expected classes, gates run |
| 7-T5 Evidence-over-period and the 2-D acceptability matrix | Fixtures for a SOC 2 style control window and a 14971 style matrix |
| 7-T6 Multi-standard overlay: strictest rule per field, resolved explicitly and reported | Conflict fixture resolves to the stricter cell and prints why |
| 7-T7 TA emitter | Emitted `constitution.toml` fragment passes TA's own parser and carries the pack hash |
| 7-T8 Agent-assisted report with the three-part structure | Agent output cannot alter a gate verdict (test); report refuses a CRITICAL row verified only by an AI |
| 7-T9 Standalone checker extended for the compiled output (plan rule 9) | Checker agrees with the compiler on the corpus |

## 6. Verification of this phase

The compiler and the pack validator are components under `07-tool-qualification-plan.md`; each gets a classification and an independent oracle by someone other than the author. Own risk rows (scores per the rubric): a compiler that silently drops a clause (CRITICAL), a pack that lowers rigor and is accepted without a change record (CRITICAL), a report that reads as a compliance claim (HIGH), agent output treated as independent verification (HIGH), a clause paraphrase that misstates the standard (HIGH, mitigated by human review and practitioner review O9).

## 7. Exit criteria

1. 7-T4 passes with a diff that touches no engine module.
2. 7-T3 parity with the first adopter's service, with byte-identical gate output.
3. Undisposed-clause, loosened-pack and agent-tamper cases are red in the oracle corpus and the standalone checker agrees.
4. A named practitioner has reviewed at least one pack (O9) before any external claim; until then every pack is labelled "unreviewed draft".
5. CI time budget for `rr check standard` stated in the config and met on the pilot repo.

## 8. Risks and open questions

- **Healthcare review.** An AI-played healthcare researcher reviewed this phase (`10-healthcare-review.md`, 13 findings H1 to H13, sources tagged verified, secondary or unverified). It is not practitioner review: O9 and O12 stay open for the real review. Healthcare constraints it adds, binding on any healthcare pack: (1) `harm_severity` is mandatory and comes from the manufacturer's risk management plan, hashed in the baseline, never rater-chosen (H1); (2) residual-risk acceptance is a separate signed `acceptance` object with a named role, and riskrated reports only that a signed acceptance exists and is newer than the evidence hash, never that risk "is acceptable" (H3); (3) structural coverage is "recommended" with the criterion declared in the verification plan; MC/DC stays scoped gap analysis, because FDA documents do not require it (H4); (4) agent assistance is off by default because source, fixtures and logs may carry ePHI, and when on it needs a redacted view and an egress canary test (H6); (5) separate packs per regime (ISO 14971, IEC 62304, FDA premarket software, FDA cybersecurity, HIPAA, 21 CFR Part 11) with a per-field merge operator in 7-T6 (max, min, union, require-all), because "strictest rule" has no meaning for classification fields (H8); (6) the pack pins IEC 62304 Edition 1.1, since Edition 2 is at draft stage (H2, H7).
- **Tension with T4.** The plan declines to equate bands with DAL. A standard pack classifies by the standard's own method yet still carries the same non-claim; the report must make that explicit on every page.
- **Copyright.** Standards are paid, copyrighted texts. Packs hold ids, paraphrases and hashes only; the owner supplies licensed copies (O11). Open-text standards (NIST SSDF, OWASP ASVS) prove the compiler first.
- **Lossy ingestion.** An agent drafting a constitution can drop or invent clauses. Mitigations: the clause ledger, source hashes, a second agent re-deriving the mapping and diffing it, and human approval of the final mapping.
- **MC/DC wording.** Hand-authored vectors are not measured coverage. Reports say "designed vectors on N decisions" until Phase 4 tracing supplies measured evidence, and never "MC/DC achieved" under an aerospace pack without it.
- **Standards revise.** Packs pin a version and hash; reports pin the pack hash and the commit; a revision is a new pack version with a migration note.
- **Existing Rust harness.** the harness crate implements a compile-time MC/DC independence check and `// vv:` tags. This plan does not mention it. Decision needed (O10).

## 9. Size and ordering

Starts after Gate A; 7-T0 lands before milestone 1.2. Placeholder size: 6 to 9 agent-assisted person-weeks excluding the healthcare pass and practitioner review; same stop rule as the plan of plans (1.5 times the top of the range). Parallel with Phase 3; consumes Phase 3 for approval signing but does not wait for it (unsigned label until then).
