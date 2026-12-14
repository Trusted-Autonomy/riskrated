---
type: plan
title: Phase 9 - GDPR and personal-data risk assessment and compliance-related testing
description: Ordered development to let riskrated record which systems hold personal data, check flows of that data against declared processors, find candidate personal data in code, and scaffold tests for data-subject rights. Evidence against checks the project states; never a compliance claim.
tags: [assurance, gdpr, privacy, pii, data-map, test-patterns, phase-9]
timestamp: 2026-11-30
---

# Phase 9: GDPR and personal-data testing

Status: **P0 to P7 and P9 are built for evaluation use (section 9); P8 is not.** Requirements and reasoning: `docs/future/gdpr-pii-support.md`. This plan orders the work and says how each step is tested.

Statements about GDPR articles are from memory and **[UNVERIFIED]**. The regulation is public law, so paraphrasing it needs no licence (unlike ISO 26262). A data protection officer or counsel must check every mapping before it ships, and riskrated makes no claim that a project complies.

## 1. Goal and non-goals

Goal: a project can declare where personal data lives and flows, and riskrated checks the declaration against the code and the tests, and fails when a stated rule is broken.

Non-goals: deciding what is personal data; choosing a lawful basis; judging a processor agreement; writing the records of processing or an impact assessment; giving a verdict that a project "complies". Those are for people. A model never produces evidence here.

## 2. What exists and is reused

| Piece | Where | Reuse |
|---|---|---|
| Data map: classes, systems, vendors, flows, egress scan (Python only) | `src/riskrated/datamap/` | Extend the schema and the checks. Vendor `terms` already hold `region`, `retention_days` and `subprocessors_reviewed`. |
| Standard pack loop (`rr plan`, `rr report --standard`) | `src/riskrated/standards/` | A `gdpr` pack uses it unchanged. |
| Test pattern packs (`cross-tenant-object-auth`) | `src/riskrated/patterns/packs/` | New packs for data-subject rights use the same loader. |
| Compound decisions, MC/DC scope, tags (`req:`) | `rr scan`, `rr trace` | Consent and purpose checks are scoped and traced like any decision. |
| `COMP` domain, outcome catalogue | `src/riskrated/draft/` | Add personal-data outcomes. |
| Provisional rows | `rr draft apply` | Drafted privacy rows land as provisional until a person scores them. |

## 3. The testing setup, in one place

Each test kind has a pattern pack that writes failing stubs, and a rule that no scaffold satisfies a gate until a person reviews and retags it.

| Test | What it proves | Needs |
|---|---|---|
| **Erasure** | After "delete subject X", no declared system still returns X (database, cache, search index, backups policy noted, logs) | Synthetic subject; a list of the systems that hold personal data (from the data map); an erase entry point named in the register row |
| **Export** | The subject's export contains only that subject's data and all of it that the map says is held | Same synthetic subject plus a second subject as a control |
| **Consent withdrawal** | After withdrawal, processing for that purpose stops (the guard decision refuses) | The consent guard is a compound decision; scope it for MC/DC so each condition (consent present, purpose matches, not expired) is shown to matter |
| **Purpose limitation** | Data collected for purpose A is refused for purpose B | The same kind of guard decision |
| **Retention** | A retention job removes records older than the declared period and keeps newer ones | The `retention` value in the system's map entry; a clock the test controls |
| **No personal data in logs** | A test run with a synthetic subject leaves no subject value in captured logs | Synthetic values that are unique and recognisable; log capture |
| **Processor flows** | Personal data reaches a vendor only if the map declares the flow and the vendor has an agreement reference and an allowed region | The data-map check (static), not a test |
| **Access control on personal data** | One tenant or user cannot read another's personal data | Existing `cross-tenant-object-auth` pack |

**Synthetic data rule.** Tests use generated, clearly fake subjects (reserved example domains and numbers). Real personal data never enters a test, a fixture, a draft prompt or a log. The drafting egress scrubber already redacts obvious secrets; a personal-data scrubber for drafting is step P7 below.

## 4. Ordered steps

Each step names its exit test. A step that needs a person says who.

| Step | Work | Exit test | Needs a person |
|---|---|---|---|
| P0 | **Decide scope.** Which regulation texts (GDPR only, or also a national law), which languages, first customer. | A written decision in section 7 | Owner |
| P1 | **Data map schema v2.** Per system: `personal_data` (yes, no, unknown), `special_categories` (list), `purposes` (list), `lawful_basis_ref`, `retention` (days or "none declared"), `region`, `dpia_ref`. Per vendor: `dpa_ref` (agreement reference). Old files still load. | Schema tests: v1 file loads; unknown key still an error; `personal_data: yes` without `lawful_basis_ref` is a finding | Data protection officer defines the values |
| P2 | **Flow checks.** Personal data flows only to a vendor with a `dpa_ref` and a region the system allows; a system with personal data has a retention and a purpose; `unknown` fails in strict mode. | A fixture with each failure gives exit 1 and names the object; the clean fixture gives 0 | No |
| P3 | **Personal-data candidate finder.** Deterministic scan of Python (first), then the languages with analyzers, for field and column names that look personal, and logging calls that take them. Output is a list of candidates to classify. | Labelled fixture: recall and false-positive counts reported, no accuracy claim without a second rater | A person classifies each candidate |
| P4 | **First test pattern pack: erasure.** Stubs from a spec (subject factory, erase call, list of systems). | The stub fails on a fixture that does not erase; passes only after the fixture does; a scaffold alone never passes the gate | A person writes the spec and reviews the test |
| P5 | **Consent and purpose guards in MC/DC scope.** A register row for consent or purpose limitation scopes its guard decisions into `rr scan --register` with a `req:` tag. | A fixture guard with three conditions needs and gets three test pairs; a missing pair fails | A person writes the row |
| P6 | **Pack `gdpr`.** Clause ids and paraphrases for the principles, lawful basis, consent, data subject rights, records of processing, security, breach notification, impact assessment. Each clause is `compiled` (checked by a riskrated check), `judgment` (a person assesses) or `out_of_scope` with a reason. | `rr check standard gdpr --require-approved` fails while the pack is an unreviewed draft; clause ledger complete | Counsel or a data protection officer reviews every mapping |
| P7 | **Drafting support.** Add personal-data outcomes to the catalogue (for example `personal-data-exposure`, `data-subject-rights-failure`); a personal-data scrubber on prompts; ensure the explained file names the affected system. | Catalogue test; scrubber test on synthetic subjects; drafted row lands provisional | No |
| P8 | **Scoring for harm to people.** An outcome class and ladder for risk to individuals, calibrated with the data protection officer. | Two raters label a fixture set; agreement reported | Two people |
| P9 | **Export and retention patterns; logs guard.** | Same shape as P4 | A person per spec |

[INFERENCE] P1 and P2 first: they reuse the data-map code and give a visible result early. P3 and P4 next. P6 waits for the reviewer.

## 5. What a clean result means

"The declared personal-data flows pass the stated checks and these tests pass." It does not mean the declaration is complete, the lawful basis is right, or the project complies. Reports say so in plain words, as `rr check data-map` does today.

## 6. Risks

| Risk | Plan |
|---|---|
| A candidate finder misses a field (a name hidden in a JSON blob) | Report it as candidates only; never "no personal data found". Measure on labelled fixtures. |
| A test uses real personal data | Synthetic-data rule above; a scan of fixtures for real-looking values is part of P3. |
| The pack reads as legal advice | Every report line says "evidence against a stated check". Reviewer sign-off before the pack leaves draft. |
| Scope creep into a full privacy platform | Non-goals in section 1. Records of processing and impact assessments stay documents the organisation writes. |

## 7. Decisions needed

1. **P0 scope:** GDPR only first, or with a national law; first customer and language.
2. **Who is the data protection reviewer** for P1, P6 and P8. **Decided 2026-11-30: the owner is the initial reviewer.** The owner wrote the design and the code, so under the independence rule in `00-plan-of-plans.md` section 5 this is not an independent review. Until counsel or a data protection officer has reviewed, the P1 labels are "owner reviewed", the P6 pack is a draft that says so in every report, and no report may say the project is reviewed for GDPR. P8 needs a second rater regardless.
3. **Retention modelling:** one period per system, or per data class.
4. **Special categories:** support in P1, or defer.
5. **Second rater** for P3 and P8 measurements.

## 8. What was and was not checked

* Read: `src/riskrated/datamap/model.py` (vendor `terms` fields, system fields) and `docs/data-map.md`. The reuse table follows from them.
* Not run: anything in this plan. No code was written for it.
* **[UNVERIFIED]** GDPR article content as paraphrased; the lawful-basis, retention and special-category fields are a design guess to be checked by the reviewer.

Update 2026-12-01 (built, regime-neutral):

* Run: the privacy, datamap, patterns, standards, draft and llm tests, `ruff check src tests`, `mypy src`, and the full suite (see the commit log for the counts at the time).
* Not run: any of it on a real codebase; a live model draft that uses the new personal-data outcomes; counsel or a data protection officer review of any mapping.
* Clause ids and article numbers in the `gdpr` pack and the regime profile were compared with an unofficial transcription (gdpr-info.eu) only, not EUR-Lex. Paragraph numbers and every concept-to-clause mapping are **[UNVERIFIED]**.

## 9. Built so far, and other privacy laws

**Built (evaluation scope, owner reviewed only, not independent):**

| Step | Where | Note |
|---|---|---|
| P0 | section 7 | GDPR first, built regime-neutral so other laws are data. |
| P1, P2 | `src/riskrated/privacy/`, `privacy:` section of the data map ([../privacy.md](../privacy.md)) | Field names differ from the sketch above (`legal_basis_ref`, `retention_days`, `assessment_ref`, `processor_agreement_ref`). Adds a rule: a system declared `personal_data: no` whose `paths` hold finder candidates is a problem. |
| P3 | `rr privacy candidates` ([../how-it-finds-personal-data.md](../how-it-finds-personal-data.md)) | 62 of 64 labelled fixture items found, 1 labelled false positive; says nothing about real code. |
| P4, P5, P9 | packs `data-subject-rights` and `privacy-controls` ([../how-it-tests-data-subject-rights.md](../how-it-tests-data-subject-rights.md)) | Failing stubs only; a scaffold never satisfies a gate. P5 uses the existing `rr scan --register` MC/DC scoping; not exercised end to end for a consent guard. [UNVERIFIED] |
| P6 | pack `gdpr` ([../standards-and-choices.md](../standards-and-choices.md)) | 54 clauses: 9 compiled, 42 judgment, 3 out of scope. An unreviewed draft; `--require-approved` fails, correctly. |
| P7 | outcomes `personal-data-exposure` and `data-subject-rights-failure`; `scrub_personal` in `src/riskrated/llm/egress.py` | A scrubber is a heuristic: it cannot see names or free text. |

**Not built:** P8 (harm-to-people scoring: needs two raters); the breach-notification clock (a judgment note only).

**Other privacy laws (UK GDPR, CCPA/CPRA, LGPD and similar).** Each is data, not code: a regime profile YAML under `src/riskrated/privacy/regimes/`, a standards pack for its clause list, and parameters for the pattern packs. [../adding-a-privacy-regime.md](../adding-a-privacy-regime.md) lists the steps. A new law that needs a concept the vocabulary lacks is a vocabulary addition reviewed on its own, not a check written for that law. None of these laws is added yet.
