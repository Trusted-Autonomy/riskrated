---
type: research-memo
title: Healthcare compliance review of riskrated Phase 7 (standards layer), O12 input
tags: [healthcare, samd, iec-62304, iso-14971, fda, hipaa, red-team]
timestamp: 2026-10-21
---

# Healthcare compliance review of Phase 7

**Header / non-claim.** Written by an AI agent playing a healthcare software compliance researcher (regulatory affairs / quality engineering). It is not a credentialed practitioner and this is not regulatory advice. It does not close O9 or O12; it prepares them. Access date for all sources: 2026-10-21. Confidence tags: **V** = read in the primary text this session; **S** = secondary source only; **U** = UNVERIFIED (memory or not retrievable).

Plans read: 09, 00 (s1-2, 5), 01 s5, 07, 99 (s0, T4, T8), plus the first-adopter register row shape.

## 0. Facts that change the plan's assumptions

1. **IEC 62304 Ed. 2 is not published.** IEC project data: ED2 at stage 30.20 (CD ballot initiated 7 Aug 2026) [isme.me/en/project/show/iec:proj:122433; genorma.com/en/standards/iec-62304-ed2]; Johner (8 Jul 2026) expects FDIS not before 2028 [blog.johner-institute.com/.../iec-62304-2nd-edition-all-areas-of-application-and-changes]. Vendor pages claiming "published August 2026" appear to confuse the CD date. Confidence: V stage, S timeline. Consequence: pin Ed. 1.1 (2006 + A1:2015); Ed. 2 drafts discuss "rigor levels" and "health software" scope, so a pack migration is likely.
2. **IEC 62304 A1 class is not "severity alone".** Class A: software cannot contribute to a hazardous situation, or risk is acceptable after controls *external to the software system*; B: unacceptable risk, non-serious injury; C: death or serious injury. Probability of software failure is assumed 100% [LDRA white paper p.5; CASRAI guide; Johner]. Confidence: S (standard paywalled; three consistent secondary sources).
3. **FDA premarket software guidance (14 Jun 2023)** [fda.gov/media/153781/download, V]: Enhanced Documentation when a failure "could present a hazardous situation with a probable risk of death or serious injury", assessed *before* risk controls (s.V). s.VI.C risk file: plan (acceptability criteria, overall-residual-risk method, benefit weighing); assessment table (hazard, hazardous situation, severity, evaluation, controls ranked design > protective > information, verification of implementation *and* effectiveness, new hazards from controls, residual risk, benefit-risk); report (assessed by "appropriate personnel", post-production methods). Footnote 45: software failure probability is hard to estimate; setting it to 1 is appropriate. **Zero** mentions of structural coverage or MC/DC.
4. **FDA General Principles of Software Validation s.5.2.5** [fda.gov/media/73141/download, V]: structural coverage "should be commensurate with the level of risk"; branch coverage is "a minimum level for most software products"; condition and multi-condition coverage are listed; MC/DC is not named.
5. **QMSR** (21 CFR 820) effective 2 Feb 2026; incorporates ISO 13485:2016 (820.10(a)) [eCFR API, V].
6. **FDA CSA guidance** reissued 3 Feb 2026 as "...Production and Quality *Management System* Software" [fda.gov/media/188844/download, V]: scoped to production/QMS software, explicitly **not** device software functions; accepts risk-based, automated, vendor-supplied evidence and digital records.
7. **FDA cybersecurity premarket guidance** reissued 3 Feb 2026 (supersedes 27 Jun 2025) [fda.gov/media/119933/download, V]: security risk management report "such as that described in AAMI TIR57 and ANSI/AAMI SW96"; traceability across threat model, cyber risk assessment, SBOM, testing; 524B(b)(1) postmarket plan, 524B(b)(3) SBOM; framed on exploitability, not safety-style probability.

## 1. What a healthcare team can feed from riskrated, and what it cannot

| riskrated artifact | Regulatory artifact it can feed | Gap (what is NOT covered) |
|---|---|---|
| Register rows (impact, likelihood, rationale, rater, mitigations, status) | Risk assessment table in the risk management file (ISO 14971:2019 cl. 5-7; FDA VI.C(2)) | No hazard -> hazardous situation -> harm chain; no control type or priority; no "new hazards from controls"; no acceptance criteria source (the risk management *plan*, cl. 4.4) |
| `covering_tests` and traceability matrix | Hazard -> SRS -> SDS -> UT/INT/SYS traceability (FDA VI.C(2) example; 62304 5.1.1(c) [S]) | Test level (unit/integration/system) and "implementation verified" vs "effectiveness verified" are not distinct; SRS/SDS are not riskrated objects |
| Requirements layer (5.5) | Forward/backward trace to the SRS | Carries id and text only; not an SRS (intended use, ranges, limits, interfaces, safety requirements) |
| MC/DC gap analysis, traced vectors | Supplemental unit/integration verification evidence (62304 5.5/5.6 [S]; FDA Enhanced level wants unit and integration protocols and reports) | Neither source requires MC/DC (0.3, 0.4); not a signed protocol with expected results |
| Control baseline and change records (R15) | Change control and validated-state record for the *tool* (CSA record, ISO 13485 4.1.6 [S]) | Not configuration management of the device software (62304 cl. 8) |
| Assurance-case report | Evidence section of a verification report or risk management report input | Cannot be the risk management report: no human acceptance of overall residual risk; no benefit-risk; no post-production methods |
| Gap dispositions, future waivers | Input to "unresolved software anomalies" with risk-based deferral (FDA VI.J [V]) | Not a controlled, signed list |
| Tool SBOM (R22) | Nothing for the consumer | Consumer SOUP list and SBOM are not produced |

Not covered at all: intended use, SRS/SDS/architecture content, development plan, usability (IEC 62366), clinical evaluation, user-needs validation, release record, complaints/CAPA, design reviews, labeling, threat model, the QMS.

## 2. What a healthcare pack must express that the schema cannot

Hooks in 09 s4.3: (1) open `classification` object, (2) N-input `[matrix]`, (3) `clauses[]` and `standards[]`, (4) evidence `period`, (5) profile `independence`/`evidence_period`. These cover multi-input classification. Missing:

| # | Needed | Why (source) | Missing hook |
|---|---|---|---|
| a | Hazard / hazardous situation / harm chain, many-to-many with controls | 14971 cl. 5; FDA VI.C(2) [V] | Typed relations between rows; row kinds |
| b | Manufacturer-defined severity scale and acceptability matrix, set in the risk management plan, version-controlled | FDA: criteria documented before first evaluation [V]; 14971 foreword: method and criteria for overall residual risk defined in the plan [V] | Pack must *import* the scale from the plan (hashed in baseline), not ship it as "the standard's" |
| c | Software safety class as a decision with an "external control" step, per software item, with segregation | 62304 A1 [S] | Per-item class, `external_controls[]` field |
| d | Residual-risk acceptance as a signed human act: named role, person, date, meaning, criteria version, evidence hash; overall residual risk at register level | 14971 cl. 7.3, 8, 9 [V TOC]; 21 CFR 11.50 (printed name, date/time, meaning), 11.70 (signature-record linking) [V] | `acceptance` object distinct from status `accepted-risk` |
| e | Benefit-risk reference when residual risk is not acceptable | 14971 7.4 [V TOC]; FDA "Benefit-Risk" [V] | `benefit_risk_ref` |
| f | Post-market feedback: complaints, vulnerabilities, field data re-opening rows | 14971 cl. 10.1-10.4 [V TOC]; EU MDR Arts 83-86 [V titles]; 524B(b)(1) [V] | Row `source` and `reopened_by` events; period evidence (hook 4) fits |
| g | SOUP list: title, manufacturer, unique version designator, functional/performance requirements relied on, environment, published-anomaly evaluation with sources and date | 62304 8.1.2, 5.3.3, 5.3.4, 7.1.3 [S]; FDA OTS and SBOM [V] | First-class `soup[]` object; lockfile is only the identification limb |
| h | Per-change impact assessment (documented regression analysis) | FDA basic testing level [V]; 62304 6.2, 7.4 [V TOC titles] | `change` object linking changed files to rows, assessor, decision |
| i | Record retention minima | HIPAA 164.316(b)(2): six years [V fragment]; 13485 4.2.5 and MDR Art. 10(8) 10/15 years [U] | Pack `retention_min`; baseline-compared |
| j | Test level and purpose on evidence | FDA UT/INT/SYS, implementation vs effectiveness [V] | `evidence.level`, `evidence.purpose` |
| k | Safety vs security risk domain with cross-links and exploitability-based security scoring | FDA cyber guidance; TIR57/SW96 [V/S] | `risk_domain`, `linked_rows[]` |
| l | Authority level of each clause: law, nonbinding guidance, voluntary standard | FDA guidance says "should"; 21 CFR says "must" | `clauses[].authority`, `edition`, `retrieved_on` |

## 3. Plan stance versus healthcare practice

- **Fits.** "Evidence against <pack>, never compliant": conformity is the manufacturer's own declaration (FDA accepts clause-level Declarations of Conformity to 62304 [V, VI.G]). Human-owned dispositions, no AI in the gate path, hash-recorded baselines and write-once attestation match Part 11's trust model (11.10(a) validation, 11.10(k) change control [V]).
- **Tool validation framing differs.** Plan 07 speaks of "qualification credit" (an avionics notion). In healthcare the frame is risk-based assurance of QMS software (ISO 13485 4.1.6 [S], FDA CSA [V]). The 07 bundle (s5.2) maps well to the CSA record: intended use, risk-based analysis, assurance activities and results, review and approval [V]. CSA excludes device software, so whether a CI gate is "QMS software" is the manufacturer's call. Add a CSA-shaped intended-use statement; keep the non-claim.
- **Independence.** Rule 10 bars an AI as independent party for CRITICAL rows only. Residual-risk acceptance needs "appropriate personnel" (FDA RMR [V]; 14971 cl. 4.3 [V TOC]) for **every** acceptance.
- **AI as residual-risk assessor.** It may draft, never own acceptance. Its draft is a record: log model, version, prompt hash, inputs, adopting human.
- **Impact-led scoring (R18)** agrees with 62304 (probability assumed 1) and FDA fn 45, but "likelihood may raise the tier" has no 62304 counterpart; it only means something in 14971 acceptability.

## 4. Red-team findings (healthcare perspective)

| # | Sev | Finding | Why | Plan change |
|---|---|---|---|---|
| H1 | CRITICAL | I1-I4 harm scale with "safety where relevant" (01 s5.3, 99 T4) | In healthcare the primary harm is to a person; 14971 severity is a manufacturer-defined scale in the plan; financial/legal harms do not substitute. A pack that lets a rater pick `impact_class` can under-classify patient harm | Healthcare pack makes `harm_severity` mandatory and derived from the plan's scale (hash in baseline); mapping I-class <-> severity is a reviewed table, never rater-chosen; privacy/security harm flows through domain `security` (H11) |
| H2 | HIGH | 09 s4.1 says "severity alone -> software safety class" | Misstates 62304 A1 (three-step with external controls, per software item) [S]; Ed. 2 may rename to rigor levels. Three other schemes are separate inputs: MDR Rule 11 (IIa default; IIb for serious deterioration/surgery or vital-parameter monitoring; III for death/irreversible deterioration [V]), IMDRF SaMD I-IV, FDA Documentation Level | Replace example with a 3-step decision table; pin `edition: 1.1`; add per-item class, `external_controls[]`; separate `regulatory_class` inputs that never feed each other silently |
| H3 | HIGH | Residual-risk acceptance has no object; `accepted-risk` plus Phase 3 waivers is a bypass mechanism, not a signed acceptance | 14971 cl. 7.3/8/9; 11.50/11.70 | Add `acceptance` object (hook d). riskrated reports only "a signed acceptance exists and is newer than evidence hash"; never computes "acceptable". Unsigned until Phase 3 stays labeled |
| H4 | HIGH | MC/DC at HR for healthcare Class C would invent a requirement; omitting structural coverage ignores GPSV 5.2.5 | FDA guidance and GPSV do not name MC/DC; coverage is "commensurate with risk"; Johner reports no reviewed manufacturer meeting 100% branch coverage (S) | Structural-coverage cell = R with criterion declared in the verification plan; MC/DC only as scoped gap analysis ("designed vectors on N decisions" kept); uncovered code needs dispositions (already in 99 T5) |
| H5 | HIGH | Regulator acceptance of generated reports | FDA reviews submission documents: Basic = test summary, regression analysis, system test protocol and report; Enhanced adds unit/integration protocols and reports with requirement-derived expected results [V]. A derived assurance case is none of these | Header lists the controlled records it points to and what it does not replace; add `record` metadata (id, version, approver, signature meaning, retention); never emit a Declaration of Conformity |
| H6 | HIGH | PHI and data egress in LLM triage (06) and agent-assisted report (4.6) | Source, fixtures, logs, tickets, test output may carry ePHI; HIPAA requires risk analysis and management (164.308(a)(1)(ii)(A),(B) [V]); sending ePHI to a vendor normally needs a business associate agreement (164.502(e), 164.504(e) [U]) | Agent assistance off by default in healthcare packs; if on, redacted view only, synthetic-PHI canary egress test (mirrors the 07 planted-secret test), O7 egress assessment mandatory, no run-evidence block sent |
| H7 | HIGH | Clause paraphrase accuracy and authority level | Our own research hit it: vendor pages say 62304 Ed. 2 is published; IEC says CD stage. FDA guidance is nonbinding ("should"), 21 CFR binding, standards voluntary | Per clause: `authority`, `edition`, `retrieved_on`, `verified_against_licensed_text_by`; two reviewers incl. a practitioner; packs pin guidance dates; copyright rule stays |
| H8 | MEDIUM | One "healthcare pack" conflates regimes; 7-T6 "strictest rule per field" | Device (FDA/MDR), health IT not a device (HIPAA), QMS software (CSA), records (Part 11) differ in kind; "strictest" is meaningless for classification, and for retention it means longest | Separate packs (14971, 62304, FDA premarket software, 524B, HIPAA, Part 11); per-field merge operator (max, min, union, require-all) |
| H9 | MEDIUM | No consumer SOUP object | Lockfile covers identification only [S] | Hook g; SBOM import as seed, human-owned requirement/environment/anomaly fields, stale-date gate |
| H10 | MEDIUM | Change impact: gate-setting diffs (5.6) are not product-change analysis | FDA wants a documented regression analysis [V] | Hook h; riskrated lists candidate impacted rows/tests (deterministic), a human documents the decision |
| H11 | MEDIUM | Safety and security share one likelihood x impact row | FDA/TIR57/SW96: separate processes with defined interface, exploitability-based [V/S] | Hook k |
| H12 | MEDIUM | No post-market inflow | 14971 cl. 10; 524B(b)(1); MDR Arts 83-86 | Hook f; KRI for complaints/vulnerabilities without a linked row |
| H13 | LOW | Vocabulary: "qualified tool" and legally loaded words | CSA is the US frame; "conformity", "validated", "approved", "compliant" carry legal weight | Add CSA-shaped intended-use and record to the 07 bundle; banned-word lint on healthcare report templates |

## 5. Recommended pilot

**Repo shape.** A Python backend for a health-IT or low-class SaMD-adjacent service, with a hand-maintained 14971 risk file and traceability spreadsheet already in use, and compound authorization/consent decisions (e.g., role- and consent-gated access to ePHI, which MC/DC suits and HIPAA 164.312(a)(1) touches). Not Class C, no implantable or therapy-delivery logic, no real PHI in the repo. Run by a team that did not write riskrated.

**Measure.**
- Agreement of rows and trace links with the existing risk file (gaps found, false positives).
- Fields forced into free text for lack of a hook (hooks a-l).
- Two-rater severity agreement on the team's own scale.
- Time to produce a verification summary versus manual; reviewer time to check it.
- SOUP list versus SBOM: share of fields a human had to author.
- Egress canary leaks (target zero); report determinism; CI time versus the 09 budget.
- Clauses a practitioner reclassifies = paraphrase error rate.

**Real practitioner review required before any external claim:** severity scale and classification logic (H1, H2); every paraphrase and authority level (H7); residual-risk acceptance workflow, signature meaning, Part 11 applicability (H3); report as a controlled record, retention (H5); tool-assurance approach (CSA, ISO 13485 4.1.6); PHI/BAA position for any model vendor (H6); the non-claim wording; FDA vs EU pathway.

## 6. Sources (accessed 2026-10-21) and confidence

| Claim | Source | Conf. |
|---|---|---|
| FDA premarket software contents, documentation levels, risk file, fn 45, no MC/DC | https://www.fda.gov/media/153781/download | V |
| Structural coverage "commensurate with risk", branch minimum | https://www.fda.gov/media/73141/download (s.5.2.5) | V |
| Cyber guidance (3 Feb 2026), 524B, TIR57/SW96, SBOM | https://www.fda.gov/media/119933/download | V |
| CSA scope, record contents | https://www.fda.gov/media/188844/download | V |
| QMSR 820.10, 820.35 | https://www.ecfr.gov/current/title-21/section-820.10 (via eCFR API) | V |
| Part 11: 11.10, 11.50, 11.70; HIPAA 164.308, 164.312, 164.316 | eCFR API, titles 21 and 45 | V |
| ISO 14971:2019 clause structure, plan-defined overall-residual-risk method | https://cdn.standards.iteh.ai/samples/72704/b20cf182e6bb4c76acca2f3cee80ad70/ISO-14971-2019.pdf (redline preview, TOC and foreword) | V for structure; clause content S |
| 62304 A1 classes, class tables, 5.1.1 traceability | https://ldra.com/wp-content/uploads/2023/08/LDRA_and_IEC_62304-Amendment_1-2015_Compliance_White_Paper_v2.pdf | S |
| 62304 SOUP clauses 8.1.2, 5.3.3, 5.3.4, 7.1.3; FDA recognition 13-79 | https://casrai.org/guides/iec-62304 | S |
| 62304 unit acceptance, no named coverage criterion; 100% branch not met in practice | https://blog.johner-institute.com/iec-62304-medical-software/unit-testing-iec-62304 | S |
| 62304 Ed. 2 status | https://isme.me/en/project/show/iec:proj:122433 ; https://genorma.com/en/standards/iec-62304-ed2 ; https://blog.johner-institute.com/iec-62304-medical-software/iec-62304-2nd-edition-all-areas-of-application-and-changes | V stage, S timeline |
| MDR Annex I 17.2; Rule 11 text; MDCG 2019-11 Rev.1 (Jun 2025) | https://www.medical-device-regulation.eu/2019/07/23/annex-i-general-safety-and-performance-requirements ; https://health.ec.europa.eu/document/download/b45335c5-1679-4c71-a91c-fc7a4d37f12b_en?filename=mdcg_2019_11_en.pdf | V |
| IMDRF SaMD categories I-IV | https://www.imdrf.org/sites/default/files/docs/imdrf/final/technical/imdrf-tech-140918-samd-framework-risk-categorization-141013.pdf | framing V; table U |
| IEC 82304-1:2016; AAMI SW96:2023; HIPAA Security NPRM (final status unconfirmed) | webstore.iec.ch/en/publication/26120 ; webstore.ansi.org/standards/aami/ANSIAAMISW962023 ; hhs.gov/hipaa/for-professionals/security/hipaa-security-rule-nprm/ | S (scope only) |
| MDR Art. 10(8) retention, ISO 13485 4.2.5/4.1.6/7.3.5 wording, BAA clauses 164.502(e)/164.504(e), 14971 4.3 content | memory | U |

Not examined: EU AI Act interplay, FDA AI-enabled device guidance, IEC 62366.
