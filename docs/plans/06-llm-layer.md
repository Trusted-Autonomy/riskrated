---
type: plan
title: Phase 6 - LLM layer
description: Opt-in model-assisted triage of discovery candidates and model-drafted rule packs, kept entirely outside the CI gate path, behind an entry gate, and reviewed by humans before anything becomes enforceable.
tags: [assurance, llm, triage, rule-packs, phase-6]
timestamp: 2026-10-11
---

# Phase 6: LLM layer

## 1. Goal and why now

Deterministic packs (phase 5) find where to look but write poor explanations and cannot cover a new focus area quickly. A model can draft the narrative of a candidate and propose a first version of a pack for a new area (the agent-execution pack is the pattern). Two rules are absolute: **a model never decides a gate**, and **a model never dismisses a candidate**. Its output is a proposal that becomes enforceable only after a human commits it as plain YAML or an accepted register row.

Note that "never in the gate path" is not the whole risk. The layer influences error detection upstream: a wrong "likely false positive" suggestion can suppress a hazard, suggested scores can anchor the reviewer, and a weak drafted pack can silently reduce future detection. The controls below address those paths, not only the import boundary.

**This phase is deferrable.** It is the least necessary for year-one risk. It starts only when the entry gate (section 3) is complete **and** Phase 5 has run on real pull requests for an agreed period (proposed: at least 8 weeks) with a recorded noise measurement (candidates per PR, share dispositioned as noise), showing there is a real triage burden or pack gap to address. Without that evidence, Phase 6 does not start.

## 2. Scope and non-goals

In scope: the entry gate, candidate triage, pack authoring, prompt and response logging, egress and injection controls, cost controls, evaluation of the model's usefulness against held-out human work.

Not in scope: any model call in `check`, `scan --check`, `mcdc check`, `report` or any other CI-gating command (enforced by a test); model-written waivers or risk acceptances (never); model dismissal of candidates (never); fine-tuning.

## 3. Design

**Entry gate (completed before any build).** The phase does not begin until each item exists as a reviewed record:

1. **Model inventory entry and tier**: provider, model ID, owner, tier under the project's own model-risk policy (confirm against that policy; assume the layer is in scope because it shapes the risk scale and detection coverage).
2. **Intended-use statement and limitations**: what the layer may be used for, what it may not, known failure modes.
3. **Validation plan with acceptance thresholds fixed before any measurement**: agreement with human triage, quote-hallucination rate, and pack-precision/recall minimums. Thresholds are written and committed first so results cannot move them.
4. **Revalidation rule**: revalidate on any model ID change and on any prompt or schema change; periodic revalidation on a stated cadence.
5. **Override logging design**: every reviewer accept, edit or reject is logged.
6. **Vendor and data-egress assessment**: retention, training use, sub-processors, region, exit terms, completed for the chosen provider before any build against it.
7. **Data-classification check** per project: which repos and paths may leave the machine at all (customer IP, NDA, export constraints).

**Hard boundary.** LLM code lives in a separate optional extra (`riskrated[llm]`). Gate commands cannot import it. A test imports the gate CLI with network and the LLM extra blocked and asserts success. CI for consumers needs no API key.

**Triage** (`rr llm triage`): for each candidate, the model receives the code span, the fired signals, the pack rationale and the hazard statement, and returns schema-validated JSON: draft description, impact rationale, a *non-binding* note on possible false positive with a quote from the code, and missing-test suggestions. Rules that protect human judgment:

- **Scores are hidden until the human scores.** The model's suggested likelihood and impact are stored but not shown to the reviewer until the reviewer has entered their own values; both are then recorded side by side (or, by project option, the model does not suggest scores at all). This limits anchoring.
- **No candidate is dismissed on a model verdict alone.** A "likely false positive" note never changes a candidate's status; only a human disposition does.
- **Random audit of model-rejected candidates.** A random sample of candidates the model flagged as likely false positives is reviewed by a human regardless of the model's view; the **miss rate** (model said noise, human said real) is recorded and published, with a threshold from the entry gate that suspends triage if exceeded.

**Pack authoring** (`rr llm author-pack --area <name> --brief <file>`): inputs are a focus-area brief, optional standards excerpts and example repos. The model drafts a rule pack. **Fixtures are human-written or independently sourced**, not drafted by the same model that drafted the rules; a model may suggest additional cases, which a human reviews before they count. The draft is then tested against a **held-out, human-built corpus** the model never saw, and the deterministic pipeline checks: schema validity, hazard statement on every rule, regex and query safety under time limits, references present, fixture minimums, and measured precision and recall against the entry-gate thresholds. A pack failing the checks is returned to the model for at most K rounds, then to a human. A passing draft becomes a PR containing plain YAML only, with the model-authored portions labeled, the fixture diff shown, and the measured numbers in the PR body. CODEOWNERS review is required, and the merged pack is pinned by version and content hash in the control baseline, so a later model change cannot alter behavior. Every new model-drafted pack is compared with any hand-written pack for the same area.

**Untrusted-input handling.** Scanned code, standards text, briefs and fixtures are data, not instructions. This includes **poisoned fixtures and reference URLs inside a brief**: a fixture or brief may try to steer the model (or a later reader) into weakening a rule. The model is given no tools, no file or network access, and a fixed output schema. Outputs are validated, never executed, and never read by any gate. Briefs and fixtures are reviewed as untrusted input; URLs in a brief are not fetched. Spans are length-capped before they leave the machine.

**Data egress.** Code spans are sent to an external API unless an in-tenant endpoint is used.
- `llm.allow_paths` is part of the **control baseline**; widening it is a loosening change needing a change record, owned by the data owner of the repo.
- A **path denylist** (keys, env files, certificates, `.git`, files matching secret patterns) **overrides** `allow_paths`; nothing on it can be sent.
- A secrets scrubber runs first, a dry-run mode prints exactly what would be sent, and both are necessary but not sufficient (regex scrubbing misses client data and proprietary logic, so the data-classification check and allow-list carry the weight).
- A **private or in-tenant endpoint** is supported as a provider option, and is required where the data-classification check says spans may not reach a public API.
- Default is deny: nothing is sent until the project opts in.

**Audit trail.** Every call logs model ID, prompt hash, input content hashes, the response and the reviewer decision in `.riskrated/llm-log/`. The directory is **gitignored by default** because it holds sent code and responses; retention (default 90 days unless the project sets otherwise) and access rules are set in config and stated in the docs. A model identifier and version are recorded in anything a model contributed to, so provenance of a draft is always visible.

**Cost and determinism.** Responses cached by input hash; per-run token budget and a hard cap; temperature fixed low; results are advisory so run-to-run variance is tolerated, and the cache makes a repeated review stable.

**Evaluation.** A held-out set of human-labeled candidates (from phase 5, labeled by someone other than the prompt author) measures triage quality against the entry-gate thresholds: agreement with humans, miss rate from the audit sample, and the hallucinated-quote rate (checked mechanically). Pack authoring is evaluated by the deterministic pipeline against a human-built corpus, never by model self-assessment.

## 4. Interfaces produced

CLI: `rr llm triage|author-pack|eval|log`, `rr llm --dry-run`, `rr llm audit-sample`.
Config: `[llm] provider, model, endpoint, allow_paths, deny_paths, budget_tokens, max_rounds, log_retention_days, show_model_scores`, secrets in the environment only. `allow_paths`, `deny_paths`, `model` and `provider` are covered by the control baseline.
Files: `triage.json`, `packs/<area>.yaml`, `packs/<area>.fixtures/` (human-written), `.riskrated/llm-log/` (gitignored by default), `llm/entry-gate/` (the seven records).

## 5. Work breakdown

| Task | Description | Acceptance check |
|---|---|---|
| T0 | Entry gate records (section 3 items 1 to 7), thresholds committed before any measurement | All seven records reviewed; Phase 5 noise measurement attached |
| T1 | Provider interface and Claude implementation, model ID from config, in-tenant endpoint option | Swappable provider test |
| T2 | Boundary enforcement: gate commands import nothing from the LLM extra | Test with the extra uninstalled and network blocked |
| T3 | Egress control: baseline-covered allow-list, denylist override, scrubber, dry-run, data-classification check | Planted secret and a denylisted file never appear in the dry-run payload |
| T4 | Triage prompt, output schema and validator, quote verification (quote must exist in the span) | Fabricated quote rejected |
| T5 | Human-first scoring flow, side-by-side recording, no status change from a model note, accept flow | Nothing lands as `accepted` or `rejected` without a human action; model scores hidden until human scores |
| T6 | Random audit sample of model-flagged candidates and miss-rate recording with suspend threshold | Miss rate computed and published; threshold breach suspends triage |
| T7 | Pack authoring pipeline: draft, validate against held-out human corpus, measure, retry loop | A new area pack produced end to end with human-written fixtures |
| T8 | Pack safety checks: regex and query time limits, schema, hazard statements, fixture minimums | Catastrophic-pattern pack rejected |
| T9 | Prompt-injection and poisoned-fixture hardening with a test corpus (code, briefs, fixtures and URLs that try to instruct the model) | Injected instruction never changes output schema, verdict logic or a pack's rule set unnoticed |
| T10 | Logging (gitignored default, retention, access), caching, budgets, override logging | Re-run costs zero tokens; budget cap enforced; log not committed by default |
| T11 | Evaluation harness and report against entry-gate thresholds, with revalidation trigger on model or prompt change | Published numbers with sample sizes; no claim without a measurement |
| T12 | Use it for real: author one new pack and compare to the hand-written one | Written comparison |
| T13 | Docs, including the "why a model never gates or dismisses" rationale | Reviewer sign-off |

## 6. Verification of this phase

Library risk rows seeded:

| ID | Risk | Score |
|---|---|---|
| LIB-50 | A model output reaches a gate, a waiver or a candidate disposition | 25 |
| LIB-51 | Source code or secrets leave the machine without consent (allow-list widened, scrubber miss, log committed) | 20 |
| LIB-52 | Prompt injection or a poisoned fixture or brief changes triage or pack output | 20 |
| LIB-53 | A model-drafted pack or a model "likely false positive" note silently reduces detection (plausible-looking but missing cases, or a real hazard dismissed) | 20 |

LIB-53 was scored 16 in the first draft and is raised to 20 because it is the main way detection coverage can erode quietly. It is addressed by human-written fixtures, the held-out human corpus, hidden-until-human-scored scores, the ban on model dismissal, the random audit sample with a published miss rate, mandatory human review, and comparison with any hand-written pack for the same area.

## 7. Exit criteria

1. The entry gate records exist and thresholds were committed before measurement.
2. The boundary test (T2) is in CI and passes.
3. Egress control proven by the planted-secret, denylist and dry-run tests; `allow_paths` widening proven to need a baseline change record.
4. One model-drafted pack merged through human review with human-written fixtures, recorded precision and recall on a held-out human corpus, and a comparison with a hand-written pack.
5. Triage quality numbers published with sample size, including the audit-sample miss rate and hallucinated-quote rate, against the thresholds.
6. LIB-50 to LIB-53 have both evidence layers.

## 8. Risks and open questions

| # | Risk | Mitigation |
|---|---|---|
| a | Provider terms and data policy for private client code (O7) | Entry gate vendor assessment before any build; egress control; explicit opt-in per project; in-tenant endpoint option |
| b | Model drift changes quality over time | Pinned model ID in config, revalidation on change, cache, periodic re-evaluation, packs pinned by hash in the baseline |
| c | Reviewers rubber-stamp model drafts | Hidden scores, PR bodies show measured numbers and the fixture diff, audit-sample miss rate, review checklist in docs |
| d | Cost | Budgets, caching, `--since` |
| e | No second human to label the held-out corpus (O8) | Phase 6 does not start without one; the entry gate records who labels |
| f | Phase 5 never produces enough triage burden to justify this phase | The start condition: without recorded noise evidence, the phase stays deferred |

## 9. Size and ordering

Size M (rough estimate 4-6 agent-assisted person-weeks after the entry gate, low confidence; stop and re-plan if actuals pass 1.5x the high end). Deferrable. Order: T0 first, then T1 to T3, then T4 to T6 (triage) and T7 to T9 (authoring) in parallel, then T10 to T13.
