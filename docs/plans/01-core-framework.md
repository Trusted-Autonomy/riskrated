---
type: plan
title: Phase 1 - Core framework (1a extraction, 1b controls and scoring)
description: Extract the risk register, gates and report generator from the first adopter's service's `vv/` directory into a project-agnostic package (1a, parity only), then add the scoring model, requirements layer, control baseline and assurance-case report (1b).
tags: [assurance, risk-register, gates, report, baseline, scoring, phase-1]
timestamp: 2026-10-11
---

# Phase 1: Core framework

Revised after the red team (see `99-red-team-review.md`, themes T1, T3, T4, T5, T8, T10). Phase 1 is split in two so that "parity with the old code" means something: **1a changes nothing about behavior**, **1b changes behavior on purpose**.

## 1. Goal and why now

Make the existing V&V machinery usable by any repo through a config file, with no first-adopter assumptions (1a). Then add the controls the review found missing before anything is built on top: a calibrated scoring model, a requirements layer, a control baseline that stops the gate's own settings being quietly loosened, and a report that is an assurance case rather than an evidence listing (1b). Everything later (decision engine, waivers, discovery) attaches to the register schema, config and baseline defined here, so this phase goes first and freezes them at milestone 1.2.

## 2. Scope and non-goals

In scope: register schema, config, evidence resolvers, coverage gate, traceability gate, traceability matrix generator, schema gate, baseline gate, report generator, CLI, independent oracle corpus, migration of the first adopter's service.

Not in scope: its preflight and reconcile scripts (first-adopter specific, they stay there), MC/DC (phases 2 and 4), signatures and waivers (phase 3; 1b ships the baseline unsigned and labeled so), discovery (phase 5).

## 3. Inputs (existing code)

| Source | What it gives | Known limitation to fix |
|---|---|---|
| the coverage gate script | Gate: score >= 12 needs `pytest:` and `functional:` evidence | Prefixes and threshold hard-coded; checks presence only (1b adds "passed in this run") |
| the traceability gate script | Dead citations, unscoped test files | Shells out to `python -m pytest` with a hard-coded `server/` root; imports its functional test runner directly |
| the traceability matrix generator (250 lines) | Traceability matrix document | In no earlier plan; ported in 1a as a report plugin |
| the register loader | Load register, band logic | Hard-coded default path |
| the compliance report generator (493 lines) | Report that re-runs pytest and gates | Hard-coded commands, paths, slugs; evidence listing, not an argument |
| the risk register file | 34 rows, 8 domains | `score` stored by hand; nothing checks `likelihood * impact == score`; no rater, date or rationale |
| the V&V methodology document | The method in prose | Becomes the library's first doc |

About 1,450 lines in `vv/`, of which its preflight and reconcile scripts stay behind.

## 4. Phase 1a: pure extraction (behavior-neutral)

### 4.1 Goal

Same inputs, same outputs, no first-adopter paths in the library.

### 4.2 Interfaces produced

**Config** `riskrated.toml` (schema_version 1; 1a subset):

```toml
schema_version = 1
[register]
path = "vv/risk_register.yaml"
format = "legacy-v0"          # adapter reads covering_tests: ["pytest:...", "functional:..."]
[gate]
min_score = 12                # legacy coverage threshold, same default as today
[[layers]]
name = "verification"
prefix = "pytest:"
kind = "pytest"
root = "server"
[[layers]]
name = "validation"
prefix = "functional:"
kind = "manifest"             # scenario names from a command, no module import
command = ["python", "-m", "scenarios.runner", "--list"]
```

**Evidence resolver plugin interface:** `resolve(ref) -> Resolved | Dead(reason)`, `layer_kind`, `run(refs) -> RunResult`. Built in: `pytest`, `manifest`.

**CLI (1a):** `rr check coverage|trace`, `rr matrix`, `rr report --report-version X.Y.Z [--domains ..]`.

**Exit codes:** 0 pass, 1 gate failure, 2 configuration or schema error (distinct, so CI can tell "red" from "broken"), 3 a required dependency was unavailable (revocation host, host API, time source; introduced with phase 3, reserved here so the contract never changes meaning).

### 4.3 Work breakdown (1a)

| Task | Description | Acceptance check |
|---|---|---|
| 1a-T1 | Repo skeleton: src layout, `pyproject.toml`, hashed lockfile, CI, ruff, mypy strict | CI green on empty package |
| 1a-T2 | Legacy register loader (`legacy-v0` adapter) with line-numbered errors | The first adopter's service register loads; invalid fixtures fail with specific messages |
| 1a-T3 | Config loader (1a subset); unknown keys rejected | Config error returns exit 2 |
| 1a-T4 | `pytest` resolver (collection via `pytest --collect-only`) and `manifest` resolver (names from command output, no module import) | Dead citation detected for a renamed test; no import of the scenario runner module |
| 1a-T5 | Coverage gate, behavior identical to the old coverage gate script | Identical problem list on the pinned commit |
| 1a-T6 | Traceability gate, identical to `check_traceability.py` | Identical dead-citation and unscoped lists |
| 1a-T7 | Port `generate_traceability_matrix.py` as a report plugin | Output identical on the pinned commit |
| 1a-T8 | Report generator port: templates are data in a sandbox, commands from config; records SHA, tool version, config and register hashes | Report numbers match the old generator at the pinned commit |
| 1a-T9 | **Independent oracle:** frozen mutation corpus of deliberately broken registers, evidence sets and run records, plus a standalone checker script (about 100 lines, outside the package, never refactored with it, different author where possible) | Every gate goes red on every corpus case; the checker agrees with the package on all cases |
| 1a-T10 | Fail-closed run-record rule: in CI, a missing run record is a failure; local use only with an explicit `--allow-missing-run` flag that is rejected when CI is detected | Test with and without the flag |
| 1a-T11 | Migrate the first adopter's service: add `riskrated.toml`, delete the duplicated `vv/` modules, keep its preflight and reconcile scripts | Parity test below |

### 4.4 Verification of 1a

**Parity test (headline check):** at one pinned first-adopter commit, run the old `vv/` scripts and the new library. Compare the **exit code and the full problem list**, byte for byte, for coverage, traceability, matrix and report numbers. Any difference is a bug, not an "intentional change"; intentional changes belong to 1b. The parity test also runs both implementations against the deliberately broken fixtures of 1a-T9, so a bug the old code also had is not masked.

### 4.5 Exit criteria (1a)

1. Parity test passes at the pinned commit with zero differences in exit code and problem lists.
2. Oracle corpus: every gate goes red on every corpus case, and the standalone checker agrees.
3. The first adopter's service runs `rr check coverage|trace` in CI from `riskrated.toml`.
4. Missing run record fails in CI.

## 5. Phase 1b: scoring, requirements, baseline, report v2 (behavior-changing, on purpose)

### 5.1 Goal

Close the gaps the red team found in the register's own governance, and freeze the schema.

### 5.2 Interfaces produced

**Register schema v1** (JSON Schema, shipped with the package):

- Identity and context: `id`, `domain`, `title`, `description`, `architecture`, `implementation[]`.
- Scoring (see 5.3): `impact_class`, `likelihood`, `detectability` (optional), `controllability` (optional, pack-defined), `rater`, `rated_on`, `rationale`, derived `tier` and `band` (derived, validated, never trusted from the file).
- `mitigations[]` (dated), `evidence[]` (typed refs `{kind, ref, layer}`), `status` (`covered | partial | unmitigated | time-bomb | proposed | accepted-risk`).
- `requirements[]` (optional, see 5.5): IDs plus requirement-to-test and requirement-to-decision links.
- Reserved, empty until later phases: `decisions[]` (phase 2), `waivers[]` and `acceptances[]` (phase 3).

**Config additions:** `scoring = "legacy-product" | "impact-led-v2"`, `[matrix]`, `[profile.*]` (method tables), `[baseline]`, `[mode] stage = "report-only" | "enforce"`, `[ci] time_budget_minutes`, `[plugins] allow = [{name, sha256}]`, `[ratchet]`.

**CLI additions:** `rr init`, `rr check schema|baseline|profile`, `rr baseline update|diff`, `rr register render`, `rr ratchet init`.

### 5.3 Scoring model

`legacy-product` (likelihood x impact thresholds, the 1a behavior) remains available so the first adopter's service keeps working until calibration finishes. `impact-led-v2` is opt-in:

- **`impact_class`** (anchored by harm type: financial, security or confidentiality, data integrity, availability, legal or compliance, safety where relevant; I1 to I4 with a worked example per harm type per level) sets the **minimum rigor tier**.
- **`likelihood`** (L1 to L5, anchored by exposure and by failure or attack feasibility) and optional **`detectability`** (D1 to D3) may **raise** the tier by at most one level and can **never lower** it below the impact tier. Lowering a likelihood therefore cannot silently lower required evidence.
- **`controllability`** is optional and defined by packs (relevant to agent-execution, where a human approval gate is the control); excluded from the core model and the exclusion reason is recorded in the rubric document.
- Each row records `rater`, `rated_on`, `rationale`. Bands derive from a documented **lookup matrix** in config (impact class x likelihood to band), not thresholds on a product.
- Rubric document with anchored examples; a named scale owner.

### 5.4 Profile as a method table

A profile maps tier to methods with a level per cell: **HR** (highly recommended, gated), **R** (recommended, reported), **NA**. Any cell below HR requires a recorded rationale. Methods: requirement-based tests, verification tests, validation scenarios, structural coverage tier (none, statement, decision, MC/DC), mutation check, review independence (self, peer, independent), fault injection or chaos. A tier with no validation layer states why. MC/DC applies only to scoped decisions (phase 2). Shipped profiles: `legacy` (reproduces the 1a gate) and `default-v2`.

### 5.5 Requirements layer

Optional `requirements` entries (`id`, `text`, `rows[]`, `tests[]`, `decisions[]`). Forward and backward trace gate: every linked requirement has at least one passing test; every requirement-linked test resolves. **Mandatory for MC/DC-scoped decisions** (phase 2 checks it) and required by the `default-v2` profile for HIGH and above; optional elsewhere.

### 5.6 Control baseline

`riskrated.baseline.json` records hashes of: config, bands and matrix, scoring model and rubric, profile, plugin allowlist hashes, recall floors (phase 5), MC/DC criterion and scope (phase 2), decision lockfile (phase 2), signer allowlist and trust-root pin identifier (phase 3), enforcement mode, mutation setting, `[mode] stage`. `check baseline` compares the PR head against the baseline **on the protected base branch** (policy is never read from the PR head). Each difference is classified:

- **Tightening** (normal review): higher band threshold coverage, added evidence requirement, raised floor, added rule.
- **Loosening** (needs a change record with approver, reason, date): lowered score or tier, band or matrix change that lowers rigor, row removal, `status` downgrade or flip to `covered`, profile cell lowered, pack or rule removal, lowered floor, weaker criterion or scope, `mutation=off`, mode downgrade, stage moved to report-only, plugin added or hash changed.

Before phase 3 the approval is a protected-branch human review and every report labels it **unsigned**; phase 3 upgrades it to a signature under the trust machinery. Recall floors only ratchet up. Every report opens with the baseline deltas.

### 5.7 Report v2: assurance case

Structure: a top claim per scope, sub-claims per row, an argument linking evidence to each claim, assumptions, out-of-scope declarations, residual risk, active waivers and acceptances (empty until phase 3), and the baseline deltas at the top. Statements about evidence come from re-run commands, never hand-typed.

- **Determinism, defined precisely:** verdicts, ordered findings, claim text and all input hashes are byte-identical across runs on the same commit. The run-evidence block (timings, pytest output, retry counts, seeds) is excluded, and the rule states so. A double-run CI test enforces it.
- **Attestation:** each report carries a digest, git SHA, CI run ID, runner identity and tool version, and is published to write-once storage with a stated retention period. Signed once phase 3 exists; unsigned and labeled before that.
- **`--skip-tests` reports are non-evidential:** marked so in the header and **refused in CI**.
- **KRI section:** bypass and `--allow-*` use, active and expiring waivers and acceptances (zero until phase 3), `proposed` row backlog count and age with a warn then fail threshold, coverage by band, score changes since the last report, baseline loosenings, break-glass events (phase 3), with thresholds, owners and trend across prior reports.
- Report records test seeds, retry and flake counts.

### 5.8 Adoption modes

- **Staged mode:** `[mode] stage = "report-only"` for a stated period, then `enforce`. The stage is recorded in the baseline and printed in every report; moving back to report-only is a loosening.
- **Baseline-and-ratchet:** `rr ratchet init` accepts the current state of a legacy repo and records it; from then on no new findings and no regression are allowed. The accepted state is listed in the report.
- **CI time budget:** PR gate under 10 minutes on the first adopter's service (the numeric budget in config; exceeding it is reported).
- **Plugins and commands:** layer `command` entries, plugins and entry points are code. Plugins are allowlisted by SHA-256 in the baseline. Gate runs use a minimal environment (isolated interpreter flags, cleared `PYTHONPATH`, no `sitecustomize`), run test commands out of process and record their hashes. CI detection does not rely on one environment variable; the gate runs only from a protected workflow loaded from the base branch (see `08-library-threat-model.md`).

### 5.9 Work breakdown (1b)

| Task | Description | Acceptance check |
|---|---|---|
| 1b-T1 | Register schema v1 and loader; migration from `legacy-v0` | Previous-version fixture loads; invalid fixtures each fail specifically |
| 1b-T2 | Derived-value checks: score or tier recomputed, ID uniqueness, ID prefix equals domain, status enum | A hand-edited wrong tier fails |
| 1b-T3 | Scoring rubric document, anchored examples, lookup matrix, tier derivation (`impact-led-v2`) | Raising likelihood can raise but lowering can never lower the tier (property test) |
| 1b-T4 | **Calibration:** re-score the 34 first-adopter rows with two raters, record disagreements and resolution | Disagreement log exists; second rater is a different person (O8) |
| 1b-T5 | Profile method table and gate; `legacy` profile reproduces 1a | 1a parity still passes under `legacy` |
| 1b-T6 | Coverage gate v2: evidence must have **passed in this run's record**; missing record fails in CI | Failing covering test turns the row red |
| 1b-T7 | Requirements layer, forward and backward trace gate | Orphan requirement and orphan test each fail |
| 1b-T8 | Control baseline file, `check baseline` against the base branch, tightening vs loosening classifier | Each loosening kind in 5.6 has a fixture that fails without a change record |
| 1b-T9 | Plugin allowlist by hash; minimal gate environment; out-of-process command execution | Unlisted or modified plugin fails; planted `sitecustomize` is ignored |
| 1b-T10 | Report v2: assurance-case template, attestation, determinism rules, KRI section | Double-run test passes; `--skip-tests` report refused in CI |
| 1b-T11 | Staged mode, baseline-and-ratchet mode | New finding fails after `ratchet init`; stage change is a loosening |
| 1b-T12 | Extend the oracle corpus with scoring, baseline and report cases (tampered scores, loosened profile, stale record, skipped tests) | All gates red on all new cases; standalone checker agrees |
| 1b-T13 | Library's own register v1 under `impact-led-v2` (see section 6), independently re-scored | Library passes its own gates in CI; independent re-score recorded (O8) |
| 1b-T14 | Docs: port the methodology doc; 10-minute adoption guide; rubric | Pilot team that did not write the library adopts it from the guide |
| 1b-T15 | License server migration to schema v1: re-score, `impact-led-v2`, baseline committed | License server CI green; deltas versus `legacy-product` documented |

## 6. Verification of this phase

Library risk rows seeded (scores assigned with the 1b rubric; independent re-score pending, O8):

| ID | Risk | Score | Layer evidence |
|---|---|---|---|
| LIB-01 | Gate reports pass when a covered row has dead, failing or missing evidence (false green) | 25 | Unit tests, oracle corpus, parity test |
| LIB-02 | Wrong score or tier accepted, so a CRITICAL risk escapes the gate | 20 | Derived-value checks, property test, oracle corpus |
| LIB-03 | Config error is indistinguishable from gate failure in CI | 12 | Exit-code tests |
| LIB-04 | Report numbers drift from reality (stale or hand-edited) | 15 | Re-run generation, double-run determinism test |
| LIB-05 | Control baseline (bands, profile, mode, packs, floors, criterion, lockfile) lowered without a controlled change | 25 | `check baseline` fixtures, oracle corpus |
| LIB-06 | A fail-open, skipped-tests or stale report is accepted as evidence | 20 | CI refusal tests, missing-record tests |
| LIB-08 | Config command, plugin or entry point runs attacker code inside the gate | 20 | Allowlist tests, minimal-environment tests |
| LIB-09 | Scoring model miscalibrated, so rigor is under-assigned | 16 | Two-rater calibration log, tier property test |

Each row needs a verification test and a validation check: the parity test, the oracle corpus, and a pilot repo run. **The independent standalone checker (1a-T9) is the answer to the self-certification problem**: the library's own gates are never the only evidence that its gates can go red. Self-application supplements it and is never counted as independent (see `07-tool-qualification-plan.md`).

## 7. Exit criteria

**1a** (see 4.5): parity at the pinned commit on exit code and full problem list; oracle corpus all red; first-adopter service running the new CLI; missing run record fails in CI.

**1b:**
1. Milestone 1.2 (schema, config and baseline format freeze) requires the two-rater calibration log for all 34 rows (1b-T4) and the rubric document. This milestone unblocks phases 2 and 3.
2. `check baseline` blocks every loosening kind in 5.6 without a change record, in CI, reading policy from the base branch.
3. Report v2 passes the double-run determinism test; `--skip-tests` and fail-open reports are refused in CI.
4. A pilot repo owned by a team that did not write the library adopts it from the guide, in staged mode, then in enforce mode.
5. LIB-01 to LIB-09 (the rows above) have both evidence layers and the library passes its own gates, with the independent re-score recorded.
6. Library CI time budget met.

## 8. Risks and open questions

| # | Risk | Mitigation |
|---|---|---|
| a | The parity test masks a bug the old code also had | 1a-T9 corpus runs against both implementations |
| b | Schema freeze too early | Freeze fields; extension block `x-` for experiments; freeze gated on calibration, not on task count |
| c | Report template flexibility becomes a code-execution hole | Templates are data, rendered in a sandbox, no code execution |
| d | `status` is a human judgment | New gate: `covered` needs at least one passing evidence ref; flipping to `covered` is a loosening |
| e | Unsigned baseline approval is weak against an agent holding the user's token | Labeled unsigned in every report until phase 3; do not claim agent-proof before then |
| f | No second human for calibration and independent review (O8) | Blocks milestone 1.2; the plan does not substitute an agent for the independent role on CRITICAL rows |
| g | Impact-led scoring changes which first-adopter rows are gated | `legacy-product` retained; migration deltas documented in 1b-T15 before switching |
| h | Single consumer makes "adoption" claims thin | Pilot with a different team is an exit criterion (O8) |

## 9. Size and ordering

Rough effort (agent-assisted person-weeks, low confidence, replaced by 1a actuals): **1a 2 to 3**, **1b 3 to 4**. Stop rule: if actuals exceed 1.5 times the high end of either estimate, stop and re-plan.

Order: 1a-T1 to T4, then T5 to T8 in parallel, then T9, T10, T11. 1b begins after 1a exit: 1b-T1 to T3 first, then T4 (calibration, needs a second rater) in parallel with T5 to T9, then T10 to T15. Milestone 1.2 = 1b-T1, T3, T4 done.
