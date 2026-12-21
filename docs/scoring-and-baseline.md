# Scoring, method tables, requirements, and the control baseline

This page is for an auditor or engineer: how a risk row gets a tier, what each tier must cite, and how riskrated stops anyone quietly loosening the gates.

Run `rr baseline update`, commit `riskrated.baseline.json`, and `rr check baseline --base-ref main` fails any change that loosens a gate without a change record.

It does not check your rubric is right, verify anyone's signature, or show your risks are rated correctly. Everything here is off by default.

riskrated reports evidence against checks you state. It is not a compliance or certification tool. Every schema below is **provisional v1** (the freeze needs two human raters and has not happened). The scoring direction is open with the owner. Default: *legacy product scoring; impact-led v2 is opt-in*.

Technical detail below.

A project with no new config tables behaves exactly as before. (The parity harness that checked this is not in this repository.)

## 1. Scoring: how a row gets a tier

A **tier** (LOW, MEDIUM, HIGH, CRITICAL) says how much evidence a row must cite.

**`[scoring] model = "legacy-product"` (default).** The tier is the band of the row's recorded `score`:

| Score | Tier |
|---|---|
| 20 and up | CRITICAL |
| 12 to 19 | HIGH |
| 6 to 11 | MEDIUM |
| 5 and under | LOW |

New check: if a row records both `likelihood` and `impact`, `score` must equal their product.

**`[scoring] model = "impact-led-v2"` (opt-in).**

* The **impact class** sets the minimum tier: I4 CRITICAL, I3 HIGH, I2 MEDIUM, I1 LOW.
* **Likelihood** (L1..L5) and optional **detectability** (D1..D3; D3 = a failure would likely go unnoticed) may raise the tier by **at most one level** and **never lower it**.
* The lookup is `[scoring.matrix]` (impact class by likelihood) and `[scoring.detectability]`. The loader **rejects** a cell below the class minimum, over one level above it, or falling as likelihood rises.
* Each row records `impact_class`, `likelihood`, optional `detectability`, `rater`, `rated_on` (ISO date) and `rationale`. The tier is **derived**. A declared `tier` or `band` that disagrees is a finding, and the legacy `score` must fall in the derived tier's band.

`rr check scoring` runs this gate. You define what counts as I1..I4 and record it in each `rationale`.

## 2. The method-table profile: what each tier must cite

A profile is a table of tier by method. Each cell is **HR** (highly recommended, gated), **R** (recommended, reported, not gated) or **NA**. Any cell below HR needs a recorded `rationale`.

| `[profile] name` | What it does |
|---|---|
| `legacy` (default) | Original coverage check: rows at or above `min_score` need evidence from every configured layer |
| `default-v2` | HIGH and CRITICAL rows need (a) a linked requirement whose tests exist (`requirement_tests`), (b) a `pytest:` citation, (c) a `functional:` citation. MEDIUM and LOW are reported, not gated. Needs `[requirements].path` |
| `custom` | Your own table in `[profile.cells.<TIER>]` |

**Only `requirement_tests`, `verification_tests` and `validation_scenarios` can be HR.** `structural_coverage`, `mutation_check`, `review_independence` and `fault_injection` have no checker; marking them HR is a config error (exit 2). An R cell prints "recommended, not verified". `[profile.layer_map]` maps layers to "verification" and "validation".

`rr check profile` runs the gate.

## 3. Requirements layer

`requirements.yaml` (path in `[requirements] path`) is a list of `{id, text, rows, tests, decisions}`. `rr check requirements` checks both directions:

* **forward**: each requirement links to a risk row or decision that exists, has a test, every test citation resolves, and at least one test is in a layer whose recorded run passed.
* **backward**: a test tagged `@pytest.mark.req("REQ-1")` (read with `ast`, never imported) must name an existing requirement. An orphan tag is a finding.

**Limit:** "passing" is *layer-level*, from the run record (`rr run`), not per test. Tests only in a manifest layer are traced for existence only.

## 4. Decision-scope requirement links

`rr check req-links` reads the MC/DC decisions lockfile through its public reader (`riskrated.decisions.lockfile.loads`) and requires every decision to cite at least one requirement (`requirement_ids`, spelled like the `req:` tag).

`UNASSIGNED` never counts. A blank id is a finding. With a requirements file configured, a cited id no requirement defines is a finding. A missing or corrupt lockfile is a tool error (exit 2). It does **not** judge requirement quality or whether tests drive a decision's vectors.

## 5. The control baseline

`riskrated.baseline.json` records the policy the gates run under, so changing it is visible and must be approved. It holds 13 components, each `{sha256, value}`: `bands` (the constant legacy band thresholds), `config` (hash of `riskrated.toml`), `decision_lock`, `gate` (`min_score`), `layers`, `mode`, `profile`, `ratchet`, `register_source`, `requirements`, `rows` (per row: score, tier, status, impact class), `run` and `scoring`.

```
rr baseline update                   # write the baseline from the live files
rr baseline diff --base FILE         # or --base-ref GIT_REF: tightening, loosening or neutral
rr check baseline --base FILE        # or --base-ref REF: the gate
```

How the check works:

* **Policy comes from the base, never the head** (a file from a protected branch, or a git ref). The head can only add *change records*; its `[mode] stage` is ignored. `rr ci pr` also reads `[mode] stage`, `[gate] min_score` and `[ci.pr] fail_on` from the base ref and uses the stricter of base and head (see docs/ci/rr-ci.md).
* **The head's file must be fresh**: every component equals the live files, else "head baseline is stale; run `rr baseline update`".
* **Loosening needs a change record**: `{id, component, to_sha256, approver, reason, date}`. `rr baseline update --base FILE --approver NAME --reason TEXT [--date YYYY-MM-DD]` writes it. It approves *one exact value* (`to_sha256` must equal the live component hash); a later edit makes it stale and red. The approver is a name, not a signature (section 8).
* **A change record is spent once.** Only a record NEW in this change (not in the base's `change_records`) can approve a loosening. `rr baseline update --base` adds a fresh record when only a base-carried one matches.
* **Statuses** rank `unmitigated`/`open`/`time-bomb`/`proposed` < `partial` < `accepted-risk` < `covered`. A change with either side outside that list (`resolved`, `closed`, a typo, another case) is a loosening.

Loosening is:

* a higher `min_score`;
* a lower matrix cell or detectability raise;
* a lower profile cell level or target;
* `[mode]` stage to report-only, or mutation on to off;
* a row removed, or a lower score, tier or impact class;
* a status moved toward "covered";
* a layer removed or its definition changed;
* a requirement or requirement link removed;
* a decision leaving the lock scope or losing a requirement link;
* a `[scan]` `exclude` entry added, an `include` entry removed, or an `include` list introduced, as the decisions lock records them (`decision_lock`: they decide which files `rr scan` reads);
* a weaker MC/DC criterion;
* an entry added to the ratchet;
* a moved register or run-record path.

Anything the classifier cannot prove is tightening or neutral counts as loosening (fail closed), for example a scoring-model switch.

## 6. Staged adoption and the ratchet

`[mode] stage = "report-only"` prints findings and exits 0, for adopting gates before enforcing them (`enforce` is the default). The baseline check uses the *base's* stage. It changes the exit code, not the verdict.

`rr ratchet init --reason TEXT --accepted-by NAME` records today's findings in `riskrated.ratchet.json` as accepted debt. Then `rr check all` fails on any **new** finding, and on a fixed finding still listed: the ratchet only shrinks. `rr ratchet update` locks in the gain and refuses to add. A key is `"<gate>: <problem>"`. Adding an entry is a baseline loosening. `rr ratchet check` shows the verdict alone.

## 7. Report v2: an assurance case

```
rr assurance --report-version V [--base FILE | --base-ref REF] [--out FILE]
```

It runs the layers, writes the run record and renders a report (template `templates/assurance-default.md`), baseline changes first.

* **Deterministic body**: timestamp, CI id and test output go in an unhashed "run evidence" block, so two runs give the same bytes.
* **Attestation block**: `digest_sha256` over every byte before the marker, `signature: none`. **UNSIGNED**: it detects edits only.
* `rr check report FILE` is red on a digest mismatch, non-evidential report, verdict other than SUPPORTED, or stale register/config/baseline hash.
* `rr assurance --skip-tests` makes a NON-EVIDENTIAL report, **refused when CI is detected** (exit 2). `rr check report` rejects it.
* **Exit codes.** `rr assurance` exits 1 when the verdict is NOT SUPPORTED (0 under `stage = "report-only"` and for a `--skip-tests` preview). `rr report` exits 0 regardless; `rr check coverage|trace` is its gate.
* **Integrity.** `rr check report` reads only the `## Document control` table; a repeated field, second heading, or control-looking row elsewhere is red ("possible text injection"). Register text is escaped. A SUPPORTED report needs `Baseline check: EVALUATED against base ...`, so one made without `--base`/`--base-ref` is rejected.

## 8. The honest limits

* Change records are names in a file; no signature is checked. Someone with write access to the code and the base branch can defeat it. Real protection needs branch protection or a signed, write-once store (phase 3, not built).
* "Passing" is layer-level, not per test (section 3). The four unchecked methods in section 2 stay unchecked.
* A **manifest** layer (`kind = "manifest"`) is checked for existence, never executed; `not-run` counts as acceptable, so green says nothing about them running. `rr assurance` lists each under residual risk; `rr run` prints `not-run -- manifest layer`.
* The `Source commit` and `Working-tree fingerprint` rows bind a report to the code, not a signer. `rr check report` compares both with the live tree when git is available.
* Exit code 3 is reserved and never returned. An internal error exits 2, not 1.
* Not implemented: per-test results, plugin allowlist, recall floors, signing, waivers, key-risk-indicator trends.
* Green means consistent under the configured rules, not that the rules or ratings are right.

### Phase 7 schema hooks (not enforced)

The register loader shape-checks and ignores three optional additions: a row `classification` object, a `clauses` list, and `evidence[].period` of `{start, end}` ISO dates. Wrong types are a register error (exit 2). Nothing reads them. The N-input `[matrix]` and register-level `standards[]` are not done.

## 9. Two-rater comparison and the re-scoring demonstration

```
rr score compare A B             # two ratings files, or registers
rr score export --rater NAME     # write ratings as a riskrated-ratings/provisional-v1 file
rr score map-legacy --report     # map legacy fields; print rows that change tier and why
```

`compare` reports per-field agreement, Cohen's kappa on tier and impact class, and rows where the tier differs. Same rater name on both files is refused. `--strict` exits 1 on any disagreement. `map-legacy` maps impact 5 to I4, 4 to I3, 3 to I2, 1-2 to I1; likelihood as recorded.

**This is a tool demonstration, not a calibration.** There is no second human and no agreed rubric; the "second rater" is a synthetic perturbation of five rows. The register is non-public and outputs are not in this repository [raw record withheld: derived from a non-public codebase]:

* **Rescore run:** 69 rows, 33 keep their tier, 36 change (33 up, 3 down). HIGH or CRITICAL rows grow from 31 (legacy score >= 12) to 50, mostly because impact 5 now sets CRITICAL. The owner still has to decide that direction; the numbers do not show the new tiers are right.
* **Compare run:** 5 disagreements of 69. Kappa 0.937 is an artifact of the synthetic perturbation, not a measured inter-rater result.

## Verification of the controls themselves

Frozen corpus `oracle/corpus_v2/`: 57 cases, covering green controls and each loosening or tampering above (tampered scores or digests, bad change records, stale baselines, orphan requirements, skipped-tests reports and so on).

`oracle/check_v2.py` is a standalone standard-library checker sharing no code with the package. Verdicts in each `case.json` are hand-written in `oracle/freeze_corpus_v2.py`; `tests/test_oracle_corpus_v2.py` requires the oracle and `rr check ...` to both match them. The oracle compares profile cells by level only (not targets or reserved attributes) and does not recompute the `bands` component; see its docstring.
