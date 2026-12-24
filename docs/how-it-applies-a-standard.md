# How RiskRated applies a standard

Applying a standard means riskrated takes each clause of it, runs the checks it has for that clause on your risk register, tests and decisions, proposes the register rows and test stubs that would fill the gaps, and reports per clause what evidence it found and what still needs a person, so you see where your code base has no evidence against the standard, never whether you comply.

This page is for an engineer who runs the loop and an auditor who reads its report.

```bash
rr standard show nist-ssdf
rr plan recommend --standard nist-ssdf --map docs/audits/test-mapping.json   # writes riskrated.plan.yaml
# a person edits the plan
rr plan check --map docs/audits/test-mapping.json
rr plan apply --map docs/audits/test-mapping.json                            # writes .riskrated/standards-nist-ssdf/
rr report --standard nist-ssdf --plan riskrated.plan.yaml --map docs/audits/test-mapping.json
```

- **Reads:** a standard pack (YAML), `riskrated.toml`, the risk register, the decisions lock, an `rr map` result, the run record, and the file names in the repository.
- **Writes:** `riskrated.plan.yaml` (a plan), and under `.riskrated/standards-<id>/` failing test stubs, *proposed* register changes and a report. It never edits the register or your tests.
- **Does not prove** that any practice in the standard is carried out. A found item is evidence about your register, tests and decisions. See [What it never does](#9-what-it-never-does).

riskrated reports evidence against checks you state. It is not a compliance or certification tool. Status: **provisional v1**. Every shipped pack is an unreviewed draft: no practitioner has reviewed its mappings (all UNVERIFIED).

Technical detail below. Which packs ship, and why SSDF first: [standards-and-choices.md](standards-and-choices.md). Writing a pack: [adding-a-standard.md](adding-a-standard.md).

The runs below were made on a small invented project (one file `orders.py` with two guards that a register row covers and a test reaches, one file `export.py` with a third guard no row and no test covers), with riskrated 0.1.0a4 from a source checkout on 2026-12-22. Output is shortened; nothing is invented. Anything not run is marked `[UNVERIFIED]`.

## 1. The loop

| Step | Command | What it does | Exit |
|---|---|---|---|
| Look | `rr standard list` / `rr standard show ID` | Print the packs, or one pack clause by clause | 0, or 2 for an unknown id |
| Validate | `rr check standard ID` | Check the pack's clause ledger | 0 pass, 1 ledger problem, 2 tool error |
| Recommend | `rr plan recommend --standard ID` | Run the collectors, write the plan | 0, 2 on error |
| Edit | (a person) | Reject, exclude, accept, add | |
| Check | `rr plan check` | Validate the edited plan | 0 pass, 1 fail, 2 error |
| Apply | `rr plan apply` | Check, then write stubs, proposals, report | 0, 1 if the check fails, 2 on error |
| Report | `rr report --standard ID [--plan FILE]` | Per-clause evidence report | 0, 1 if the plan fails its check, 2 on error |

`rr standard` has only `list` and `show`. Earlier docs and the command table said `compile`; there is no such subcommand `[VERIFIED: argparse rejects it, exit 2]`. The clause ledger is "compiled" by the pack loader on every command, not by a separate step.

`--map` is the JSON from `rr map` (made with `--lock` so decisions are linked to tests). Without it the collectors that need test links report `unavailable`, a clause that needs them reads `input-missing`, and the plan asks you to run `rr map`.

### The project used below

```
src/orders.py      refund(): `not user.is_admin and not user.is_owner` and `amount <= 0 or amount > order.total`
src/export.py      export_orders(): `fmt not in ("csv","json") or not user.is_admin`
tests/test_orders.py   2 tests of refund()
risk_register.yaml     ORD-01 (score 15), implementation src/orders.py::refund, cites test_refund_needs_admin_or_owner
```

Set-up, as in [usage-guide.md](usage-guide.md): `rr init`, then a register row, then:

```
$ rr scan --update . --include 'src/**/*.py' --reviewer me
wrote .../riskrated.decisions.lock.json (3 decisions; ...)
$ rr run
verification: passed -- 2 passed in 0.08s
$ rr map --lock riskrated.decisions.lock.json
decisions: 3 mapped (2 reached statically, 0 dynamically); 0 stale or unmappable
```

`export_orders` is the gap: no register row names it and no test reaches it.

## 2. Look at a standard

```
$ rr standard list
nist-ssdf  0.1.0  unreviewed-draft  NIST SSDF 1.1
  7 of 20 code-verifiable clauses have an encoded monitor (13 more could be encoded); not code-verifiable: 3 people, 14 process, 5 system behaviour, 0 not a requirement (total 42)
...
$ rr standard show nist-ssdf
NIST SP 800-218 Secure Software Development Framework (SSDF) Version 1.1
  pack nist-ssdf 0.1.0  sha256 52d56f32...4c4639
  status: unreviewed-draft
  clauses: 42 (compiled 7, judgment 30, out_of_scope 5, undisposed 0)
  clause ids verified against the source: 42 of 42 (verified by: AI agent, not a practitioner)
  mappings: 50 UNVERIFIED of 50
  PO.1.1   judgment      code-checkable     Security requirements for development infrastructure and processes
  PO.1.2   compiled      encoded            Security requirements for the software being developed -> requirements_file, register_rows, requirement_links
  PO.2.1   out_of_scope  people             Roles and responsibilities across the life cycle
```

`--json` on `list`, `show` and `check standard` gives the same numbers under stable keys. `rr check standard nist-ssdf` prints `rr check standard: PASS (every clause has exactly one disposition)` plus warnings (unreviewed draft; 5 out-of-scope clauses await an approver; 50 mappings UNVERIFIED). `rr check standard` takes the id positionally; `--standard NAME` is an error (exit 2) `[VERIFIED]`.

## 3. Recommend: write the plan

```
$ rr plan recommend --standard nist-ssdf --map docs/audits/test-mapping.json
rr plan recommend: nist-ssdf 0.1.0 (pack unreviewed-draft) -> riskrated.plan.yaml
  clauses: evidence-found 2, gap 5, needs-human-judgment 30, out-of-scope 5
  actions: P2 35
  generation hash: f5738b63...a16dd
  note: pack is an unreviewed draft: every mapping and rubric is UNVERIFIED
  edit the file, then run `rr plan check` and `rr plan apply`
```

It refuses to overwrite an existing plan without `--force` (exit 2, `already exists and may hold your edits`). `--decisions-root` names the directory `rr scan decisions` runs over; default: the root recorded in the `rr map` result. In this run, a root (`src`) that did not match the map's decision ids made riskrated say `the map's decision ids do not match the scan's; decision-test links unused`, and the link-based clauses fell back to `gap`. The default was right.

The plan header lists what was read, each as a hash:

```yaml
generated:
  standard: {id: nist-ssdf, version: 0.1.0, pack_sha256: 52d56f32..., pack_status: unreviewed-draft}
  inputs:
    config_sha256: 12253e6c...
    register_sha256: 2f8d0aab...
    map_sha256: ed4d0f38...
    map_usable: true
    decisions_root: .
    scan_sha256: 016feafd...
    scan_records_sha256: null
    scoring_model: legacy-product
  generation_hash: f5738b63...
```

Each clause then holds, for a compiled clause, the **evidence** (one entry per mapped collector, with its result), a `gap` sentence, and its actions:

```yaml
- id: PW.8.2
  disposition: compiled
  status: recommended
  evidence_state: evidence-found
  evidence:
  - {mapping: PW.8.2.m1, collector: coverage_gate, role: required, status: ok, strength: strong,
     summary: all 1 gated row(s) cite evidence in every layer}
  - {mapping: PW.8.2.m4, collector: guards_tested, role: supporting, status: gap, strength: partial,
     summary: 1 of 3 guard-shaped decision(s) have no test reaching them,
     links: [{kind: decision, id: 'src/export.py::export_orders::1'}]}
  evidence_hash: ...
  actions:
  - id: PW.8.2:scaffold_decision_tests:P2:7f2ee2
    kind: scaffold_decision_tests
    title: Write requirement-based tests for guard decisions no test reaches
    targets: ['src/export.py::export_orders::1']
    priority: P2
    priority_basis: target outside every register row, so it has no rating: treated as HIGH until a person rates it
    effort: S
    status: recommended
```

(YAML shown folded to one line per entry; the file is block style.)

### Action kinds

| Kind | Meaning | `apply` writes |
|---|---|---|
| `scaffold_decision_tests` | Guard decisions no test reaches | A failing MC/DC test stub per decision |
| `scaffold_row_tests` | A gated row with no discovered test | A failing test stub per row |
| `promote_tests` | Tests that reach a gated row but no row cites | A proposal to cite them |
| `scaffold_pattern` | A pattern-pack test file is missing | The pattern scaffold (see [how-it-generates-patterns.md](how-it-generates-patterns.md)) |
| `propose_rows` | Guards outside every register row | A proposed row, `UNRATED`, never in the register |
| `propose_requirement_links` | Locked decisions with no requirement | A proposal with `requirement_id: null`: riskrated does not invent an id |
| `fix_citations` | A row cites a test that does not exist | A proposal naming the dead citation |
| `provide_input` | A file or setting riskrated needs | An entry under `inputs_needed` |
| `judgment_question` | A judgment clause | The rubric question, for the report |

(The names are the `ACTION_KINDS` in `src/riskrated/plan/collectors.py`, plus `custom` for an action a person adds. This run produced `judgment_question`, `propose_requirement_links`, `propose_rows`, `provide_input` and `scaffold_decision_tests`. What `apply` writes for the others is read from the source, not run `[UNVERIFIED]`.)

Priority is the project's own: a target in a register row takes that row's tier (CRITICAL to LOW becomes P1 to P4); a target in no row is treated as HIGH until a person rates it. The standard never sets priority.

## 4. What a person edits

The plan file opens with the rules. A person may change:

- `constraints`: `exclude_paths`, `exclude_rows`, `max_effort`, `min_priority`.
- per clause: `status` (`recommended`, `accepted`, `excluded`), `owner`, `notes`, and `exclude_reason` (**required** to exclude).
- per action: `status` (`recommended`, `accepted`, `modified`, `rejected`), `owner`, `notes`, and `reason` (**required** to reject or modify).
- add an action: id `U-<anything>`, `kind: custom`, `status: added`, a title and a rationale.

A person may not change the evidence, the `gap`, `recommended_action_ids`, or an action's kind, title, rationale, targets, priority or effort, without `status: modified` and a reason. Deleting a clause or an action is an error: reject it with a reason.

In the run, the action to add a requirements file was rejected:

```yaml
  - id: PO.1.2:provide_input:P2:636a1b
    kind: provide_input
    title: Add a requirements file and set [requirements].path
    status: rejected
    reason: 'no requirements file yet; tracked in the roadmap'
```

A rejected action generates nothing, and the reason goes to the report.

## 5. Check the plan

```
$ rr plan check --map docs/audits/test-mapping.json
  warning: pack status is unreviewed-draft: its mappings and rubrics are UNVERIFIED
  warning: 42 clause(s) still have status recommended (not yet reviewed)
rr plan check: PASS (plan sha256 64f04974...; 42 clauses, 1 rejected action(s), 0 excluded clause(s), 0 added action(s))
  evidence re-derived from the project: yes
  recorded: .riskrated/plan-check.json
```

It checks: the schema and enums; no clause dropped, duplicated or invented; every rejection, exclusion and modification has a reason; each clause's evidence hash is unchanged; the pack hash is the one the plan was made against; and, when it can re-run the collectors (give `--map`; `--config` if not the default), that the plan's evidence equals what the project gives now. The verdict, with the plan's sha256, goes to `.riskrated/plan-check.json`.

Failures seen (exit 1):

```
# a rejection without a reason
  - clause PO.1.2 action PO.1.2:provide_input:P2:636a1b: status rejected needs a `reason`

# the evidence summary of a clause edited by hand
  - clause PO.1.2: the tool-owned evidence, gap or recommended_action_ids were edited (evidence_hash mismatch); evidence is only changed by `rr plan recommend`
  - the plan's tool-owned content differs from what `rr plan recommend` gives for this project now, so it was edited or is stale: ...

# the pack changed after the plan was made (one clause title edited in a copy, --pack-dir)
  - the pack changed since the plan was made (plan 52d56f3222ad, pack 2c86639408bb); re-run `rr plan recommend` and re-apply your edits
```

`--strict` makes a changed config or register an error too. When it cannot re-derive (here, an unreadable `--pack-dir`) it says `evidence re-derived from the project: NO (plan content unverified against the project)`. Give `plan check`, `plan apply` and `report` the same `--map` you gave `plan recommend`.

## 6. Apply the plan

```
$ rr plan apply --map docs/audits/test-mapping.json
rr plan apply (check): PASS (...)
rr plan apply: wrote 5 file(s) to .riskrated/standards-nist-ssdf
  scaffold stubs: 1 (failing by design; not evidence)
  proposals: 3 (status proposed; the register was not touched)
  skipped: 1 (rejected, excluded or constraint-filtered)
  judgment questions: 30; inputs needed: 1
```

`apply` runs the check first and stops on failure. `--only-accepted` generates only for actions marked `accepted`, `modified` or `added`. Output goes to `--out-dir` (default `.riskrated/standards-<id>`):

```
apply-manifest.yaml
plan-check.json
proposals/register-proposals.yaml
scaffolds/decisions/test_rr_scaffold_src_export_py_export_orders_1.py
standards-report.md
```

**Stubs.** One failing test per MC/DC vector. Each carries the `riskrated_scaffold` marker, a `# req: UNASSIGNED` line, and a body of `pytest.fail("RISKRATED-SCAFFOLD-NOT-SATISFYING: ...")`:

```python
@pytest.mark.riskrated_scaffold  # NOT SATISFYING: unfilled stub
@pytest.mark.mcdc("src/export.py::export_orders::1 v2")
# req: UNASSIGNED (a scoped decision must cite a requirement)
def test_mcdc_src_export_py_export_orders_1_v2() -> None:
    """Vector v2: A=F, B=T -> decision is False.
        A `fmt not in ('csv', 'json')` must evaluate False
        B `user.is_admin` must evaluate True
    """
    pytest.fail("RISKRATED-SCAFFOLD-NOT-SATISFYING: replace this stub ...")
```

A person moves the file into the project's tests, writes a real test that drives that vector, and removes the marker. The coverage gate treats a stub as unfilled.

**Proposals** (`register-proposals.yaml`), all `status: proposed`, `evidence_status: not-evidence`:

```yaml
- id: P-e60169660a
  kind: add_row
  clause_ids: [PW.7.2]
  draft_row:
    description: 'UNRATED: guard decision(s) in export_orders deny or assert; a person must say what risk they protect'
    implementation: [src/export.py::export_orders]
    likelihood: null
    impact_class: null
    covering_tests: []
  decisions: [src/export.py::export_orders::1]
- id: P-5c69f3d697
  kind: add_requirement_link
  clause_ids: [PW.1.2]
  decision: src/export.py
  requirement_id: null
  note: riskrated cannot invent a requirement id; a person must name it
```

A person reads each, and edits the register or requirements file by hand. No gate reads this file.

**Manifest.** `apply-manifest.yaml` lists each generated file with its sha256, the clauses and actions it came from, and `satisfies_gate: false`; the skipped actions with their reasons; and `inputs_needed`.

## 7. The report

`rr report --standard ID` prints (or writes with `--out FILE`) a Markdown report. With `--plan FILE` it checks the edited plan first, refuses on failure (exit 1) and names the plan's sha256 as the baseline; without it, it reports a fresh recommendation (`Plan baseline hash: none: no edited plan supplied`). `rr plan apply` also writes the same report to `standards-report.md`.

The report opens with a notice that it does not state compliance, then a **Basis** (the pack's id, version, status and sha256, the plan hash, the config, register, map and scan hashes, the constraints), a **Summary**:

```
- Clauses: 42 (compiled 7, judgment 30, out_of_scope 5)
- Code-verifiable: 7 of 20 code-verifiable clauses have an encoded monitor (13 more could be encoded); not code-verifiable: 3 people, 14 process, 5 system behaviour, 0 not a requirement (total 42)
- Evidence state: evidence-found 2, gap 5, needs-human-judgment 30, out-of-scope 5
- Plan actions: recommended 35
```

and then one section per clause, grouped by practice. A **compiled** clause shows its evidence table, its gaps, what the automation covers, and what still needs a person:

```
#### PW.8.2 Scope, design, perform and document testing
- Disposition: compiled; evidence state: evidence-found; plan status: recommended
**Evidence found (automated):**
| Check | Result | Strength | What it found (automated) | Mapping |
| every register row at or above the gate threshold cites evidence in every layer | ok | strong | all 1 gated row(s) cite evidence in every layer | PW.8.2.m1 (required, UNVERIFIED) |
| guard-shaped decisions are reached by at least one test ... | gap | partial | 1 of 3 guard-shaped decision(s) have no test reaching them Links: `src/export.py::export_orders::1`. | PW.8.2.m4 (supporting, UNVERIFIED) |
**Gaps:** guards_tested (supporting): 1 of 3 guard-shaped decision(s) have no test reaching them
**What the automation covers:** Shows which risk rows ... It does not show the tests are good, or that failures were triaged.
**Needs human review:** Whether the tests would actually catch a defect in the code they cover, and that issues found were recorded and triaged.
```

A **judgment** clause shows the question, the reviewer role, what to look for, the signs of a gap, an empty `Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____`, and the facts from its context mappings (such as "security policy or process docs: none found"). riskrated gives no verdict. An **out-of-scope** clause shows `Not assessed by riskrated.`, the reason, and the approver (`PENDING - NOT YET APPROVED` until a person approves). The report ends with a **Limits** section.

The evidence state of a clause:

| State | Meaning |
|---|---|
| `evidence-found` | Every `required` mapping of a compiled clause came back `ok` (a supporting gap does not change it, it is listed) |
| `gap` | A `required` mapping came back `gap` |
| `input-missing` | A `required` mapping was `unavailable` (for example, no `rr map` result) |
| `needs-human-judgment` | A judgment clause: always |
| `out-of-scope` | An out-of-scope clause: always |

In the run, 2 clauses were `evidence-found` and 5 `gap`; 3 more would have been `input-missing` without `--map`. "evidence-found" is the weakest of the positive words on purpose: it says a check found something, not that the clause is met.

## 8. The checks: what each collector looks at

A `compiled` clause maps to collectors by name. The 15 below are the whole set (`src/riskrated/standards/collector_specs.py`; the implementation in `src/riskrated/plan/collectors.py`, which a test keeps equal to this list). A pack cannot name another.

| Collector | What it looks at | Needs |
|---|---|---|
| `register_rows` | A risk register is loaded and its rows are rated with a tier | register |
| `gate_configured` | The coverage gate threshold, evidence layers and scoring model are configured | config |
| `coverage_gate` | Every register row at or above the gate threshold cites evidence in every layer | register, config |
| `citations_resolve` | Cited tests exist and execute the row's code | `rr map` |
| `rows_have_tests` | Gated rows have discovered tests, not only cited ones | `rr map` |
| `guards_tested` | Guard-shaped decisions are reached by at least one test | `rr map --lock` |
| `decision_scan` | The decision scan ran over the source with no parse failure | source |
| `guards_in_register_scope` | Guard-shaped decisions sit inside a register row's implementation | register, scan |
| `decision_lock_current` | A decisions lock exists and matches the scanned decisions | lock |
| `requirements_file` | A requirements file is configured and loads | config |
| `requirement_links` | Locked decisions cite a requirement the requirements file defines | lock, requirements |
| `baseline_current` | A control baseline file exists and matches the live gate settings | baseline file |
| `run_record` | A run record exists, is well formed and names the current register and config | `rr run` |
| `files_present` | A repository file matching one of the given globs exists (a fact, not an assessment). Params: `label`, `any_of` | file names |
| `pattern_applied` | A generated pattern-pack test file (`rr pattern apply`) is present, untouched since it was generated, and its fixture stub is wired. Params: `pack`, `label` | pattern files |
| `scan_evidence` | A current, versioned, complete, clean scan record exists for each named scan kind (judged like `rr check scans`). Says a scan was recorded, not that the code is secure. Params: `kinds` (required), `match` (`all` or `any`), `label` | `rr scans record` |

A guard-shaped decision is a code shape (a decision that raises or asserts), not a security classification.

Each result has a `status` (`ok`, `gap`, `unavailable`) and a `strength` (`strong`, `partial`, `none`). For example `coverage_gate` is `strong` when rows are gated and all are covered, and `gate_configured` is `strong` only when the threshold gates rows across two or more layers. "Strong" describes how direct the check is, never how good the tests are.

### How a clause maps to collectors

Each mapping in the pack has an id (`PW.8.2.m1`), a collector, a `role`, `verification: unverified` and a rationale.

- On a `compiled` clause, `role: required` mappings decide the evidence state (table above); `role: supporting` mappings are shown and listed as gaps but do not change it. At least one `required` mapping is needed.
- On a `judgment` clause, a mapping is a **context** mapping: its result is shown to the reviewer as a fact and decides nothing. A context mapping may carry `suggest: true`, which lets its result produce a plan action.
- Alternatives: required mappings that share an `any_of_group` are **one obligation**, met when any one of them is `ok` (CI config can satisfy a clause one way and a recorded scan another). Required mappings without a group each stay their own obligation. If a group is unmet and one of its mappings is `unavailable`, the state is `input-missing`, else `gap`. A group has two or more members, all `required`. Where the plan shows an unmet group it says `any one of:` and lists each route's gap. Which clauses use this: [how-it-handles-scans.md](how-it-handles-scans.md#recorded-scans-as-standards-evidence).
- Example: `PW.8.2` is `compiled`, with four mappings: `coverage_gate`, `citations_resolve`, `rows_have_tests` (required), `guards_tested` (supporting).
- The seven compiled clauses of `nist-ssdf` and their collectors are in `rr standard show nist-ssdf`.

## 9. What it never does

- **Certify, attest, or say you comply.** The report states this at its head and in Limits. NIST says the SSDF practices are not a checklist and are not prioritised; priority here comes from your own risk ratings.
- **Show a practice is carried out.** The collectors read the register, tests, decisions, the lock, config and file names. A found `requirements.yaml` is not evidence the requirements are good or used; a passing coverage gate is not evidence of good tests (see [how-it-checks-coverage.md](how-it-checks-coverage.md)).
- **Edit your register, tests or config.** `apply` writes to a separate directory, marked `proposed` and `not-evidence`.
- **Decide a judgment or out-of-scope clause.** Those are for a person, and `out_of_scope` needs an approver.
- **Count a clause as covered because a file exists.** `files_present` says a file exists; the clause stays a judgment.

## 10. The three dispositions, `nature`, and the N-of-M line

Every clause has exactly one disposition (`src/riskrated/standards/`):

| Disposition | Meaning | Carries |
|---|---|---|
| `compiled` | Automated checks give *partial* evidence | `mappings` (at least one `required`); no `nature` |
| `judgment` | A person assesses it | a `rubric` (question, reviewer role, look-for, gap signs), optional context mappings, a `nature` and `nature_note` |
| `out_of_scope` | riskrated does not assess it | a `reason`, an `approver`, a `nature` and `nature_note` |

A `judgment` or `out_of_scope` clause also has a `nature`: `code-checkable` (a check over the repository could decide it or give real evidence, but none is built; it may carry a `candidate_monitor`), `system-behaviour`, `process`, `people`, or `not-a-requirement`. These were assigned by AI agents and not reviewed by a person. See [standards-and-choices.md](standards-and-choices.md#the-nature-of-a-clause).

The N-of-M line, printed by `rr standard list|show`, `rr check standard` and in the report summary:

```
7 of 20 code-verifiable clauses have an encoded monitor (13 more could be encoded); not code-verifiable: 3 people, 14 process, 5 system behaviour, 0 not a requirement (total 42)
```

20 = 7 encoded (`compiled`) + 13 code-checkable. The rest (3 + 14 + 5 + 0 = 22) cannot be decided from a repository. This is the share of the standard code could cover, not the share your project meets.

## 11. What is hashed and recorded

| What | Where |
|---|---|
| Pack sha256 (of the canonical pack content) | `rr standard show`, every plan, check record, proposals file and report |
| Config, register, `rr map`, decision-scan sha256 | The plan header and the report Basis |
| Scan records (`scan_records_sha256`, `null` with none): the records' content and the baseline | The plan header; `rr plan check` reports a change as stale evidence |
| Per-clause `evidence_hash` | The plan (an edit to evidence fails the check) |
| `generation_hash` | The plan: all tool-owned content |
| The edited plan's sha256 | `.riskrated/plan-check.json`, the manifest, the proposals file, the report |
| Each generated file's sha256 | `apply-manifest.yaml` |
| Tool version | The plan |

A hash proves which input a plan or report was made from. It does not make the input correct.

## 12. In CI

`rr ci` has no built-in standards step. The built-in steps are listed in [ci/rr-ci.md](ci/rr-ci.md): `gates`, `routes`, `authz`, `mutation`, `data-map`, `drift`, `baseline`, `vv`. A standards run can be added as an extra step:

```toml
[ci]
extra_steps = ["check standard nist-ssdf"]
```

That validates the pack's ledger (a pack that shipped broken fails). To make CI fail when the plan goes stale, add `plan check --map docs/audits/test-mapping.json`. `rr report --standard` exits 0 on a fresh recommendation whatever it found; it is a report, not a gate. Running an extra step on a CI runner: `[UNVERIFIED]` (the commands were run locally, not through `rr ci`). Do not hold a build on the content of a standards report: the clauses are an unreviewed draft.

## 13. Limits and failure

- **Unreviewed drafts.** Every shipped pack is `unreviewed-draft`. Every mapping is `UNVERIFIED`, `out_of_scope` approvers are `PENDING`, and the report and plan say so each time. `rr check standard --require-approved` fails while any is.
- **Mappings.** Whether a collector is the right evidence for a clause is a person's call; no practitioner has made it. The pack's paraphrases are in its own words and not the standard's text.
- **A changed pack refuses an old plan.** `plan check`, `plan apply` and `report --plan` fail with the two pack hashes; re-run `rr plan recommend` and carry your edits across by hand.
- **A stale plan fails.** A plan whose evidence no longer equals what the project gives (the register changed, tests moved) fails the check when it can re-derive; `--strict` also fails on a changed config or register.
- **No map, no link evidence.** Without `--map`, link-based collectors are `unavailable` and the clause reads `input-missing`.
- **A wrong decisions root hides links.** If the root does not match the map's decision ids, riskrated says so and ignores the decision-test links.
- **Stubs are not tests.** They fail until a person replaces them.
- **Decision-based clauses see only what `rr scan` supports.** See [languages.md](languages.md).
- **Quirk seen.** The `requirement_links` summary said "1 of 2 locked decision(s) lack a valid requirement link" while its facts counted `problems: 2`; the link list names files (`src/orders.py`), not decisions. Not traced or fixed here `[UNVERIFIED]`.
- **Run once, on one invented project.** Not run: a pack other than `nist-ssdf`, `--only-accepted`, `--strict`, `rr check standard --passages`, `--require-approved`, a plan with an excluded clause or an added action, and any of this through `rr ci` `[UNVERIFIED]`.

## See also

- [standards-and-choices.md](standards-and-choices.md): the shipped packs and why NIST SSDF first.
- [adding-a-standard.md](adding-a-standard.md): write a pack.
- [how-it-checks-coverage.md](how-it-checks-coverage.md), [how-it-maps-tests.md](how-it-maps-tests.md): the gate and the map that the collectors read.
- [validation/](validation/): a run on a real repository.
