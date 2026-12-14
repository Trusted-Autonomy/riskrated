# How RiskRated mutation-tests security decisions

`rr check mutation` asks, for each decision you treat as a security gate: **if one condition were negated, would a test notice?** It is for auditors and the developers who answer them.

```bash
rr trace run && rr mutation run && rr check mutation
```

- **Reads:** results stored by `rr mutation run` (which runs target code, in a sandbox child process), the decisions lock, and `riskrated.toml` with a `[mutation]` table.
- **Passes** when every required decision has a fresh stored result and every surviving mutant is killed, explained by a disposition, or within the kill ratio.
- **Does not prove** that the decision is correct or complete, or that a failing test failed for the right reason. See [What the gate does NOT prove](#7-what-the-gate-does-not-prove).

riskrated reports evidence against checks you state. It is not a compliance or certification tool. Status: the `[mutation]` table and the JSON schema `rr-mutation` are provisional v1. Engine: `rr trace mutate` (schema `rr-trace-mutation-v1`), no second engine.

Technical detail below.

## 1. How it works

`rr trace run` records which tests exercise each decision (`docs/how-it-traces.md`). `rr mutation run` builds one mutant per condition (that condition negated; the `rr trace mutate` engine), reruns only the exercising tests against each in a sandbox copy, and stores **killed** (a test failed), **survived** (all passed) or **error**. `rr check mutation` reads the stored results, refuses results that no longer describe the tree, and fails on unexplained survivors. It never runs target code; `rr mutation run` does, in a child process.

## 2. Which decisions

Mutation-required decisions are those identified by `[authz]` (`docs/how-it-checks-authz.md`) while `[mutation] security = true` (default), plus those in `[mutation] decisions`.

`[authz]` decisions with ids ending `sqlN` or `seqN` are skipped with a warning (`rr trace` cannot instrument them). An explicit `decisions` entry is never skipped. Nothing required is a configuration error (exit 2): a gate that checks nothing must not pass.

## 3. How a stored result is judged

Per decision, the **newest** run under the evidence directory (`[tracing] evidence_dir`, default `.riskrated/evidence`, or `--evidence-dir`) wins. Its result file is verified against the SHA-256 in `run-record.json`. Findings:

- `mutation-not-run`: no stored result.
- `mutation-stale`: the decision's source hash changed, a test input the run bound (`binding.test_files`: test files, conftest, pyproject) has a new SHA-256, or the run bound no test files. Not judged further.
- `mutant-survived`: a condition's mutant was not killed.
- `mutation-tool-error`: result file missing, altered or unreadable, or a mutant `error`.
- `mutation-decision-not-found`: a configured decision id matches nothing under `source_root`.
- `invalid-disposition`, `expired-waiver`, `orphaned-disposition`: as for `rr scan`.

### Survivors, ratios, dispositions

By default **every survivor fails**. Two explicit, printed ways out:

**A disposition** under key `<decision id>#mutant:<condition>` in the dispositions file:

- `equivalent-mutant`: negation cannot change behaviour. Needs `equivalence_argument` and `source_hash` (prefix, 8+ hex digits, of the decision's *current* hash). A changed decision makes it `invalid-disposition`.
- `waived`: needs `expires`. Counts as not killed.
- Both also need `reviewer`, `date`, `independence`, `justification` and `register_row` (`docs/how-it-scans.md` section 5.4).

**A kill ratio.** `kill_ratio` (default `1.0`, or per decision in `[mutation.ratios]`) tolerates survivors if `killed / (killed + survived - equivalent) >= ratio`. Listed as `TOLERATED`.

## 4. Commands and exit codes

```text
rr mutation run  [--decision ID ...] [--run DIR] [--python PY] [--evidence-dir DIR]
rr mutation list [--json] [--evidence-dir DIR]
rr check mutation [--dispositions FILE] [--json] [--evidence-dir DIR]
rr mutation check ...                  # the same as rr check mutation
```

All take `--project DIR` and `--config FILE` (default `PROJECT/riskrated.toml`).

- **0:** passed, `run` finished, or `[mode] stage = "report-only"` (findings printed, then `stage report-only: findings reported, build not failed`).
- **1:** at least one open finding.
- **2:** configuration or tool error: no `[mutation]` table (off until configured; running it unconfigured is an error), nothing required, unknown key or decision, `[mutation].source_root` different from `[authz].source_root`, no run record, a tree changed since `rr trace run`, or a decision with no result (not in the lock or not instrumented).

`rr mutation run` mutates a stored `rr trace run` **of the current tree**: run it first with the same `source_root`, lock and settings. `list` prints the judgement without a verdict, exit 0.

## 5. Worked example

`allow(active, admin)` is traced. Nobody tests "active but not admin":

```text
$ rr trace run && rr mutation run
mutation app/rules.py::allow::1 A: killed
mutation app/rules.py::allow::1 B: survived

$ rr check mutation
mutation decision app/rules.py::allow::1  FAIL
  A  KILLED     killed by tests/test_rules.py::test_allow_inactive
  B  SURVIVED   every exercising test still passed with the condition negated
  FINDING mutant-survived: ...  [disposition key `app/rules.py::allow::1#mutant:B`]
gate: FAIL (mutation): 1 finding(s); ...
```

Add a test asserting `allow(True, False) == "no"` and re-run both commands. Editing any test file after the run makes the result `mutation-stale`.

## 6. Configuration

```toml
[mutation]
source_root = "src/app"       # default [authz].source_root; must be the lock root of rr trace run
security = true
decisions = ["session.py::issue_token::1"]
kill_ratio = 1.0
dispositions = "riskrated.dispositions.json"

[mutation.ratios]             # per decision
"session.py::issue_token::1" = 0.8
```

Unknown keys are errors naming the file. Evidence directory, interpreter and decisions lock come from `[tracing]` (`docs/how-it-traces.md`).

## 7. What the gate does NOT prove

- **Not that the decision is correct or complete.** It tests that *existing tests* react to a flipped condition, not that the policy is right.
- **One operator.** Only "negate one condition at a time". No boundary, removed-branch or swapped-operator mutants.
- **Killed is not meaningful.** A mutant is killed if *any* exercising test fails for *any* reason, including an unrelated one or an import error the mutant introduced.
- **Equivalent mutants are not detected.** `equivalent-mutant` is a human claim; riskrated checks the record is complete and hash-tied, not true.
- **Freshness is bounded.** It binds the decision's source hash and the recorded test inputs. A change in a called module, a dependency, or the Python environment is not noticed.
- **Hostile tests** can write the evidence directory. Hash bindings are not signatures (`docs/how-it-traces.md` section 5).
- **Only traced decisions.** A decision absent from the lock or never exercised has no result: `mutation-not-run` or a tool error, never covered.
