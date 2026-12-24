# `rr ci`: run RiskRated in a pipeline

`rr ci` runs riskrated's checks in your pipeline and reports the result in the formats pipelines read. It does two jobs:

- **`rr ci pr`** runs on a pull request. It reports every finding, and says which ones the change touches. By default only findings the change touches (or that the tool cannot place) fail the build.
- **`rr ci gate`** runs before you publish or deploy. It checks the whole repository and fails on any finding that is not accepted by the ratchet.

It is for developers who own the CI. It starts with GitHub and works the same way on any pipeline that can run a shell command.

**No model is involved.** Plain code: the same input gives the same output, with no model. That includes every gate and `rr ci`. A model is used in exactly three places, only when you run them, and no gate reads their output: `rr draft` (Claude proposes draft risk rows; sends only the files you allow), the optional `rr draft --domain-check` (asks a TypedAsk Decider server on your own machine, loopback only) and `rr review` (advisory test review by a model service you run yourself, loopback only). TypedAsk: a small local service that answers one closed question with a typed answer and a confidence; riskrated does not ship one. None of the three runs in `rr ci`, and nothing in `rr ci` can turn a red check green.

Outside those, the only network call is `rr ci publish github --comment`, which posts to the GitHub API with your `GITHUB_TOKEN`.

riskrated reports what its checks found. A green run is evidence for a reviewer, not a compliance, certification or legal-advice statement. Only the GitHub path has a template that was written against its documented behavior; none of the pipeline files has been run on its platform `[UNVERIFIED]`.

Technical detail below.

## Quick start

```
rr ci template github --out .github/workflows/riskrated.yml
```

Set the repository variable `RISKRATED_INSTALL` to the command that installs riskrated, for example `pip install "riskrated==0.1.0a6"` (an organisation may use a mirror or a pinned git URL instead). Commit, open a pull request, and read the comment and the job summary.

To use another platform, list the files with `rr ci template` and print one with `rr ci template NAME`. Names: `github`, `gitlab`, `circleci`, `buildkite`, `azure`, `bitbucket`, `jenkins`, `codebuild`, `generic`.

Before you rely on the GitHub template, know what it does not do:

* It installs riskrated and nothing else. Your project's own dependencies and test runner (for example `pytest`) are not installed, and the interpreter `rr` uses must have them. The template pins Python 3.13. If the suite cannot start, `rr ci pr` exits 2 and the cause (for example `No module named pytest`) is only in `.riskrated/evidence/<run>/logs/plain.log`, not in the comment (a reviewer's report). `RISKRATED_INSTALL` is a repository variable, which is not secret, so a token needed to fetch a private package cannot go there; put the install in your own step and read the token from a secret.
* It starts no services. See [Services](#services-such-as-a-database).
* It uses tags (`actions/checkout@v4`, `actions/setup-python@v5`, `github/codeql-action/upload-sarif@v3`, `actions/upload-artifact@v4`) and runs `${{ vars.RISKRATED_INSTALL }}` as a shell command. For regulated code, pin every action to a commit SHA and restrict who can change that variable. Which SHAs to use is yours to look up **[UNVERIFIED]**.

### Minimum configuration

`rr ci` reads `riskrated.toml`. The smallest working set is `[project]`, `[register]`, `[gate]` and at least one `[[layers]]`; the `seatwise` example's file, cut down to those four tables, ran `rr ci pr --base main` and `rr ci gate` on a scratch copy and wrote the result files (the findings it printed came from register rows that cite the layer that was cut). A starting point is [examples/seatwise/riskrated.toml](../../examples/seatwise/riskrated.toml). Every `[ci]` key is optional.

### Commit the baseline

Run `rr baseline update --approver NAME --reason TEXT` and commit `riskrated.baseline.json`. Without it, the `baseline` step does not run, and a pull request that deletes a gated risk row can pass (reported as PASS, exit 0, in a test of a deleted row). With it, `rr ci pr` flags row removals and loosened settings against the base branch. Once the base branch has the file, the `baseline` step runs whatever `[ci] steps` says, and a pull request that deletes the file is blocked.

## Commands

| Command | What it does |
|---|---|
| `rr ci pr [--base REF]` | Run the steps on the pull request, label each finding touched or not touched, write the result files. |
| `rr ci gate` | Run the steps on the whole repository, write the result files. |
| `rr ci publish github [--comment]` | Print `::error` annotations, append the job summary, optionally create or update one pull request comment. |
| `rr ci template [NAME] [--out FILE]` | Print a pipeline file, or list them. |
| `rr ci export-goal` | Turn the findings of the last run into a correction goal for an agent runner. See [Correction goal](#correction-goal-for-an-agent). |

Options for `pr` and `gate`: `--config FILE`, `--out DIR`, `--format LIST`, `--step NAME` (repeatable), `--no-run`.

Exit status, the same in every mode: `0` clean, `1` blocking findings, `2` the tool or its configuration is broken. A step that exits 2 makes the whole run exit 2. It is never read as a pass.

## The steps

Each step is an `rr` command you can also run by hand.

| Step | Runs | Runs when |
|---|---|---|
| `run` (not selectable) | `rr run` | `[ci].run_suites` is true (default) and `--no-run` is absent. Writes the run record the coverage gate needs. |
| `gates` | `rr check all --ci` | always |
| `routes` | `rr check routes` (`pr` mode adds `--base-ref BASE`: only route files the pull request adds are judged) | `[routes]` is configured |
| `authz` | `rr check authz` | `[authz]` is configured |
| `mutation` | `rr check mutation` | `[mutation]` is configured |
| `data-map` | `rr check data-map` | `[data]` is configured |
| `drift` | `rr scan --check ROOT ...` | `[ci.scan]` is configured |
| `baseline` | `rr check baseline --base-ref BASE` | `pr` mode, a base ref is found and the baseline file exists on the base ref or at the head (a base that has one forces it, even when `[ci] steps` omits it) |
| `vv` | `rr check vv` | `[vv]` is configured |

`[ci].steps` picks a subset. Selecting a step that cannot run is an error (exit 2), not a skip. `[ci].extra_steps` adds any other `rr` command line, for example `"check standard NAME"`.

**MC/DC tracing is not a built-in step.** The decision scan above only checks drift. To run the trace in CI add it yourself:

```toml
[ci]
extra_steps = ["trace run --pythonpath src --allow-untagged-tests"]
```

A reviewer ran this step and it worked as a step. Known limits: the trace gate has no waivers except for SQL predicates (`database-evaluated`, a dated record in the dispositions file, `docs/how-it-traces.md` section 6), so a decision inside a macro, an `assert(...)`, an `ALL_CAPS(...)` operand, a merged `ok = a && b; if (ok)` or a chained comparison such as `0 <= x <= 100` stays red ("not traceable"), and that finding names no file or row. `rr ratchet init` did not cover it, so `rr ci gate` stayed red. A trace run also writes instrumented copies into `.riskrated/`; `rr scan` does not skip that folder, so give the drift step and any manual `rr scan --check` an explicit `--include 'src/**/*.ext'`.

## Which findings fail a pull request

A finding is *accepted* when the ratchet records it. Accepted findings are reported and never fail a build.

In `pr` mode, `[ci.pr].fail_on` decides the rest:

| `fail_on` | Fails on |
|---|---|
| `touched` (default) | an unaccepted finding the change touches, or one the tool cannot place |
| `any` | every unaccepted finding |
| `none` | nothing (report only) |

A finding is *touched* when it names a register row whose implementation or covering-test files are in the diff, or whose lines in the register file changed, or when it names a changed file. A finding that names no row and no file is *unplaced*. It counts as touched, so a problem the tool cannot locate fails closed.

In `gate` mode, `[ci.gate].fail_on` is `any` (default) or `none`.

If the adoption stage in the config is `report-only`, findings are reported and the exit status is 0. The result says `REPORT-ONLY` so a gate that is not enforcing is visible. `rr check all` under report-only still ends with `GREEN (stage report-only)` beside its `FAIL` lines; read the lines, not the last word. In the report and matrix, a row that cites a layer `rr run` did not execute says `covered (cited, not executed)`; the coverage line says `PASS (listed, not executed: LAYER)`; `[gate] require_executed = true` turns that into a failure.

### A pull request cannot loosen its own gate

In `rr ci pr`, plain code (no model) reads `[mode] stage`, `[gate] min_score` and `[ci.pr] fail_on` from the base ref as well (`git show BASE:riskrated.toml`) and uses the stricter value of each: `enforce` beats `report-only`, a lower `min_score` beats a higher one, `any` beats `touched` beats `none`. Where the pull request's value is looser than the base, the run prints a line and adds a blocking finding `[ci-config-loosened]` that names the key, the base value and the head value. A pull request that makes a key stricter is honoured.

If the base ref has no `riskrated.toml` (an adoption pull request) or it is not valid TOML, the head values are used and a note says so. `rr ci gate` has no base and reads the checked-out file.

Other policy (layers, the register path, the ratchet file) is covered by the baseline step when `riskrated.baseline.json` is committed. Keep `riskrated.toml`, the baseline and the ratchet file under CODEOWNERS as well: the check is a gate, not access control. The checks run by `rr ci pr` receive the stricter `min_score` through the environment variable `RR_CI_MIN_SCORE_CAP`.

#### What a pull request may and may not change

For the keys below `rr ci pr` takes the stricter of the base ref and the head, and a removal is a blocking `[ci-config-loosened]` finding that names the item:

| Setting | Stricter means | Loosened (blocks) |
|---|---|---|
| `[ci] steps` | every step the base runs | a step the base runs that the head does not select |
| `[ci] extra_steps` | every extra command of the base | an extra command the head dropped |
| `[ci] run_suites` | `true` | `true` on the base, `false` at the head |
| `[ci.scan]` | the base's roots, tests, register and dispositions | a root, tests path, register or dispositions removed or changed |
| `[authz]` | the base's functions | a function removed |
| the baseline file | present | deleted when the base had one |

A removed step, an extra command the head dropped, and a suite run the head switched off still run, so the other findings of the same run are judged as if the change had not been made. `--step NAME` runs only what you name and is the one way to run fewer steps; use it by hand, not in the pipeline.

An intended removal needs an approved change record: `rr baseline update --base-ref BASE --approver NAME --reason TEXT`. Beside the baseline's own components it records a component `ci`, the digest of the head's `[ci]`, `[ci.scan]` and `[authz]` policy; `rr baseline diff --base-ref BASE` lists it. The record covers the removal only when it is new in the head's baseline (it is not already in the base's) and its digest equals the head policy, so an earlier approval cannot be reused and any later edit needs a new one. The approver is self-declared; CODEOWNERS on `riskrated.baseline.json` is the control.

When a pull request changes any file that decides what the gate requires (`riskrated.toml`, the baseline, the ratchet, the decision lock or its review records, every dispositions file the config names (`[ci.scan]`, `[tracing]`, `[authz]`, `[mutation]`), the requirements file, and CI definition files such as `.github/`, `.circleci/`, `.gitlab-ci.yml` and `Jenkinsfile`), no finding is treated as untouched: every unaccepted finding blocks, including those that name a path the change does not edit, and the findings that a changed gate file causes (`config-changed`, `removed-decision`, `[loosening]`, baseline and `ci-config-loosened` findings) are never demoted. The risk register is not one of those files: a register edit is judged row by row, as above. A project whose main branch has unaccepted findings should run `rr ratchet init` first, or the first pull request that edits a gate file fails on them.

## Configuration

All keys are optional. Unknown keys, wrong types, absolute paths and `..` are configuration errors.

```toml
[ci]
out_dir = ".riskrated/ci"
formats = ["json", "md", "junit", "sarif"]   # also "gitlab-codequality"
run_suites = true
steps = ["gates", "routes", "drift"]         # default: every step whose table is configured
extra_steps = ["check vv"]
base_ref = "origin/main"                     # used when the pipeline does not name the base

[ci.pr]
fail_on = "touched"                          # touched | any | none

[ci.gate]
fail_on = "any"                              # any | none

[ci.scan]                                    # the drift step; needs `root`
root = "."                                   # the directory that holds riskrated.decisions.lock.json
tests = ["server/tests"]
register = "vv/risk_register.yaml"           # default: [register].path
dispositions = "riskrated.dispositions.json"
```

`root` must be the directory that holds `riskrated.decisions.lock.json`. `rr scan --update .` writes the lock at the project root, so `root = "."` is usual. With `root = "src"` the drift step exits 2 (`no lockfile at .../src/riskrated.decisions.lock.json`). Also, `rr scan` does not read `riskrated.toml` by itself; pass `--config riskrated.toml` when you run it by hand.

The base ref comes from `--base`, then the pipeline's own variable (`GITHUB_BASE_REF`, `CI_MERGE_REQUEST_TARGET_BRANCH_NAME`, `BITBUCKET_PR_DESTINATION_BRANCH`, `CHANGE_TARGET`, `BUILDKITE_PULL_REQUEST_BASE_BRANCH`, `SYSTEM_PULLREQUEST_TARGETBRANCH`, `CODEBUILD_WEBHOOK_BASE_REF`, or `RR_CI_BASE_REF`), then `[ci].base_ref`, then `origin/main`. A shallow clone has no merge base: fetch full history (`fetch-depth: 0` on GitHub) or the run exits 2.

Keep the output directory out of version control (`.riskrated/` is ignored in the examples). The run record is bound to the files on disk, and the drift step writes its scope log into the output directory so it cannot make the record stale.

## Output files

Written to `out_dir`. `ci-result.json` is always written.

| File | Format | Read by |
|---|---|---|
| `ci-result.json` | `riskrated-ci/1`, all steps and findings | your own tooling, `rr ci publish` |
| `summary.md` | Markdown with a hidden marker | pull request comment, job summary |
| `junit.xml` | JUnit | GitLab, CircleCI, Buildkite, Azure, Jenkins, CodeBuild test reports |
| `results.sarif` | SARIF 2.1.0 | GitHub code scanning |
| `gl-code-quality-report.json` | GitLab Code Quality | GitLab merge request widget |
| `logs/*.log` | full output of each step | people |

A finding for a failed test layer also carries `detail`: the names of the failed tests (the first 20, then `and N more failed tests`), or `failing test names are not recorded (names_not_parseable)`. `detail` is not part of the fingerprint, so the same failed layer keeps its fingerprint when different tests fail. `summary.md` lists the details under the finding. Run once locally with `rr ci gate` on a scratch project with failing tests (not in a hosted pipeline `[UNVERIFIED]`).

Each finding has a gate, a message, a fingerprint (stable across runs, so a platform can track it), and a best-effort location: the file it names, else its register row's line. SARIF and Code Quality need a location, so a finding with none points at the register file.

The result schema is provisional v1.

## Correction goal for an agent

`rr ci export-goal` reads `ci-result.json` from the last `rr ci pr` or `rr ci gate` run and writes one task per finding. An agent runner (or a person) can take the list as a goal. It only reads the run record: it applies no fix, runs no check, uses no model or network, and never changes the result or exit code of `rr ci`.

```
rr ci export-goal [--config FILE] [--result FILE] [--format text|json] [--only touched | --all] [--out FILE]
```

* `--result FILE` reads another `ci-result.json` (default: `[ci].out_dir/ci-result.json`). The acceptance command then carries `--out DIR` so the re-run writes there.
* `--only touched` is the default for a `pr` run: findings the change touches, plus findings the tool could not place (the same fail-closed rule as the build). `--all` is the default for a `gate` run: every finding. Findings accepted by the ratchet are never exported.
* Without `--out`, the goal goes to stdout. With `--out FILE`, only that file is written.
* Exit `0` (also for zero findings: a valid empty goal), `2` when the run record is missing, unreadable or not `riskrated-ci/1`, or the config is broken. A run record whose run itself ended in a tool error (exit 2) is still exported, marked `"complete": false`, because its findings may be partial.

Each task has: a stable `id` (`rr-` plus the first 12 hex digits of the finding fingerprint, so the same finding keeps its id across runs; two identical findings in one run get `-2`, `-3`), `step`, `rule` (the gate name), `file` and `line` (best effort, may be null), `row`, `touched`, `blocking`, `evidence` (the finding's message as the check printed it), `must_be_true`, and `acceptance`: the same `rr ci pr --base BASE --config FILE` or `rr ci gate --config FILE` invocation the run used. The goal passes when that command exits 0.

JSON schema `riskrated-ci-goal/1` (field `schema_version`; provisional, like the run record):

```json
{
  "schema_version": "riskrated-ci-goal/1",
  "source": {"run_schema": "riskrated-ci/1", "mode": "pr", "base": "main", "commit": "...",
             "verdict": "FAIL", "complete": true, "riskrated": "0.1.0a6"},
  "selection": "touched",
  "skipped": {"accepted": 0, "not_touched": 19},
  "acceptance": "rr ci pr --base main --config riskrated.toml",
  "tasks": [{"id": "rr-1464cb4f6016", "step": "gates", "rule": "coverage",
             "file": "register.yaml", "line": 70, "row": "SEC-04", "touched": true,
             "blocking": true,
             "evidence": "SEC-04 (score 12): missing validation (functional:) coverage",
             "must_be_true": "...", "acceptance": "rr ci pr --base main --config riskrated.toml"}]
}
```

Example, on a copy of `examples/seatwise` where a branch removed the only scenario that covers `SEC-04` (`rr ci pr --base main`, then `rr ci export-goal`):

```
## Task 1: rr-1464cb4f6016

- Rule: `coverage` (step `gates`)
- Location: `register.yaml:70`
- Register row: `SEC-04`
- Evidence: SEC-04 (score 12): missing validation (functional:) coverage
- After the change: `rr ci pr` no longer reports rule `coverage` for this finding: SEC-04 (score 12): missing validation (functional:) coverage
- Acceptance: `rr ci pr --base main --config riskrated.toml`
```

The text format starts with a header that tells the agent not to weaken a gate or edit the ratchet, baseline or `riskrated.toml` to hide a finding. That is an instruction to the agent, not a control: the base-versus-head config check and CODEOWNERS are the controls. Limits: the goal carries what `ci-result.json` persists (no register row text, no log excerpt); the acceptance command re-runs the whole `rr ci`, not one step. It has been run only locally, on the example project. It has not run in a hosted pipeline `[UNVERIFIED]`.

## Publishing

`rr ci publish github` reads `ci-result.json` and `summary.md`:

- prints `::error file=,line=::` annotations for up to 10 blocking findings (GitHub's per-step limit);
- appends the summary to `$GITHUB_STEP_SUMMARY`;
- with `--comment`, creates or updates one pull request comment (found by its marker) using `GITHUB_TOKEN`.

Publishing is best effort. A pull request from a fork has a read-only token, so a failed comment prints a warning and does not change the verdict. The verdict is the exit status of `rr ci pr`. Do not switch the workflow to `pull_request_target` to get a writable token for forks: that runs with secrets in the context of untrusted code **[INFERENCE]**.

Permissions. The generated workflow grants the pull-request job `pull-requests: write` (for the comment) and `security-events: write` (for the SARIF upload), on top of `contents: read`. Drop the `--comment` flag and the upload step if you want neither; the verdict does not depend on them. SARIF upload needs code scanning enabled for the repository (the template sets `continue-on-error` on that step). The comment is the only network call in `rr ci` (the GitHub API, with `GITHUB_TOKEN`).
Comment adapters for the other platforms are not built. They read the JUnit, SARIF or Code Quality files through their own report features.

### Services, such as a database

`rr ci` does not start a database or any other service. Start them in the job before `rr ci pr`, with your platform's service containers. A GitHub example **[UNVERIFIED: not run]**:

```yaml
    services:
      postgres:
        image: postgres:16
        env: { POSTGRES_PASSWORD: test }
        ports: ["5432:5432"]
        options: >-
          --health-cmd "pg_isready" --health-interval 5s --health-retries 10
    env:
      DATABASE_URL: postgresql://postgres:test@localhost:5432/postgres
```

`needs: publish-gate` only works for a job in the same workflow; a deploy job in another workflow cannot depend on it, so put the gate and the deploy in one workflow or have the deploy workflow run `rr ci gate` itself.

## Adding a platform

A platform needs four things, all in the template: install riskrated (`RISKRATED_INSTALL`), fetch history for `pr`, run `rr ci pr` or `rr ci gate`, and keep `.riskrated/ci/`. The exit status is the verdict, so a template needs no adapter code. Add a template file to `src/riskrated/pipeline/templates/`, register it in `PLATFORMS` in `src/riskrated/pipeline/cli.py`, and the template test checks it.

## Limits

- Findings are read from the text each `rr` command prints. A command that changes its text without keeping the `- item` lines is reported as a single finding that points at its log, not dropped.
- `rr ci` runs the project's test suites through `rr run`. It does not provision services such as databases. Do that in the pipeline before it.
- `touched` is a path and line comparison against the diff. It is not an analysis of what the change does.
- The Markdown summary neutralises links, images, HTML, entities, table breaks and `@mentions` in text taken from the repository, but not GitHub's autolinks: a bare `https://...` URL or an issue reference such as `#123` in a test name or message still renders as a link. Known, low severity (a reviewer can click it; nothing is fetched or sent). JSON, JUnit and SARIF keep the raw text.
- Pipeline files other than GitHub's are untested `[UNVERIFIED]`. The GitHub workflow has not run on GitHub `[UNVERIFIED]`.
