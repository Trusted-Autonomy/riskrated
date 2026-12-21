# RiskRated usage guide

riskrated checks that the risks you say matter are backed by tests that exist and pass, and it finds every compound decision in your code (conditions joined with and/or) and shows which test cases each one needs. You keep a risk register; riskrated re-checks it against your tests on every change. This guide is for an engineer or auditor who has never used it. Run the quickstart (section 1): you will see both gates pass, fail and recover in about 15 minutes.

License: Apache-2.0.

It does not run your end-to-end scenarios, judge whether a test is good, or tell you the register is complete. Green means the register and the tests agree with each other.

riskrated reports evidence against checks you state. It is not a compliance or certification tool. Status: pre-release (0.1.0a3). Reviewed by AI only; no human practitioner has reviewed it. The register schema is provisional v1.

Which language and which checks (static or traced) fit your project: see the [start-here chapter](start-here.md). Terms such as decision, register, layer, lock, run record and ratchet: [glossary](glossary.md).

**Code or model?** Plain code: the same input gives the same output, with no model. That includes every gate and `rr ci`. A model is used in exactly three places, only when you run them, and no gate reads their output: `rr draft` (Claude proposes draft risk rows; sends only the files you allow), the optional `rr draft --domain-check` (asks a TypedAsk Decider server on your own machine, loopback only) and `rr review` (advisory test review by a model service you run yourself, loopback only). Outside those, the only network call is `rr ci publish github --comment`, which posts to the GitHub API with your `GITHUB_TOKEN`.

TypedAsk: a small local service that answers one closed question with a typed answer and a confidence; riskrated ships no server or model. `pip install "riskrated[decider]"` then `rr review setup` installs typed-ask and the open-source Decider server (PyTorch, a large download), downloads a model from Hugging Face, and proves it answers (docs/start-here.md); `pip install "riskrated[typedask]"` adds only the typed-ask library, which can reach or start a server you run.

| Command | What the model does | Counts as evidence? |
|---|---|---|
| `rr draft` | proposes draft risk rows from your code; plain code then checks every path, symbol and quote against the source | no: rows are `provisional`, unscored, ignored by every gate until a person promotes each one. `--provisional` is a deliberate per-run trial that counts drafted rows and marks the output NOT a verdict |
| `rr draft --domain-check` | asks a TypedAsk server on your machine which domain a row belongs to | no: advisory |
| `rr review` | gives an advisory opinion on whether a cited test checks what its row claims | no: advisory only, exit code never 1 |

So in CI (section 6) a red or green result is decided by code alone. A model can help you write the register; it cannot make a check pass.

Technical detail below.

Every command in a code block was run against the small example project described below, from a scratch git checkout (paths and dates shortened). Anything not run is marked **not run**. A test re-runs the quickstart commands on every test run. It does not check this prose.

## 1. Quickstart (about 15 minutes)

You need `rr` installed (section 5) in an environment that also has pytest, with `python` on `PATH` being that environment's Python.

The example is a tiny pricing library: five pytest functions (six tests once one is parametrized), a two-scenario manifest and a four-row register. It lives in the tool's repository at `docs/examples/quickstart`. Copy it outside that repository and make it a git checkout (the run record binds to a commit):

```
cp -R docs/examples/quickstart /tmp/qs && cd /tmp/qs
git init -b main && git add -A && git commit -m "quickstart start"
```

### 1.1 Layout

```
quickstart/
  riskrated.toml          config (strict)
  risk_register.yaml      the register
  pytest.ini              puts src/ on the import path for the tests
  src/shopkit/pricing.py  the code under audit
  tests/test_pricing.py   the verification layer
  functional/scenarios.txt  the validation layer's scenario names, one per line
  .gitignore              ignores .riskrated/ (the run record is per-run, not source)
```

### 1.2 `riskrated.toml`

```toml
schema_version = 1

[project]
name = "shopkit quickstart"

[register]
path = "risk_register.yaml"
format = "legacy-v0"

[gate]
min_score = 12

[[layers]]
name = "verification"
prefix = "pytest:"
kind = "pytest"
description = "unit tests proving the code is built right"

[[layers]]
name = "validation"
prefix = "functional:"
kind = "manifest"
command = ["python", "-c", "print(open('functional/scenarios.txt').read())"]
source = "functional/scenarios.txt"
description = "end-to-end scenarios"

[domains]
PRC = "Pricing"
```

| key | meaning |
|---|---|
| `schema_version` | must be `1` |
| `[project] name` | title in reports. Default: the project directory name |
| `[register] path` | the register, relative to the project root. Required |
| `[register] format` | only `legacy-v0` exists (the default) |
| `[gate] min_score` | rows with `score` at or above this are gated. Default `12` |
| `[gate] require_executed` | `true` makes `rr check coverage` fail when a layer that a gated row cites was not executed by `rr run` (a `manifest` layer is never executed). Default `false` |
| `[[layers]] name` | layer name, unique. Required |
| `[[layers]] prefix` | citation prefix, must end in `:`. No prefix may start another. Required |
| `[[layers]] kind` | `pytest` (tests collected with `<command> --collect-only -q`) or `manifest` (a command that prints one scenario name per line). Required |
| `[[layers]] command` | `pytest`: default `python -m pytest`. `manifest`: required. Runs in the layer's `root` |
| `[[layers]] root` | directory the command runs in, relative to the project. Default `.` |
| `[[layers]] source`, `description` | free text shown in reports |
| `[domains]` | domain code to label; section titles and order in the matrix and report |
| `[domains.CODE] definition`, `[draft] domains` | what a domain means to `rr draft`, and which domains it may use |

Paths must be relative and stay inside the project. Unknown keys are errors (exit 2), so a typo cannot quietly weaken a gate. All keys, including `[report]`, `[matrix]`, `[run]`, `[mode]`, `[baseline]`, `[ratchet]`, `[scoring]`, `[profile]`, `[requirements]`, `[tracing]`, `[vv]` and `[data]`: the docstrings of [`src/riskrated/config.py`](../src/riskrated/config.py) and [`src/riskrated/assurance/settings.py`](../src/riskrated/assurance/settings.py).

The manifest layer here reads a text file. In a real project the command usually prints the scenario names of an end-to-end runner. `rr` never runs a manifest layer's scenarios (section 8).

### 1.3 The register

`risk_register.yaml` is a YAML list. One row:

```yaml
- id: PRC-02
  domain: PRC
  description: A discount outside 0 to 100 percent produces a negative or inflated total.
  likelihood: 3
  impact: 5
  score: 15
  status: covered
  covering_tests:
    - "pytest:tests/test_pricing.py::test_discount_outside_0_to_100_is_refused"
    - "pytest:tests/test_pricing.py::test_full_discount_gives_zero_not_negative"
    - "functional:checkout_with_discount_code"
```

* `id`: unique, non-empty. `score`: required non-negative integer, written by a person (here likelihood times impact). A missing or non-integer score is an error: the old tool read a missing score as 0 and silently exempted the row. Everything else is optional.
* Bands: CRITICAL 20 and up, HIGH 12 to 19, MEDIUM 6 to 11, LOW 5 and under. The four rows: PRC-01 (20), PRC-02 (15), PRC-03 (8), PRC-04 (4).
* `covering_tests`: citations, each starting with a layer prefix. `pytest:` is the node id (`path::function`, `path::Class::method`, or `path` for a whole file). `functional:` is a scenario name exactly as the manifest prints it. Prefix match is exact and case-sensitive. A parametrized test may be cited by its base name.
* **Coverage rule.** A row with `score >= min_score` must cite at least one entry in **every** layer. PRC-01 and PRC-02 are gated and cite both layers. PRC-03 (8) and PRC-04 (4) are below 12, so they are not gated.
* **Provisional rows.** A row with `status: provisional` is a model-drafted row written by `rr draft apply`. It needs no `score`, and no gate, report, matrix or check counts it. Every `rr` command that loads the register prints one line naming them, and `rr register render` lists them in their own table. To promote a row, set its `score` and remove `status: provisional`. To try the gates first without editing the register, put `--provisional` before the command (`rr --provisional check coverage`, optionally with `--provisional-score N`; default `min_score`). Those rows then count as rows. A row with no score gets the trial score, one flat number that is not a rating; a row with a score you wrote keeps it. `rr register provisional-report` lists every provisional row with both scores and flags where they disagree with the gate (docs/how-it-drafts.md). Every output says `PROVISIONAL RUN ... Not a verdict`, and the run record is marked so a run without the flag refuses it.

### 1.4 `rr run`

`rr run` runs every `pytest` layer's suite and writes the run record, `.riskrated/run-record.json`. The gates refuse a verdict without a current record.

```
$ rr run
verification: passed -- 6 passed in 0.05s
validation: not-run -- manifest layer: scenarios are listed, not executed, by the gate
Wrote /private/tmp/qs/.riskrated/run-record.json
```

Exit 0 unless a suite failed (then 1). When a layer fails, `rr run` lists the names of the failed tests under its line (the first 20, then `and N more failed tests`); the record keeps up to 200 ([how the record stores them](how-it-checks-coverage.md#the-run-record)). When `rr` cannot read names from the runner's output it says `failing test names are not recorded (names_not_parseable)`. If the suite cannot start at all (for example `pytest` is missing from the Python that `rr` uses), the line reads `verification: failed -- (summary line not found -- see raw output)` and gives no cause. Run `python -m pytest` yourself with the same `python` to see it. Under `rr ci` the cause is in `.riskrated/ci/logs/gates.log` (observed: `No module named pytest`).

Limit: the `validation` line says `not-run` and stays that way. A `manifest` layer lists scenario names. It never runs them.

### 1.5 `rr check coverage` and `rr check trace`

```
$ rr check coverage
V&V coverage gate: PASS (listed, not executed: validation) -- every HIGH/CRITICAL risk cites a test in each required layer.
$ rr check trace
V&V traceability check: 4 risk-register rows, 6 collected pytest tests, 2 functional scenarios

No dead references -- every covering_tests citation resolves to a real, currently-collectible test or registered scenario.
```

Both exit 0. `rr check trace` also prints an `Unscoped test files (0)` line (informational, never a failure) that is shortened out of the output above. The `PASS` of `rr check coverage` means the scenario is *listed*, not that it ran or passed: the manifest layer is only a name list (section 8). Without `rr run` first they fail closed (exit 1):

```
$ rr check coverage
rr: FAIL: no run record at /private/tmp/qs/.riskrated/run-record.json (run `rr run` first)
run record check FAILED -- the verdict above is not valid evidence
```

A stale record behaves the same way, and the gate still prints its own `PASS` line after the `rr: FAIL: run record is stale` line (observed). The last line, `run record check FAILED`, is the verdict. Do not read the `PASS` above it.

### 1.6 Make a gate fail, then fix it

**Remove a citation.** Delete `- "functional:checkout_with_discount_code"` from PRC-02, then:

```
$ rr run && rr check coverage
V&V coverage gate: FAIL
  - PRC-02 (score 15): missing validation (functional:) coverage
```

Exit 1. Put the line back, `rr run`, and it passes. Required layers and rows come from `[[layers]]` and `[gate].min_score`.

**Rename a test.** In `tests/test_pricing.py` rename `test_full_discount_gives_zero_not_negative` to `test_full_discount_is_zero`, `rr run`, then:

```
$ rr check trace
DEAD REFERENCES (1) -- the register cites evidence that doesn't exist:
  - PRC-02: dead pytest reference 'pytest:tests/test_pricing.py::test_full_discount_gives_zero_not_negative' -- no such test is currently collectible (renamed, deleted, or never existed)
```

Exit 1. `rr check coverage` still passes: it only counts that something is cited. Fix the citation, then `rr run` again.

**Edit after the run.** A change to the config, the register, a tracked file or an untracked non-ignored file after `rr run` makes the record stale and the gates red:

```
rr: FAIL: run record is stale: register hash differs from the current register
rr: FAIL: run record is stale: the working tree changed after the run (modified, added or deleted files differ from what `rr run` saw); run `rr run` again
```

### 1.7 Render, matrix, report

```
$ rr register render                          # the register as tables by band
$ rr matrix --report-version 0.1.0
Wrote /private/tmp/qs/docs/audits/traceability-matrix-2026-10-25.md
$ rr report --report-version 0.1.0
Wrote /private/tmp/qs/docs/audits/vv-compliance-audit-report-2026-10-25.md
```

`rr matrix` and `rr report` re-run the suites and gates (`rr report` also rewrites the run record) and write dated Markdown working papers to `docs/audits` (`[report] out_dir`). Each carries the tool version, git SHA and SHA-256 of the config and register. `--report-version` is required. They do not invalidate the run record. The report uses the first adopter's legacy V&V format: override with `--title` and `--slug`, scope with `--domains PRC`. Do not commit a `--skip-tests` report as evidence: it is marked NON-EVIDENTIAL and refused in CI.

These are working papers, not audit-grade evidence. Known limits of the generated files:

* The report is titled "Risk-register coverage report" (`--title` overrides it; `--legacy-title` restores the old title "V&V Compliance Audit Report", which overstated the content). A row says `CLOSED` when every layer it cites was executed by `rr run`. A row that cites a layer `rr run` only lists (a `manifest` layer) says `covered (cited, not executed)`. The coverage PASS line and `rr check all` name those layers: `PASS (listed, not executed: validation)`. To make that a failure, pass `rr check coverage --require-executed` or set `[gate] require_executed = true`. The report is not a compliance statement.
* The Validation column lists scenario names that `rr` never ran.
* The report says "Working Tree State at Run Time: DIRTY" after `rr matrix` has written its own output file (observed: clean tree, `rr matrix`, `rr report`, DIRTY). It is a known defect; the output does not say why.
* The report does not list provisional rows (section 1.3).
* The report carries the SHA-256 of the config and register (observed). A red-team review found no run-record or source-file hash in it.
* `rr register render` shows the `Current coverage` column as `None` for every row, and a `Residual` column with `covered` or `open`. The `None` is a known display defect (observed on the quickstart); read `Residual` and run `rr check coverage` instead.

## 2. Day to day

| You want to | Run |
|---|---|
| Run suites, write the run record | `rr run` |
| Every gated risk cites every layer | `rr check coverage` |
| Every citation points at a real test | `rr check trace` |
| All gates | `rr check all` |
| Matrix, report | `rr matrix --report-version V`, `rr report --report-version V` |
| Run what CI runs, on a pull request or on the whole repository | `rr ci pr` or `rr ci gate` (section 6) |

**Adding a risk.** Append a row with a unique `id` and a `score`. At or above `min_score`, cite at least one existing test per layer. Run `rr run && rr check coverage && rr check trace`. A row you cannot yet cover is a finding to record, not to hide by lowering its score.

**Scoring.** `score` is read as written; the default is likelihood times impact. The opt-in impact-led model (`[scoring] model = "impact-led-v2"`) lets likelihood raise the tier by one and never lower it. Your rubric for likelihood and impact is yours: riskrated does not know what your 5 means.

| gate | red means | fix |
|---|---|---|
| `rr check coverage` | a gated row has no citation in some layer | cite a real test in that layer, or write it |
| `rr check trace` | a citation points at a test or scenario not currently collected (renamed, deleted, import error, typo). Covers **all** rows | correct the citation or restore the test |

Both are red with a stale or missing run record. A red gate is a real gap or a stale run, not a flaky tool.

**Keep the register honest.** Unscoped test files (listed by `rr check trace`, never a failure) are leads: tested behavior with no risk row may be an unregistered risk. Do not cite an unrelated real test to turn a gate green: both gates pass on that. Review register changes in pull requests like code.

| output | path | commit it? |
|---|---|---|
| run record | `.riskrated/run-record.json` (`[run] record`) | no. `rr` does not write a `.gitignore`: add `.riskrated/` yourself, or `git status` shows it as untracked |
| matrix and report | `docs/audits/` (`[report] out_dir`) | your call; dated working papers |

**The CI rule.** Between `rr run` and the gates, nothing may modify tracked or non-ignored files: the record hashes them, so a formatter, code generator or build step that writes into the tree turns the gates red. Run such steps before `rr run`, or write to ignored paths.

| exit | meaning |
|---|---|
| 0 | pass |
| 1 | a gate failed (including a missing or stale run record) |
| 2 | configuration, register or run-record error, usage error, or internal error (the tool is broken, not the target) |
| 3 | reserved, never returned today |

## 3. Adopting on an existing repo

A first run on an existing project usually finds gaps. Two options.

**Staged mode.**

```toml
[mode]
stage = "report-only"
```

Findings are printed, gates exit 0 (observed with PRC-02's validation citation removed: `stage report-only: findings reported, build not failed`). The verdict is honest; only the exit code changes. Switch to `"enforce"` (the default) when gaps are fixed or accepted. Do not leave a project on `report-only` and call it gated.

**Baseline and ratchet.** Record today's findings as accepted debt:

```
$ rr ratchet init --reason "adopting" --accepted-by "Q Tester"
Wrote /private/tmp/qs/riskrated.ratchet.json: 1 finding(s) accepted as the starting point
```

After that `rr check all` is green with the known findings (shown `[accepted by ratchet]`), fails on any **new** finding, and fails when an accepted finding was fixed but is still listed. The ratchet only shrinks:

```
  - ratchet is stale: accepted finding no longer present, run `rr ratchet update` to lock in the gain: coverage: PRC-02 (score 15): missing validation (functional:) coverage
rr check all: RED (stage enforce)
$ rr ratchet update
Wrote /private/tmp/qs/riskrated.ratchet.json: 1 resolved finding(s) removed, 0 remain
```

`rr baseline update|diff` and `rr check baseline` record the *policy* the gates run under (threshold, layers, mode, ratchet), so lowering `min_score` or switching to report-only shows in review. `rr baseline update` wrote `riskrated.baseline.json` on the quickstart (run). Commit it: without it, a pull request that deletes a gated row passes (observed: `rr ci pr` printed PASS); with it, the same pull request fails with `[loosening] rows: row removed: PRC-02` (observed). `rr check all` also runs the scoring checks.

Limit: the ratchet is a list of finding names in a file, with a reason and an `accepted_by` string you typed. It is unsigned, has no date or expiry, and is not audit-grade evidence. Waivers are not built. The same goes for the run record, the matrix and the report: they are working papers for a reviewer, not signed evidence.

Under `stage = "report-only"`, `rr check all` ends `rr check all: GREEN (stage report-only)` even when `FAIL` lines are printed above it (observed). Read the lines above it. `GREEN` there means the exit code is 0, not that the checks passed.

`rr ci` (section 6) honours both: with `stage = "report-only"` it reports and exits 0 (the result says `REPORT-ONLY`; in `rr ci pr` the stricter of the base ref's and the pull request's stage applies, and a loosening is a blocking `[ci-config-loosened]` finding), and findings the ratchet has accepted are shown but never fail a pull request. A sensible rollout is report-only on the first pull requests, then `rr ratchet init`, then `enforce`.

## 4. Optional modules

Separate from the two gates; none is in the quickstart. Python unless said otherwise.

| Module | What it does |
|---|---|
| `rr ci` | runs the checks in your pipeline: `rr ci pr` on a pull request (labels each finding touched or not touched by the diff, fails on touched ones), `rr ci gate` before a release (whole repository). Writes JSON, Markdown, JUnit and SARIF; `rr ci publish github` posts annotations and one pull request comment. Plain code, no model. Section 6 |
| `rr map` | finds tests that exercise a row's code, including uncited ones. A lead, never evidence; never edits the register. Static, opt-in dynamic mode |
| `rr scan` | finds multi-condition decisions and the test vectors MC/DC needs (see [glossary](glossary.md#mcdc)); `--check\|--update\|--impact` keeps a reviewed [lock](glossary.md#lock) and flags drift. Static analysis: Python, Rust, TypeScript, C, C++, Go, Java, Kotlin. Quickstart: `rr scan decisions src --summary` reported 1 decision, 3 required vectors, exit 0. Limits below |
| `rr trace` | runs your tests with probes on each decision and records which condition combinations they produced. Python, Rust, TypeScript, C, C++, Go, Java, Kotlin (one language per run, per [languages.md](languages.md)). The trace gate has no waivers: a decision the tracer cannot probe safely (for example inside a C macro or `assert(...)`, or a merged `ok = a && b; if (ok)` whose read is not the next statement) stays red ("not traceable"). The quickstart's `apply_discount` had a chained comparison and was red in the trace gate (observed under `rr ci`, before chained comparisons became traceable on 2026-12-16) |
| `rr vv` tags | a comment (`# vv: row:PRC-02`) says a test is evidence for a row, requirement or decision. `rr vv scan\|check\|compare\|trace`, `rr check vv`. Tags read in Python, Rust, TypeScript; reachability check Python only (Rust and TypeScript reported as not assessed) |
| `rr plan`, `rr report --standard nist-ssdf` | editable coverage plan, failing stubs, *proposed* rows; evidence against clauses. Never evidence itself. Pack is an **unreviewed draft; every mapping UNVERIFIED**. Not run for this guide |
| `rr check data-map` | checks declared data classes, systems, AI vendors and flows; scans Python for undeclared AI processors. Needs `[data]` (without it: exit 2). Not in `rr check all` |
| `rr draft` | a model proposes rows from your code, each checked against the source; writes `register-proposals.yaml` (`proposed`, `not-evidence`, no rating until `rr draft show --reveal`) with a `coverage` ledger of what was and was not read. Nothing is sent unless you grant paths (`--allow`). Before running it on regulated or personal data, read [how-it-drafts.md](how-it-drafts.md#before-you-run-it-on-regulated-code): the scrubber removes dates of birth, medical record numbers and health ids only when a label word precedes them, does not remove names, addresses or diagnoses, and `rr draft` never reads the data map. `rr draft plan` (no model call) and `--dry-run` show the requests, size and what is left out. `--all` reads everything; `--resume RUN_ID` continues a stopped run. Providers: `file`, `anthropic-api`, `claude-cli`. Not measured: how many proposals are real, the live `anthropic-api` path, whether `claude -p` terms allow this use |
| `rr review` | advisory model answer on whether each cited test checks what the row claims. Off unless a `[review]` table exists. Never gates, never changes a score |

Limits of `rr scan` (current behaviour, not fixed):

* It loads `riskrated.toml` from the scanned directory (else the working directory) when there is one; `--config FILE` names another. Folders it skips and how to allow-list: [folders.md](folders.md).
* A language that is not enabled, or has no analyzer (Erlang, C#, SQL), gives `0 compound decisions in 0 files` plus a line `N source files not analysed: ...`; `rr scan decisions` exits 0, `rr scan --check` fails for a language that has an analyzer but is not enabled. That is not a clean result. Run `rr draft languages` to see what is in your tree, and pass `--languages`.
* A `kind = "manifest"` layer is the only route for a language without a test adapter (for example Go: `go test -list`). It checks that the scenario is listed, not that it ran or passed (section 8).

**Not built yet:** a measured miss rate for Rust and TypeScript, JavaScript analysis, signed human-only waivers, discovery rule packs, the pull-request reviewer, local models. `rr --help` lists every command group. See [commands.md](commands.md).

## 5. Installing into a project

You need Python 3.11 or newer, `uv` or `pip`, and a git checkout of the target (the run record binds to `git rev-parse HEAD`; non-git gets a warning locally and a failure in CI). riskrated is on PyPI: `pip install riskrated`, with extras such as `pip install "riskrated[rust]"`.

### 5.1 Pin the version

For CI and reproducible runs, pin the exact version: `pip install "riskrated==0.1.0a3"`; hash pinning with `pip install --require-hashes` is possible. A bump is a reviewed change: edit the version in a pull request and merge it like any dependency change.

Alternative (a mirror, or a pinned git commit): depend on the full 40-hex commit SHA, never a branch or tag (a branch moves; a tag can be moved).

```toml
[project.optional-dependencies]
vv = ["riskrated @ git+https://github.com/Trusted-Autonomy/riskrated.git@<40-hex-sha>"]

[tool.hatch.metadata]
allow-direct-references = true   # only if the target builds with hatchling
```

Or put the same `riskrated @ git+...@<40-hex-sha>` line next to `"pytest>=8"` in your existing `dev` extra. Without `allow-direct-references`, a hatchling build fails (observed): `ValueError: Dependency #1 of option `vv` of field `project.optional-dependencies` cannot be a direct reference unless field `tool.hatch.metadata.allow-direct-references` is set to `true``. Other build backends have their own rule. pytest must be in the same environment as `rr`.

**Not exercised** against the GitHub repository itself. What was run: `pip install -e ".[vv]"` with a `git+file:///...@<full-sha>` URL to a local clone from a hatchling project, with and without the flag. It installed `riskrated 0.0.1` with the flag and failed with the error above without it. Only the transport differs.

### 5.2 Read access for a developer (only for a fork or mirror that needs authentication)

PyPI and a public clone need none of this. For a fork or mirror that needs authentication, each developer creates their own fine-grained personal access token: resource owner `Trusted-Autonomy`, repository `riskrated` only, permission Contents read-only, expiry 90 days or less. Store it in the git credential helper (macOS: `git config --global credential.helper osxkeychain`); the first `pip install` prompts for username and token. Never put a token in a file, shell history, chat or commit. SSH works too: `git+ssh://git@github.com/Trusted-Autonomy/riskrated.git@<40-hex-sha>`. (**Not run.**)

### 5.3 Read access for CI (GitHub Actions; only for a fork or mirror that needs authentication)

Create repository secret `RISKRATED_READ_TOKEN`: a machine-owned token (GitHub App installation token or machine account) with Contents: read on `riskrated` only, not a person's. (**Not run.**)

```
gh secret set RISKRATED_READ_TOKEN --repo <owner>/<repo>
```

The install step (section 6) passes the token to git through `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_0` / `GIT_CONFIG_VALUE_0` on that one step, as a `url.<...>.insteadOf` rewrite. Nothing is written to a git config file. The step fails loudly if the secret is empty. Fork pull requests get no secrets, so the install fails for them. That is by design: do not use `pull_request_target`.

### 5.4 Verify the install

```
$ rr --version
riskrated 0.1.0a3
```

### 5.5 Hand someone an alpha today (offline bundle)

riskrated is pure Python, so the package is one wheel (`py3-none-any`, about 0.8 MB). Nothing is compiled. The only compiled parts are the tree-sitter wheels the language extras pull from PyPI. A bundle holds the riskrated wheel plus every dependency wheel for one OS, CPU and Python minor version, so the tester needs no network and no repository access:

```
scripts/build_alpha_bundle.sh [OUT_DIR]        # on the build machine; needs uv and PyPI access once
tar xzf riskrated-alpha-<version>-<os>-<arch>-py<x.y>.tar.gz && cd riskrated-alpha-* && ./install.sh
```

**Ubuntu 24.04 (for example a VDI).** It ships Python 3.12. Cross-build from any machine:

```
RR_TARGET=linux-x86_64 RR_PYTHON=3.12 scripts/build_alpha_bundle.sh      # or RR_TARGET=linux-aarch64
```

`./install.sh` makes a virtual environment. On Ubuntu that needs the `python3-venv` package. If it is missing, the script unpacks the wheels into the target folder and writes a `bin/rr` launcher instead, so it needs no `sudo` and no `pip`. Either way: `~/riskrated-alpha-venv/bin/rr --version`. Check the CPU first (`uname -m`: `x86_64` or `aarch64`).

Give the tester the `.tar.gz` and its `.sha256` (`sha256sum -c`). Build one bundle per platform the tester uses. The bundle holds `LICENSE` and `NOTICE` (Apache-2.0), `README.md`, `docs/` and `examples/`, so the tester needs no repository; plans and validation records are left out. The bundle contains the source (a wheel is Python source), so it is a way to share the code, not to hide it. The tester still needs the tools for the part they use: `pytest`, `cargo`, Node 23.6+, a C compiler, or the `claude` CLI for `rr draft`.

Run: the build; an offline install of the macOS arm64 bundle (Python 3.13) with `rr --version` and a Rust decision scan; and the Ubuntu x86_64 bundle in an `ubuntu:24.04` container (Python 3.12.3, emulated amd64 on an Apple machine) by both install routes (no `python3-venv`, then with it), each with `rr --version` and a Rust decision scan. Not run: a real VDI, `aarch64` Linux, Windows, and any tracing on Ubuntu **[UNVERIFIED]**. A compiled single-file binary (Nuitka or PyInstaller) was not built.

Contributors: `uv sync --extra dev` then `uv run rr --help`.

## 6. Automated QA in CI

Two ways. Use `rr ci` (6.1) unless you want to own every step. 6.2 is the same gates written by hand.

### 6.1 `rr ci`: a report on every pull request and a gate before you publish

License: Apache-2.0.

`rr ci` runs riskrated's checks in your pipeline and reports them in the formats pipelines read. Everything it does is plain code. **No model runs in `rr ci`, and nothing in it can turn a red check green.** The only network call is `rr ci publish github --comment`, which posts to the GitHub API with your `GITHUB_TOKEN`. `rr draft` is a separate, manual command and is not one of the steps (`[ci].extra_steps` can add any `rr` command line, so do not add `draft` there: a pipeline should not send code to a model).

| Job | Command | Runs on | Fails the build on |
|---|---|---|---|
| Pull request report | `rr ci pr` | every pull request | an unaccepted finding the change touches, or one the tool cannot place (`[ci.pr] fail_on = "touched"`, the default; `any` and `none` also exist) |
| Publish gate | `rr ci gate` | push to main, a tag, a manual run, before a deploy | any finding the ratchet has not accepted |

"Touched" means the finding names a register row whose implementation or covering-test files are in the diff (or whose register lines changed), or names a changed file. A finding that names no row and no file counts as touched, so a problem the tool cannot locate fails closed.

Steps it runs, each an `rr` command you can also run by hand: `rr run`, then `rr check all --ci`, plus `routes`, `authz`, `mutation`, `data-map`, a decision-drift scan, a control-baseline comparison against the base branch, and `vv`, each only when its table is in `riskrated.toml`. The full table is in [ci/rr-ci.md](ci/rr-ci.md#the-steps).

**Minimum config.** `rr ci` needs a `riskrated.toml` and a register. A `[scan]`-only config from the start-here chapter is not enough: without them `rr ci pr` exits 2 with `config not found: riskrated.toml`, then `schema_version must be 1`, then `[register] needs path`, then `register has no rows` (a reviewer hit all four in turn). This is the smallest config that ran here (a one-row register, one pytest layer; `rr ci pr` and `rr ci gate` both printed PASS):

```toml
schema_version = 1

[register]
path = "risk_register.yaml"

[[layers]]
name = "tests"
prefix = "pytest:"
kind = "pytest"
```

```yaml
- id: R-01
  description: f adds one.
  score: 15
  status: covered
  covering_tests:
    - "pytest:tests/test_m.py::test_f"
```

A working full example to copy is `docs/examples/quickstart` (section 1). Terms: [register](glossary.md#register), [layer](glossary.md#layer), [ratchet](glossary.md#ratchet).

**Set it up (GitHub, about 10 minutes):**

```
rr ci template github --out .github/workflows/riskrated.yml
```

1. Make riskrated installable in CI: set the repository variable `RISKRATED_INSTALL` to your install command (section 5, for example `pip install "riskrated==0.1.0a3"`; an organisation may instead use a mirror or a pinned git URL). The template runs that variable as a shell command, and a repository variable is not secret. It cannot install from a repository that needs a token. In that case edit the template's install step to use the token pattern of section 6.2 (secret, `GIT_CONFIG_COUNT` rewrite). The template also installs nothing of your project: add your own dependency install (for example `pip install -e ".[dev]"`) to the same step. It pins Python 3.13: change `python-version` to yours.
2. Keep `.riskrated/` in `.gitignore`. The run record is bound to the files on disk. `rr` does not write the `.gitignore` for you.
3. Commit a baseline: `rr baseline update`, then commit `riskrated.baseline.json`. It is a setup step, not an extra. Without it a pull request that deletes a gated row gets PASS (observed). With it the same pull request fails with `[loosening] rows: row removed` (observed).
4. Services your tests need (a database, say) must start in the pipeline before `rr ci`. It runs your suites through `rr run` but does not provision anything. For GitHub, add a `services:` block to the job (snippet below).
5. The pull request job needs full history (`fetch-depth: 0`); a shallow clone has no merge base and the run exits 2.
6. Roll out gently on an existing repo: `[mode] stage = "report-only"` or `rr ratchet init` first (section 3), then enforce.
7. Make the job a required check only when it is green, or red only for findings you accept.

A database service for the workflow (`[UNVERIFIED]`: not run on GitHub; the keys are GitHub's documented ones). Add it to the job, beside `steps:`, and give your tests the URL through `env:`:

```yaml
jobs:
  pull-request:
    services:
      postgres:
        image: postgres:16
        env:
          POSTGRES_PASSWORD: postgres
        ports: ["5432:5432"]
        options: >-
          --health-cmd "pg_isready -U postgres"
          --health-interval 5s --health-timeout 5s --health-retries 10
    env:
      DATABASE_URL: postgresql://postgres:postgres@localhost:5432/postgres
```

Another workflow (a deploy) cannot say `needs: publish-gate` across files: put the deploy job in the same workflow file, or have the deploy workflow run `rr ci gate` itself.

**Known limits (current behaviour, not fixed):**

* **Under report-only, `rr check all` prints `GREEN` beside `FAIL` lines.** Read the findings, not the colour word. The `rr ci` result says `REPORT-ONLY`.
* **The drift step (`[ci.scan]`) needs `root` to be the directory that holds `riskrated.decisions.lock.json`.** For a lock at the project root, write `root = "."`. With `root = "src"` and the lock at the root, the step exits 2 (observed: no lockfile found).
* **A failed run does not show its cause.** If the suite cannot start (for example `pytest` is not installed in the Python that `rr` uses), `rr run` prints only `verification: failed -- (summary line not found -- see raw output)`. Under `rr ci`, the cause is in `.riskrated/ci/logs/gates.log` (observed: `No module named pytest`). Upload that directory as an artifact (the template does). For `rr trace run` it is in `.riskrated/evidence/<run>/logs/plain.log`.
* **`CLOSED` in the generated matrix and report** means covered and every cited layer was executed. `covered (cited, not executed)` means a test is named but a layer was only listed (section 1.7).

**Adding MC/DC tracing to `rr ci`.** The trace step is not built in. Add it through `extra_steps`, after you have run `rr scan --update --reviewer NAME --config riskrated.toml --include 'src/**/*.py' .` and committed `riskrated.decisions.lock.json`:

```toml
[ci]
extra_steps = ["trace run --pythonpath src --allow-untagged-tests"]
```

Observed on the quickstart: the step ran, and its finding showed on the result as `trace run` with no file or register row (`not traceable: chained comparison`, seen before chained comparisons became traceable on 2026-12-16). The ratchet accepted the other finding of that run (`req-links`) but not this one, so `rr ci gate` stayed red after `rr ratchet init`. The trace gate has no waivers: a decision inside a macro, `assert(...)`, an `ALL_CAPS(...)` operand, or a merged assignment that is not provably the next use stays red until the code changes.
 Pass `--config riskrated.toml --include 'src/**/*.ext'` to every `rr scan` you run by hand (section 4).

Other platforms: `rr ci template` lists `gitlab`, `circleci`, `buildkite`, `azure`, `bitbucket`, `jenkins`, `codebuild` and `generic`. The exit status is the verdict, so the templates need no adapter code.

```toml
[ci]
formats = ["json", "md", "junit", "sarif"]   # also "gitlab-codequality"
[ci.pr]
fail_on = "touched"                          # touched | any | none
[ci.gate]
fail_on = "any"                              # any | none
```

Output goes to `.riskrated/ci/`: `ci-result.json` (always), `summary.md`, `junit.xml`, `results.sarif`, and one log per step. `rr ci publish github [--comment]` prints annotations for up to 10 blocking findings, appends the summary to the job summary and creates or updates a single pull request comment. A fork's read-only token makes the comment fail with a warning; the verdict is still the exit status of `rr ci pr`.

Exit codes are the same as everywhere: `0` clean, `1` blocking findings, `2` the tool or its configuration is broken (never read as a pass).

Status: the GitHub template was written against GitHub's documented behaviour and has not run on GitHub; the other platforms' files are untested **[UNVERIFIED]**. The result schema is provisional v1. One adopter ran `rr ci` locally: [case-studies/backend-service-adoption.md](case-studies/backend-service-adoption.md). Full reference: [ci/rr-ci.md](ci/rr-ci.md).

Not built: a pull request reviewer that uses a model. Today the pull request comment is a deterministic summary of the checks.

### 6.2 The same gates, written by hand

A GitHub Actions job modelled on the `vv-gates` job in the first adopter's `ci.yml`. **This job was not run** (it needs the private repository and the secret); the commands were run locally as shown above. The empty-secret guard was run as a shell snippet and printed the error. Adapt paths, install line and services.

```yaml
name: V&V gates
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read

jobs:
  vv-gates:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
          cache: pip
      - name: Install project dev deps and riskrated
        id: install
        env:
          RISKRATED_READ_TOKEN: ${{ secrets.RISKRATED_READ_TOKEN }}
        run: |
          if [ -z "$RISKRATED_READ_TOKEN" ]; then
            echo "::error::secret RISKRATED_READ_TOKEN is not set; cannot install riskrated"
            exit 1
          fi
          export GIT_CONFIG_COUNT=1
          export GIT_CONFIG_KEY_0="url.https://x-access-token:${RISKRATED_READ_TOKEN}@github.com/.insteadOf"
          export GIT_CONFIG_VALUE_0="https://github.com/"
          pip install -e ".[dev,vv]"
      - name: Run suites and write the run record
        if: always() && steps.install.outcome == 'success'
        run: rr run
      - name: Coverage gate
        if: always() && steps.install.outcome == 'success'
        run: rr check coverage
      - name: Traceability gate
        if: always() && steps.install.outcome == 'success'
        run: rr check trace
      # Optional. Needs a [data] table. --as-of fixes the date, for old commits.
      # - run: rr check data-map
      # Optional. Counts only, never fails on its own.
      # - run: rr scan decisions src --summary
```

Notes:

* **Fail closed.** In CI (a list of CI environment variables, or `--ci`) a missing run record fails, a record with no git SHA fails, and `--allow-missing-run` is refused (`rr: error: --allow-missing-run is rejected because CI was detected (a missing run record must fail in CI)`, exit 2). `rr matrix --skip-tests` and `rr report --skip-tests` are refused too.
* A failing gate is a real gap, not a flaky tool. The message names the row.
* **Do not make the job a required check** until known gaps are fixed or accepted (the ratchet, section 3). The first adopter's job is deliberately red for the same reason, with no `continue-on-error`.
* `rr check data-map` ages vendor approvals against today (UTC). `--as-of YYYY-MM-DD` gives a past commit the answer it would have had.
* If your tests already run in another job, use `rr run` there in place of the plain `pytest` step.
* **Time.** The PR-gate target on the first adopter's server is under 10 minutes: a target, not a measurement. The quickstart's `rr run` takes about 0.4 seconds. The drift scan on a 450-decision non-public code base took about 1.3 seconds (measured by someone else, not re-measured). Install and checkout were not measured.

## 7. Troubleshooting

Messages are copied from runs against the quickstart unless noted.

| Message (exit) | Cause | Fix |
|---|---|---|
| `rr: FAIL: no run record at .../run-record.json (run `rr run` first)` (1) | No record: fresh checkout, `.riskrated/` deleted, or CI skipped `rr run` | `rr run`. Locally `--allow-missing-run` forgives it (output non-evidential); in CI it is refused |
| `rr: FAIL: run record is stale: register hash differs ...` (also `config hash differs`, `the working tree changed after the run`) (1) | Config, register or a tree file changed after `rr run` | `rr run` again. In CI, run generators and formatters before `rr run` |
| `rr: error: unknown key(s) in [gate]: min_scor (allowed: min_score)` (2); top level: `riskrated.toml: unknown top-level key(s): gate2 (allowed: ...)` | Misspelled or unsupported key; errors on purpose | Fix the spelling; the message lists allowed keys |
| `rr: error: riskrated.toml: invalid TOML: Cannot declare ('gate',) twice` (2) | Same table written twice | Merge them |
| `rr: error: .../risk_register.yaml:20: PRC-02: `score` must be a non-negative integer, got 'high'` (2) | Malformed row; messages carry file and line | Fix the row |
| `rr: error: config not found: riskrated.toml` (2) | Wrong directory | `cd` to the project, or `--config path/to/riskrated.toml` (`--root` sets the root) |
| `PRC-02: dead pytest reference '...' -- no such test is currently collectible` (1) | Renamed, deleted, mistyped, or its file failed to import | Fix the citation or restore the test. If pytest printed a collection warning on stderr, fix the import error first |
| `PRC-02 (score 15): missing validation (functional:) coverage` (1) | Gated row has no citation in that layer | Cite a real scenario or test in that layer |
| `rr: error: --allow-missing-run is rejected because CI was detected` (2) | `CI=true` or similar is set | Remove the flag; `rr run` first |
| `::error::secret RISKRATED_READ_TOKEN is not set; cannot install riskrated` (job 1) | Secret not set, or a fork PR (no secrets) | Set it (5.3). For forks, expect the failure |
| `fatal: could not read Username for 'https://github.com': terminal prompts disabled`, then pip `Failed to build 'riskrated' when git clone ...` | No git credentials for the private repo (observed with credentials disabled; also a CI step without the `insteadOf` rewrite) | Developer: token and credential helper (5.2). CI: check the install step passes the token |
| `remote: Repository not found.` (pip 1) **Not observed here** | GitHub's privacy answer when a token cannot see a private repo: wrong owner, repo not selected, token expired, no Contents: read | Recreate the token (5.2) or give the machine token access. Check the 40-hex SHA exists |
| `ValueError: ... cannot be a direct reference unless ... allow-direct-references` | Hatchling target, flag missing | Add `[tool.hatch.metadata] allow-direct-references = true` |
| `verification: failed -- (summary line not found -- see raw output)` (1), or `layer 'verification': ... exited 1 and collected nothing usable` (2) | The suite could not start, most often `pytest` is missing from the `python` that `rr` uses (observed: `No module named pytest`) | Run `python -m pytest` with that same `python`. Install pytest there, or put the right interpreter first on `PATH`. Under `rr ci`: `.riskrated/ci/logs/gates.log`. For `rr trace run`: `.riskrated/evidence/<run>/logs/plain.log` |
| `rr scan` prints `0 compound decisions in 0 files` (0) | Language not enabled (the next line names it), no analyzer (Erlang, C#, SQL), `--include` matched nothing, or `riskrated.toml` not loaded | `rr draft languages`, then `--languages`, `--config riskrated.toml`, `--include 'src/**/*.ext'` (section 4). Zero is not a clean result |
| `rr scan --check .` reports `[new-decision]` or `[parse-failure]` under `.riskrated/` after `rr trace run` (1) | `rr scan` does not skip `.riskrated/` or `target/` | `--include 'src/**/*.ext'` |
| `rr ci gate` drift step: `no lockfile at .../src/riskrated.decisions.lock.json` (2) | `[ci.scan] root` is not the directory holding the lock | `root = "."` for a lock at the project root |

## 8. Limits: what a green run does not prove

Green says the register and the test inventory are consistent, and the suites ran without failing at the recorded commit. It does not say:

* a cited test is a good test (bodies are not read; per-test pass linkage does not exist: "passing" is per layer);
* the cited test is the right one for the risk (an unrelated real test passes both gates);
* the register is complete or the scores are right;
* manifest-layer scenarios ran (they are listed, never executed, recorded `not-run`). `rr check coverage` still prints `PASS` for them: it checks that the scenario is listed, not that it ran or passed;
* the ratchet, the baseline, the run record, the matrix or the report are audit-grade evidence. They are plain unsigned files. The ratchet is a list of finding names. Treat the generated papers as working papers for a reviewer.

The run record is a plain file and is not tamper-evident. Nothing here states compliance, certification, safety or regulatory readiness.

Intended use (owner statement, 2026-10-21): an aid for software auditors and operations auditors. It establishes the coverage data of a target codebase, reports gaps clearly, and streamlines applying best practices and automating tests. It is not a regulatory submission tool and is not for FDA use at this time. It makes no claim of compliance, certification or tool qualification.
