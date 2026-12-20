# Seatwise: a small project wired to riskrated

Seatwise is an invented seat-licensing service for an invented note-taking app. It is about 400
lines of plain Python (no web framework, no database) with a risk register, tests, a scenario
list and a `riskrated.toml`. It exists so you can see every `rr` command work end to end on
something small before you point `rr` at your own code. Everything in it is made up. It
contains nothing from any real product or customer.

`rr` is an aid for human reviewers. It checks that every risk in your register cites tests in
every layer, and it reports the gaps. It never says your code is compliant, and nothing a model
writes is evidence.

**The register's likelihood, impact and score numbers are illustrative estimates by the author of
this example. They are NOT audited and NOT reviewed by anyone else.** Treat them as stand-ins.

Outputs pasted below were run on 2026-11-23 with an early build (0.0.1); the demo itself was re-run
on 2026-12-19 against the PyPI release 0.1.0a1 (macOS, Python 3.12). Pasted numbers may differ in
detail from today's output. Anything not run is marked `[UNVERIFIED]`.

## Run it in 5 minutes

You need Python 3.11 or newer, `git`, `pytest`, and `rr` on your PATH. Run it inside the clone: `rr run` binds its record to a git commit and refuses a folder with no git history.

```
python -m pip install pytest riskrated
git clone https://github.com/Trusted-Autonomy/riskrated   # the example is not in the PyPI package
cd riskrated/examples/seatwise
./demo.sh
```

`demo.sh` prints each command, then runs it. It exits nonzero if any step that should be green is
not. Its last step, `rr check authz`, is expected to exit 1 because this example ships with two
known gaps (see "Gap demo"); the script only fails on exit 2, a tool or configuration error.
The run takes a few seconds and sends nothing anywhere.

No `rr` on PATH? From a riskrated checkout you can run
`PYTHONPATH=src python -c 'import sys;from riskrated.cli import main;sys.exit(main(sys.argv[1:]))' ARGS`.

## What is in the folder

```
src/seatwise/        the service: auth, tenants, entitlements, quota, webhooks, api
tests/               layer 1 (verification): 40 pytest tests, deliberately not complete
scenarios/           layer 2 (validation): 7 named scenarios; run_scenarios.py runs them
register.yaml        10 risk rows: security, financial, availability
riskrated.toml       the wiring: register, two layers, the gate threshold, authz, routes
riskrated.decisions.lock.json   the decision lock written by `rr scan --update`
drafts-demo/         one real `rr draft run` on this code, and an offline replay
demo.sh              the green path
ci.example.yml       the same commands as a CI job sketch [UNVERIFIED]
```

## What each command shows

Run these from `examples/seatwise`. Exit codes are from the real runs.

### `rr run` (exit 0)

Runs each layer and writes a run record bound to the git commit and to the files. The two gates
below refuse to pass without a fresh record.

```
verification: passed -- 40 passed in 0.13s
validation: not-run -- manifest layer: scenarios are listed, not executed, by the gate
Wrote .riskrated/run-record.json
```

`validation` is a manifest layer: `rr` lists the scenario names and checks that the register's
citations match them, but it does not run them. `python scenarios/run_scenarios.py` does. See
"What the gates cannot see".

### `rr check coverage` (exit 0)

Every risk scoring at or above `min_score` (12) must cite at least one test in every layer.

```
V&V coverage gate: PASS -- every HIGH/CRITICAL risk has verification and validation coverage.
```

### `rr check trace` (exit 0)

Every citation in the register must resolve to a test that exists now.

```
V&V traceability check: 10 risk-register rows, 40 collected pytest tests, 7 functional scenarios

No dead references -- every covering_tests citation resolves to a real, currently-collectible test or registered scenario.

Unscoped test files (0) -- exist, collect real tests, cited by no risk-register row (informational, not a failure):
```

### `rr register render` (exit 0)

The register as markdown tables, grouped by band (HIGH, then MEDIUM). Output starts:

```
### HIGH

| ID | Risk | L | I | Score | Current coverage | Residual |
|---|---|---|---|---|---|---|
| SEC-01 | A forged, tampered or expired bearer token is accepted, so a caller acts as an account it does not own. | 3 | 5 | 15 | HMAC signature checked with a constant-time compare ... | covered |
```

### `rr matrix --report-version 0.1.0` (exit 0) and `rr report --report-version 0.1.0` (exit 0)

Two working papers for a reviewer, written under `reports/` (git-ignored here). Each carries the
commit, the file hashes, the tool version and the re-run results. The report states what it does
not establish: that the register is complete, that the cited tests are adequate, or that the
software is correct.

```
Wrote reports/traceability-matrix-2026-11-23.md
Wrote reports/seatwise-coverage-report-2026-11-23.md
```

The report was made with `--title "Seatwise coverage working paper" --slug seatwise-coverage-report`.
Without those, `rr report` in this version uses a default title and file name. Its fixed text
also says "Risk-register coverage compliance audit (an aid for auditors; not a compliance
statement)" and labels rows "CLOSED" when their status is `covered`. That is the tool's own legacy
wording; read it as "evidence for" a reviewer, not as a finding that anything complies.

### `rr check routes` (exit 0)

Maps route files to security rows and checks a security row at or above the threshold exists.

```
Route-to-risk check: 1 route file(s) in scope (every route file): PASS -- each has a security row at or above the gate (or a recorded acceptance), and no row cites a missing route file.
  (this checks that a security row exists and is scored; it does not read the route code, so it cannot show the row describes the route's real risk)
```

### `rr scan decisions src --summary` (exit 0) and `rr scan --check .` (exit 0)

Finds compound decisions (`a and b`, `a or b`) in `src/` and the test vectors MC/DC needs for
them. `--check` compares against `riskrated.decisions.lock.json`.

```
{ "compound_decisions": 18, "decisions_with_uncovered_conditions": 0, "files_scanned": 9,
  "total_required_vectors": 58, ... }        (abridged)
checked 18 in-scope decisions (0 excluded by scope): 0 finding(s)
```

If you change anything under `src/`, regenerate the lock and review it:
`rr scan --update . --include 'src/**' --reviewer author`. A reviewer record lands in
`riskrated.decisions.reviews/`.

### `rr authz list` (exit 0) and `rr check authz` (exit 1, on purpose)

Lists the authorization decisions named in `[authz]` and checks that your tests declare the MC/DC
vectors for them (a `# vv: dec:...#vN` comment above a test). This is the one gate that fails on
the shipped example:

```
seatwise/entitlements.py::plan_is_current::1  FAIL
  expression: account.trial_ends_at is not None and now < account.trial_ends_at
  required vs declared:
    v1  A=T B=T -> T  declared by tests/test_entitlements.py::test_running_trial_has_team_features
    v2  A=T B=F -> F  declared by tests/test_entitlements.py::test_ended_trial_is_denied
    v3  A=F B=U -> F  MISSING
  FINDING uncovered-condition: seatwise/entitlements.py::plan_is_current::1: condition A (`account.trial_ends_at is not None`) has no independence pair among the declared vectors ...
...
authz: 5 decision(s) identified, 2 finding(s), 0 disposed; test inventory: static (AST)
not proved: that the declared tests pass or assert the vector; that the list of authorization decisions is complete
gate: FAIL (authz): 2 finding(s); add the missing vectors to tests, fix the declared claims, or record a disposition
```

The same happens for `plan_is_current::2` (a paid plan with no `paid_through`).

### `rr draft languages` and `rr draft facts` (both exit 0, send nothing)

```
language      files    lines  support
python           18      849  decisions
shell             1       83  outline
```

`rr draft facts --out .riskrated/facts.json` wrote the facts the drafter would use
(`3 component(s), 19 file(s)`). `rr draft run ... --dry-run` lists what a real run would send and
sends nothing:

```
request identify:seatwise  21,783 chars, ~5,445 tokens (estimate: characters / 4)
  send src/seatwise/webhooks.py (2,277 chars)
  ... (9 files, all under src/seatwise/)
DRY RUN: 1 request(s) ... Nothing was sent.
```

### `rr draft run --provider claude-cli --allow 'src/**' --component seatwise` (exit 0)

One real model call, made once, 2026-11-23. Cost reported by the host: 0.091 USD. It proposed 2
rows and rejected 0. The result is in `drafts-demo/register-proposals.yaml`, and the model's
response is in `drafts-demo/responses/default.json`, so this replays offline:

```
rr draft run --provider file --responses drafts-demo/responses --allow 'src/**' --component seatwise
```

This is one run on invented code, rated by a single person (the author). It shows what the tool
proposes and says nothing about accuracy. The proposals are not in `register.yaml`, and no gate
reads them. See `drafts-demo/README.md`.

What the shipped demo folder does today (run 2026-12-14 on a scratch copy, riskrated 0.1.0a1):

* `rr draft show drafts-demo` prints `STALE: the prompts changed since this run` and `COVERAGE: not recorded in this file`. The recorded run is older than the current prompts, so read it as the shape of a proposal, not as what a run produces today.
* `rr draft apply drafts-demo` adds 0 rows and exits 0. Each of the 2 proposals is skipped with `no register id was suggested (the register's ids do not follow <domain>-<number>)`: the old file has no suggested ids. With 0 rows added, no `register.explained.md` was written in this check (an earlier review reported one; it did not reproduce).
* To see rows added, replay offline into a new folder and apply that: `rr draft run --provider file --responses drafts-demo/responses --allow 'src/**' --component seatwise --out .riskrated/drafts-replay`, then `rr draft apply .riskrated/drafts-replay`. On a scratch copy this added `AVL-03` and `FIN-05` as provisional rows to `register.yaml` and wrote `register.explained.md`. Do it on a scratch copy; it edits the register. Provisional rows are counted by no gate.

## Gap demo

The point of the gates is that a gap shows up. Do each experiment on a scratch copy
(`cp -r examples/seatwise /tmp/seatwise-gap && cd /tmp/seatwise-gap`) so the shipped example
stays green. All three below were run on 2026-11-23 (exit codes shown).

### 1. Green

```
rr run && rr check coverage && rr check trace      # all exit 0, see above
```

### 2. Make a gate fail

**A. Remove the only test of a layer from a row** (coverage gate). Delete the line
`- functional:forged_webhook_does_not_grant_seats` under SEC-04 in `register.yaml`, then:

```
rr run
rr check coverage
```
```
V&V coverage gate: FAIL
  - SEC-04 (score 12): missing validation (functional:) coverage
```
Exit 1.

**B. Cite a test that no longer exists** (trace gate). Rename `test_closed_account_is_blocked` to
`test_closed_account_is_denied` in `tests/test_auth.py`, then:

```
rr run
rr check trace
```
```
DEAD REFERENCES (1) -- the register cites evidence that doesn't exist:
  - SEC-02: dead pytest reference 'pytest:tests/test_auth.py::test_closed_account_is_blocked' -- no such test is currently collectible (renamed, deleted, or never existed)
```
Exit 1.

**C. Add a risk with no evidence** (coverage gate). Append to `register.yaml`:

```yaml
- id: SEC-05
  domain: SEC
  architecture: api
  description: >-
    An attacker replays a captured bearer token from another network.
  likelihood: 3
  impact: 4
  score: 12
  status: open
  implementation:
    - src/seatwise/auth.py::verify_token
```

```
rr run
rr check coverage
```
```
V&V coverage gate: FAIL
  - SEC-05 (score 12): missing verification (pytest:), validation (functional:) coverage
```
Exit 1.

**D. The authorization gap that ships with the example** (`rr check authz`, exit 1, shown above).

### 3. Fix

- A: put the citation back, or add a scenario that covers the risk and cite it.
- B: update the citation to the new name (or rename the test back). `rr check trace` then passes.
- C: write a test for the risk, add it to `tests/`, add a scenario to `scenarios/run_scenarios.py`
  and cite both (`pytest:tests/...::test_name`, `functional:scenario_name`) under
  `covering_tests`. Or, if it is not a real risk, remove the row.
- D: add two tests to `tests/test_entitlements.py`. Run on a scratch copy, after which
  `python -m pytest` shows 42 passed and `rr check authz` exits 0 (`gate: PASS (authz)`):

```python
# vv: dec:seatwise/entitlements.py::plan_is_current::1#v3
def test_trial_without_an_end_date_is_denied():
    account = Account(id="x", plan="trial")
    assert not can_use_feature(account, "export", NOW)


# vv: dec:seatwise/entitlements.py::plan_is_current::2#v3
def test_paid_plan_without_paid_through_is_denied():
    account = Account(id="x", plan="team")
    assert not can_use_feature(account, "sync", NOW)
```

After D the decision lock needs no change (it covers `src/`, not `tests/`).

## What the gates cannot see

Passing the gates is not evidence the risks are controlled. These gaps are real in this example,
and the coverage and trace gates do not report them:

- **The grace window (FIN-02).** `plan_is_current` allows a paid plan until `paid_through` plus 7
  days, inclusive. No test sits inside the window or on its last second. On a scratch copy,
  changing `<=` to `<` there left `pytest` (40 passed), `rr check coverage` and `rr check
  authz` with the same verdicts as before. Only `rr scan --check` reacted: `[changed-hash]
  ... expression changed ... vectors must be re-reviewed`. That asks a person to look again; it
  does not say the boundary is untested, and re-running `rr scan --update` clears it. MC/DC sees
  `now <= paid_through + GRACE_SECONDS` as one true/false switch, not as a boundary.
- **Webhook replay (FIN-01).** Nothing sends the same event id twice. The register cites a test of
  the same function, so both gates pass. The row is marked `status: partial` by hand.
- **Unknown payment event type (AVL-01).** Untested, also marked `partial`.
- **A real but unrelated cited test.** The gates check that a cited test exists, not that it tests
  the risk. Citing any collectible test makes a row pass.
- **Scenarios are not run by `rr`.** The `functional:` layer is a manifest. `demo.sh` runs
  `scenarios/run_scenarios.py` itself; in CI you must do the same.
- **Authorization decisions not listed in `[authz]`.** The gate checks the five decisions named
  there (plus the route map for security rows), not that the list is complete.
- **The ratings.** Scores are the author's estimates and `rr` does not validate them.

## Adapting this to your repo: 6 steps

1. **Install.** `rr` needs Python 3.11 or newer: `python -m pip install riskrated`. Confirm with `rr --version`.
2. **Write `riskrated.toml`.** Copy this one. Set `[project] name`, `[register] path`, `[gate]
   min_score`, one `[[layers]]` block per kind of evidence (a `pytest` layer runs your suite and
   lists tests; a `manifest` layer lists names from any command). Unknown keys are errors, which
   is how you find typos.
3. **Write or draft the register.** Write rows by hand (`register.yaml`: id, domain,
   description, likelihood, impact, score, status, implementation, mitigations, covering_tests),
   or run `rr draft run --provider claude-cli --allow 'src/**' --dry-run` to see what would be
   sent, then without `--dry-run` to get proposals. Review each proposal yourself, rate it
   yourself, and copy accepted rows in by hand. Read [how it drafts](../../docs/how-it-drafts.md)
   first. This version reads the legacy-v0 register format; check that your `format` line matches.
4. **Wire the layers.** Cite each test as `pytest:tests/file.py::test_name` and each scenario as
   `functional:name`. Add `[authz]` and `# vv:` tags for access-control decisions, and `[routes]`
   if you have route files. Run `rr scan --update` once and keep the lock.
5. **Run it in CI.** See `ci.example.yml` for the order (`rr run` first, then the gates). It is a
   neutral sketch, `[UNVERIFIED]` on any CI service. CI needs full git history and the run, check
   and report in one job on one checkout.
6. **Review the gaps.** Read "What the gates cannot see" above, then ask a human reviewer to read
   the matrix and the report. Keep gaps you accept in the register as `partial` with a note,
   as FIN-01, FIN-02 and AVL-01 do here.

## Limits and what is not claimed

- The code is a teaching example, not a product. The in-memory stores, the HMAC token format and
  the webhook scheme are simplified on purpose. Do not use them as a security design.
- The register ratings are illustrative estimates by the author. They are not audited, not
  reviewed by a second person, and not calibrated to any real system.
- A passing gate means evidence is cited and exists. It does not mean the evidence is adequate or
  the software is correct. riskrated makes no claim that any code complies with any standard.
- The drafted proposals are one run by one rater. They say nothing about how accurate drafting is.
- `ci.example.yml` has not been run on any CI service. `[UNVERIFIED]`
- Installing riskrated from a package index was not tried. `[UNVERIFIED]`
- Not run for this README: `rr check mutation`, `rr pattern`, `rr scans`, `rr findings`, and the
  `--base-ref` form of `rr check routes`.
