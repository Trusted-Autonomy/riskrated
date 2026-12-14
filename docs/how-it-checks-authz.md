# How RiskRated checks authorization-decision vectors

`rr check authz` checks that your tests declare the test cases MC/DC needs for each authorization decision. It is for auditors and the developers who answer them.

```bash
rr check authz --project .
```

- **Reads:** your Python source, your tests (as text, never run), `riskrated.toml` with an `[authz]` table, and optionally a disposition file.
- **Passes** when, for every decision you named as an authorization gate, each condition has a pair of declared test cases that differ in that condition and flip the outcome.
- **Does not prove** that the tests pass or assert anything, or that your list of decisions is complete. See [What the gate does NOT prove](#what-the-gate-does-not-prove).

riskrated reports evidence against checks you state. It is not a compliance or certification tool. Status: the `[authz]` table, the JSON schema `rr-authz` and the docstring table format are provisional v1.

Technical detail below.

## The idea

An authorization gate is a boolean decision, such as `session.active and session.account == target.account`. **MC/DC** needs, per condition, two vectors (test cases) that differ only in that condition and flip the outcome. `rr scan` (`docs/how-it-scans.md`) computes the smallest set with its solver.

`rr check authz` asks that solver for the required vectors, reads the vectors your tests declare (tag, marker or docstring table), and prints both. It fails when a condition has no independence pair among declared vectors, or a declared claim is broken. It never runs a test. For observed vectors use `rr trace` (`docs/how-it-traces.md`). To ask whether tests notice a flipped condition, use `rr check mutation` (`docs/how-it-mutates-security-decisions.md`).

## What is read

- **Source:** Python files under `[authz] source_root`, scanned by the `rr scan` engine (ids `path::function::ordinal`, relative to it). Nothing is imported or executed.
- **Tests:** Python files under `[authz] tests`, read as text. A test exists if a `def test_*` or `class Test*` is there. With `test_layer = "<layer name>"`, names resolve by real pytest collection of that `[[layers]]` entry (child process).
- **Dispositions:** `riskrated.dispositions.json` if configured, and the register (if configured) to check `register_row`.

### Which decisions count

A decision counts if **any** `[authz]` rule matches. A rule matching nothing is a finding, so a rename cannot silently drop a decision.

- `decisions`: exact ids.
- `functions`: `PATH::QUALIFIED_FUNCTION`, all its decisions.
- `decision_globs`: `PATH_GLOB:FUNCTION_GLOB` (leading `*/` also matches the root; `::` also accepted).
- `name_regex`: `re.search` over the decision id.
- `marker` (default `true`): a `# rr: authz` comment on, above or just inside the `def`.

The list is yours. `rr check routes` asks whether a route is missing from it.

## How a test declares a vector

Required vectors are numbered `v1, v2, ...` in solver order for the configured criterion and model. `rr authz list --vectors` prints them.

**1. vv tag** on the test function (`docs/vv-tags.md`):

```python
# vv: dec:authz.py::can_access::1#v2
def test_admin_allowed(): ...
```

`dec:<id>#v2` claims vector 2. `dec:<id>@<hash prefix>#v2` pins the decision version; if it changed, the claim is `declared-vector-stale` and does not count. A tag with no `#vN` declares nothing.

**2. mcdc marker:** `@pytest.mark.mcdc("<id> v2")` or an `mcdc:` comment (as `rr scan scaffold` writes).

**3. Docstring table**, in a test file or the decision's docstring:

```text
rr authz: routes/accounts.py::delete_account
T,T  owner, active session        accept  test_delete_own_account
T,F  other tenant's resource      refuse  test_cross_tenant_delete_is_404
F,U  inactive session             refuse  test_delete_inactive_session
```

Header: `rr authz: <id | path::function[::N] | dotted.module.function[#N]>`; the review-report form `R1. routes.platform._allowed_return_url:` works if the dotted name resolves to an identified decision. Only the **first run of consecutive vector lines** after it counts.

A vector line starts with condition values: positional (`T,F,U`), compact (`TFU`) or named (`A=T B=F`). `U` or `-` means not evaluated.

- `-> T` states the outcome. `/` separates several vectors on one line, each with its own test.
- The test is `(test_name)` or the last token matching a test name. `...[id]` continues the previous test name with a parametrization id.
- A full T/F assignment is normalised to short-circuit evaluation. For `A and (B or C)` with `B` false, `T,F,T` becomes `A=T B=F C=T`, and `F,T,T` becomes `A=F B=U C=U`.
- A line with **only an outcome** is accepted only if exactly one reachable vector has it. Otherwise it is `declared-vector-unvalued` and counts for nothing. Write the values.
- A vector with no test name is `declared-test-missing`.
- A `# vv:` inside a docstring is reported by `rr vv scan` as an ignored marker.

## What counts

- The solver gives the **required** vectors (at best `n+1` for `n` conditions under masking).
- Stale, infeasible, unvalued, malformed or test-less claims are findings and **do not count**.
- Per condition, the gate needs an independence pair **among the declared vectors** (the solver's `independence_pairs` rule). **No pair fails** (`uncovered-condition`). An undeclared required vector shows as `MISSING` and fails only if it leaves a condition unpaired.
- A decision with no declared vector gets one finding, `no-declared-vectors`.

### Finding codes (exit 1)

- `authz-decision-not-found`: a rule names no decision.
- `authz-decision-unanalyzable`: no vectors derivable.
- `no-declared-vectors`: no test declares a vector.
- `uncovered-condition`: no independence pair for a condition.
- `declared-vector-not-feasible`: the vector cannot occur, or its outcome contradicts the expression.
- `declared-vector-unvalued`: outcome-only line shared by several vectors.
- `declared-vector-stale`: a pinned tag names another decision version.
- `declared-test-missing`: test does not resolve, vector names no test, or tag is on no test.
- `declared-table-orphaned`: an `rr authz:` header names no identified decision.
- `source-parse-failure`: a source file did not parse.
- `invalid-disposition`, `expired-waiver`, `orphaned-disposition`: as for `rr scan`.

### Dispositions

Same file, shape and kinds as `docs/how-it-scans.md` section 5.4 (`requirement-test-added`, `dead-or-deactivated-code`, `derived-requirement`, `waived` with `expires`). Gap keys:

- `<id>#decision`: an unanalyzable decision.
- `<id>#authz:decision`: `no-declared-vectors`.
- `<id>#authz:<cond>`: tests declare too little.
- `<id>#<cond>`: the solver cannot cover the condition (infeasible vectors).

A covered gap prints as `DISPOSED` with kind, reviewer, register row and expiry. Findings with no key (infeasible, stale, missing test) cannot be dispositioned: fix the claim. `rr scan` ignores keys containing `#authz:` or `#mutant:`.

## Commands and exit codes

```text
rr authz list  [--project DIR] [--config FILE] [--vectors] [--json]
rr check authz [--project DIR] [--config FILE] [--dispositions FILE] [--json]
rr authz check ...                      # the same as rr check authz
```

- **0:** passed, or `[mode] stage = "report-only"` (findings printed, then `stage report-only: findings reported, build not failed`).
- **1:** at least one open finding.
- **2:** configuration or tool error: no `riskrated.toml`, **no `[authz]` table** (off until configured; running it unconfigured is an error, not a pass), unknown key, bad value, unreadable disposition file.

`rr authz list` exits 0 unless it errors. `--json` prints schema `rr-authz` (provisional, sorted, no timestamps, byte-identical on the same tree).

## Example

`def can_access(user_ok, owner, admin): if user_ok and (owner or admin): ...`, with tests tagged `#v1`, `#v3`, `#v4` but not `#v2`:

```text
$ rr check authz --project .
authz decision authz.py::can_access::1  FAIL
  expression: user_ok and (owner or admin)
  criterion masking, model short-circuit, 4 required vector(s), 3 declared
    v1  A=T B=T C=U -> T  declared by tests/test_authz.py::test_owner_allowed (...)
    v2  A=T B=F C=T -> T  MISSING
    ...
    C  UNCOVERED  no two declared vectors differ only in this condition and in outcome
  FINDING uncovered-condition: ...  [disposition key `authz.py::can_access::1#authz:C`]
gate: FAIL (authz): 1 finding(s); ...
```

No test shows an admin let in. Add a test for `A=T B=F C=T -> T` and tag it `#v2`.

## Configuration

```toml
[authz]
source_root = "src/app"            # default "."
tests = ["tests"]                  # default
decisions = []
functions = []                     # "PATH::QUALIFIED_FUNCTION"
decision_globs = ["*/authz.py:can_access*"]
# name_regex = "(^|[._])(authz|allowed|permit|can_)"
marker = true                      # `# rr: authz`
criterion = "masking"              # or unique-cause
model = "short-circuit"            # or full-evaluation
dispositions = "riskrated.dispositions.json"  # --dispositions overrides
test_layer = "unit"                # a [[layers]] name
```

Unknown keys are errors naming the file. For `rr check mutation`, use the same `source_root` for `rr trace run`: decision ids depend on it.

## What the gate does NOT prove

- **Not that the tests pass or assert anything.** Declared is the author's claim; a tag on a test that asserts nothing is accepted. `rr trace` shows real runs; `rr check mutation` shows whether a flipped condition is noticed.
- **Not that your list of decisions is complete.** A route with no boolean decision, or one behind an unlisted helper, is invisible.
- **Not that the decision is the right policy.** MC/DC on a wrong rule is a thorough check of a wrong rule.
- **Not full authorization testing.** Object-level cases (account A against account B's resource) are only as good as the vectors written. See the pattern packs.
- **Static test resolution** does not run conditional definitions, plugins or parametrization. Use `test_layer`; `[param]` suffixes are not checked.
- **Decisions the engine cannot analyze** (repeated attribute reads, more than 12 conditions, merged assigned booleans) are reported, not covered.
- **Hash pins** (`@hash`) show a decision changed, not that it still needs the same vector.
