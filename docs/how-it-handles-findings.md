# How RiskRated handles review findings

riskrated tracks findings from an external review (security review, code audit, pen-test report) against your risk register and tests. It is for software and operations auditors.

```bash
rr check findings
```

- **Reads:** review reports (Markdown, YAML or JSON), the register, the covering pytest tests as source text, and `.riskrated/fix-verifications.json`.
- **Passes** when every finding has a register row, every open finding has a test known to fail on purpose, and every finding claimed fixed was verified by rerunning its tests at a recorded commit.
- **Does not prove** that a finding is real, that it is fixed, or that the tests show the finding. See [What this does not prove](#what-this-does-not-prove).

The gate is **off** unless the project has a `[findings]` table in `riskrated.toml` or a register row with a `finding:` key.

riskrated reports evidence against checks you state. It is not a compliance or certification tool. Its output is working papers for a human.

Technical detail below.

## What is read

**Review reports** (`[findings] reports`, project-relative). Read as text: nothing executed, no network. A malformed report is exit 2 naming file and line.

- **Markdown** (`.md`, `.markdown`, `.txt`): pipe tables.
  - A *finding table* has an `ID` column and a `Sev` (or `Severity`) column. Location: column starting `File` (or `Location`, `Where`). Fix: `Fix` (or `Remediation`). Title and summary: the first other column that is not `Evidence`, `Gap`, `Next step`, `Status` or a recommendation (usually `What`).
  - A *gap-list table* has a first column starting `Test` and an `Isolates` column (optional `Setup`, `Expected`).
  - ``Path prefix `S/` = `server/src/app/` `` lines expand in locations. Pipes in a backtick span, and `\|`, stay in their cell. Fenced code is skipped.
  - Findings under a heading, or in a table whose header, mentions "unconfirmed" or "suspected" are `kind = suspected`; others `confirmed`.
- **YAML** (`.yaml`, `.yml`): `findings:` (keys `id`, `title`, `summary`, `severity`, `kind`, `location`, `fix`) and optional `gap_tests:` (keys `id`, `test`, `isolates`, `setup`, `expected`). Unknown keys are errors.
- **JSON**: the file `rr findings import` writes (schema `riskrated.findings/1`).

Also read: the register (optional `finding:` key per row), covering pytest tests (static AST read), `.riskrated/fix-verifications.json`.

### Finding identity

A finding is its `finding_id` (`F-01`...) **and** its `source_report` (project-relative posix path, or as given if outside the project). The same id in two reports is two findings. A register row cites it:

```yaml
  finding:
    id: F-01              # or `finding_id:`
    source_report: vv/04-review.md  # only if two reports reuse the id
    state: open  # open | fixed-unverified | fixed-verified | accepted-risk | false-positive
    fixed_in: 3c9a1f2     # optional free text
    note: "tracked as K1" # optional free text
```

`finding:` may be a list. Unknown keys, a bad `state`, an id with spaces, or the same finding twice on a row are errors naming file and line.

## The gaps

Five gap types, all in `[findings] fail_on` by default.

| Gap | Meaning |
|---|---|
| `review-finding-without-register-row` | No row cites the finding. Honours `min_severity`, `include_suspected`. |
| `open-finding-without-known-open-evidence` | Row says `open`, no covering test is a strict xfail. |
| `fixed-unverified` | Row says `fixed-unverified` or `fixed-verified`, no passing record: none, last attempt failed, no pytest test cited, or strict xfail marker still on the test. |
| `stale-verification` | Covering test files changed since the passing record, or the row's covering tests differ from those run. |
| `xfail-now-passing` | Strict-xfail test of an open finding passes (`XPASS(strict)`). Remove the marker. |

States are the register's claim. The **computed** state comes from evidence: a `fixed-unverified` row with a valid passing record computes `fixed-verified`, and `rr check findings` and `rr findings status` print the register line to change. **riskrated never rewrites the register.** A row citing an id no report defines gives a stderr warning, not a gap. An id defined in two reports and cited without `source_report` is exit 2.

## Known-open evidence (strict xfail)

An *open* finding needs a test that reproduces it, marked `@pytest.mark.xfail(strict=True, raises=AssertionError, reason="F-01: open")`. A strict xfail that starts passing fails the suite, so a fix cannot land silently.

riskrated reads source only. It **counts** the marker on a function, method or class, module- or class-level `pytestmark`, and a module-level alias used as a decorator. It does **not** count (the gap names the reason; a static read can only under-report):

- a bare or non-strict xfail, a `strict` or `condition` that is not the literal `True`, or `run=False`
- an xfail only on some `pytest.param(...)` instances
- a marker applied from `conftest.py`, `-m` or ini options (`xfail_strict = true` in ini does not help a bare marker)
- a cited test not found in the file's source

**Runtime half.** With `probe = true` (default), `rr check findings` and `rr gaps` run only the known-open test node ids, one pytest child process per pytest layer (its `command` and `root`), and read the `-rA` summary. `XPASS(strict)` is `xfail-now-passing`. `--no-probe` (or `probe = false`) skips the run, so an XPASS goes unseen. `known_open = "any-test"` accepts any cited pytest test; `"off"` skips the check.

## `rr verify-fix FINDING`

```text
rr verify-fix F-02 [--source-report R] [--row SEC-02] [--dry-run] [--record-failure] [--config FILE] [--root DIR]
```

Finds the row(s) citing the finding, runs **only their covering pytest tests** (child process in the layer's root; manifest layers such as `functional:` are listed as not run), and requires each to **pass**. Exit 0 verified, 1 not verified, 2 unknown finding or configuration error. The register is never changed; the output prints the line to edit.

- Strict xfail still failing: **not fixed**, nothing recorded. XPASS with the marker still there, or no pytest result (not collected, skipped, deselected): not verified.
- On success, a record is appended to `.riskrated/fix-verifications.json`: finding, report, row, per-test outcome, **commit** (`git rev-parse HEAD`) and tree, uncommitted-changes flag, sha256 of each covering test file, tool version, UTC time. The file is outside the run-record tree hash.
- `--record-failure` also records a failed attempt (history only). `--dry-run` lists what would run and records nothing. `--run-tests` (default) runs them.


## The gap-list format (T-SEC)

```text
rr gaps [--format t-sec|markdown|json] [--out FILE] [--strict] [--no-probe]
rr findings import REPORT... [--out FILE|-]
rr findings status
rr check findings [--no-probe] [--format text|json]
```

`rr gaps` lists register rows below the coverage threshold only when a run record exists (`rr run` writes one); `rr check coverage` needs no run record. Without one, `rr gaps` prints `rr gaps: note: N register row(s) fail rr check coverage and are not listed here` on stderr, so "No gaps." is not read as "coverage passes". The listing and the exit code are unchanged.

`rr gaps --format t-sec` (default) writes a working paper in the review-report layout: a findings table `| ID | Sev | File:line | What | Fix | Gap | Next step |`, a gap-list table `| Test | Isolates | Setup / inputs | Expected |` (rows `T-SEC-1`...) of tests still to write (the report's proposed tests, else a synthesised one such as `test_f02_open_redirect`), and, if a run record exists, register rows below the coverage threshold. Output is deterministic. `rr gaps` exits 0 whatever it lists (`--strict`: 1).

`rr findings import` reads those tables back, writes `riskrated.findings.json` (or `[findings] imported`) and prints counts. An input with no finding table and no gap-list table is exit 2 and writes nothing.

## Configuration

All keys optional; unknown keys are exit 2. `[mode] stage = "report-only"` turns a gate failure into exit 0 and prints `stage report-only: findings reported, build not failed`. `imported` and `verifications` are excluded from the working-tree hash a run record is bound to.

| Key | Default | Meaning |
|---|---|---|
| `reports` | `[]` | Review reports (.md/.yaml/.json). |
| `imported` | `riskrated.findings.json` | `rr findings import` output. |
| `verifications` | `.riskrated/fix-verifications.json` | `rr verify-fix` records (append-only). |
| `known_open` | `strict-xfail` | or `any-test`, `off`. |
| `min_severity` | `info` | Lower findings need no row (`info`, `low`, `medium`, `high`, `critical`). |
| `include_suspected` | `true` | Suspected findings need rows. |
| `probe` | `true` | Run known-open tests to catch `XPASS(strict)`. |
| `fail_on` | all five gaps | Gaps that fail the build; others informational. |

Exit: 0 pass, gate off, or report-only. 1 a gap in `fail_on`. 2 configuration, report, register or tool error (missing report, unknown finding).

## What this does not prove

- **An import is a text parse.** riskrated cannot tell if a finding is true, how severe it is, or if the report is complete. An unwritten finding cannot appear.
- **A strict xfail proves only that a test fails today, on purpose.** Not that it reproduces the finding, fails for the stated reason (riskrated does not check `raises=` or the reason), or that the finding matters.
- **A verification record proves the cited tests passed at that commit**, in that environment. Not that the fix is correct or complete. The record is a plain file: not tamper-evident, forgeable by anyone who can write the repository.
- **Staleness covers the covering test files and the set of cited tests**, not product source. Rerun `rr verify-fix` after a source change.
- **The probe only sees tests it was told about.** A strict xfail applied by `conftest.py` or an ini option is not recognised.
- **`fixed-verified` in the register is a human's statement.** riskrated reports a disagreement with the record. It does not set the state.
- These checks say the pieces are mutually consistent. They are not a statement of compliance, certification, safety or regulatory readiness.
