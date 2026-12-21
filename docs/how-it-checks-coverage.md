# How RiskRated checks coverage

`rr check coverage` and `rr check trace` check your risk register against your tests. They are for software and operations auditors.

```bash
rr run && rr check coverage && rr check trace
```

- **Reads:** `riskrated.toml`, the risk register (YAML), and the list of tests in your project.
- **Coverage gate passes** when every risk at or above the score threshold cites at least one test in every evidence layer.
- **Trace gate passes** when every citation names a test or scenario that exists.
- **Does not prove** that the cited tests are good, or the right ones. See [What the gates do NOT prove](#what-the-gates-do-not-prove).

riskrated reports evidence against checks you state. It is not a compliance or certification tool. Status: the register format `legacy-v0` is provisional v1 (the schema freeze needs two human raters and has not happened).

Technical detail below.

## What is read

- `riskrated.toml`: register path, evidence layers (name, citation prefix, listing command), `[gate] min_score` (default 12), `[gate] require_executed` (default false: when true, a layer that a gated row cites must have been executed by `rr run`), templates. Its SHA-256 goes into every report and run record.
- Register (`[register] path`, YAML): per row `id`, `score` (non-negative integer), `covering_tests` (list of strings). Other keys (`domain`, `status`, `description`, `architecture`, `implementation`, `likelihood`, `impact`, `mitigations`) are copied into reports, never gated.
- `.riskrated/run-record.json` from `rr run`: see [The run record](#the-run-record).

Config rejects unknown keys, absolute paths, `..` and symlinks leading outside the project (a layer's `root` may be one).

The register is parsed strictly; errors name file and line (`register.yaml:41: ...`). Each is a **configuration error (exit 2)**: empty or non-list register, a row without `id` or `score`, a repeated `id` or key in one row, a malformed `covering_tests`. YAML anchors and aliases are refused. Messages quote at most 80 characters of a value.

Each layer lists tests in a child process, by `kind`:

- `pytest`: `<command> --collect-only -q` (default `python -m pytest`); reads node ids like `tests/test_x.py::test_y[param]`. No test runs; no target code is imported into riskrated's process.
- `manifest`: a command you give; one scenario name per line.

## Citations and layers

Each `covering_tests` string starts with a layer's prefix:

```yaml
covering_tests:
  - pytest:server/tests/test_x.py::test_y
  - functional:scenario_name
```

Default layers: **verification** (`pytest:`) and **validation** (`functional:`, end-to-end scenarios). Prefix matching is exact and case-sensitive (`PYTEST:` or a leading space fails).

## Coverage gate

Every row with `score >= min_score` must cite at least one entry in **every** layer. A gap reads `missing <layer> (<prefix>) coverage`, in register order. Lower rows are not gated. Only the citation is checked.

## Trace gate

`rr check trace` resolves every citation of every row. A **dead citation** is:

- a `pytest:` test that cannot be collected now (renamed, deleted, or its file failed to import), or a whole-file reference to a file with no tests
- a `functional:` scenario the manifest does not list
- a citation with no configured prefix

`test_x` matches `test_x[1]`. A partial id (`test_x[`) or a prefix of a real name does not. A path prefix equal to the layer's `root` (such as `server/`) is stripped first.

Any dead citation fails the gate (exit 1), listed in register order. A test file with tests but cited by no row is listed as unscoped, not failed. On pytest collection errors (its exit 2), riskrated warns on stderr and continues; broken files add no tests and the gate names the dead citations. Nothing usable (a crash, a bad command) is a resolver error (exit 2), not a pass.

## The run record

`rr run` runs each layer's suite and records: tool version, git SHA (if available), SHA-256 of config and register, and per layer command, status, exit code, output hash and the names of the failed tests.

```json
{
  "schema_version": 2,
  "layers": [
    {
      "name": "verification", "kind": "pytest", "status": "failed", "exit_code": 1,
      "summary": "2 failed, 3390 passed in 41.2s",
      "output_sha256": "9f2c...",
      "failed_tests": ["tests/test_pay.py::test_refund", "tests/test_pay.py::test_split[a - b]"],
      "failed_tests_truncated": 0,
      "failed_tests_reason": null
    },
    {
      "name": "validation", "kind": "manifest", "status": "not-run",
      "failed_tests": null, "failed_tests_truncated": 0, "failed_tests_reason": "not_run"
    }
  ]
}
```

(Other layer fields omitted.) **Failed-test names** (record schema version 2):

- `failed_tests` is a list of names, or `null`. `[]` means no test failed. `null` means the names are not known, and `failed_tests_reason` says why: `names_not_parseable` (the layer's command is not a runner `rr` reads, or the output does not add up) or `not_run` (the layer was not run). A reader can always tell "none failed" from "not known".
- Names are read only from output formats that are known, and cross-checked. pytest: the `short test summary info` lines (`FAILED path::name - message`, `ERROR path::name`); the number of lines must equal the failed plus errored count in pytest's final line, else `null`. `cargo test`: `test a::b ... FAILED` lines and the `failures:` list. `go test`: `--- FAIL: TestX` lines (stored as `package::TestX`, subtests as `package::TestX/sub`). The runner is found from the layer's `command` (`pytest`, `python -m pytest`, `uv run pytest`, `cargo test`, `go test`), never from the output; a wrapper such as `make test` is `null`. A run that exits 0 is `[]` for any runner. Not parsed: jest and vitest (no verified sample of their output), JUnit XML (a layer has no setting that names a report file). Checked by running pytest 9.2.0, cargo 1.100.1 and go 1.27.5 on small invented projects with failing tests and reading their real output; the cargo and go parsers were not run on workspaces with several test binaries or on `-json` output `[UNVERIFIED]`.
- A name is a test id only: no message and no output. At most 200 are stored (`failed_tests_truncated` counts the rest) and each is cut at 300 characters.
- `rr run` prints the first 20 under a failed layer, then `and N more failed tests`. `rr check` messages that cite a failed layer end with `; failing tests: ...` (same limit). `rr ci` carries the names in each finding's `detail` ([ci/rr-ci.md](ci/rr-ci.md)).
- Version 1 records (no names) are still read: absent means not known, the gates behave as before, and a failed layer in one says `this record predates failed-test names, re-run rr run`. Nothing is hashed or signed over the names; `output_sha256` is the hash of the raw output.

Run records written under `--provisional` also carry `provisional_own_score_ids` and `provisional_override_scored` when they apply ([how-it-drafts.md](how-it-drafts.md)).

Both checks **fail closed** unless a record exists that:

- parses, with the expected shape and schema version
- matches the current config and register hashes
- matches the current git SHA when both are known (`git_sha: null` warns locally, fails in CI)
- matches the working tree: `tree_sha256` hashes modified and untracked, non-ignored files at `rr run` time, so any later edit makes it stale (no hash warns locally, fails in CI)
- has every layer, none `failed`, pytest-kind layers actually run (manifest layers are not executed, see `docs/scoring-and-baseline.md`, section 8)

Excluded from the tree hash: the record, report directory, baseline and ratchet files, and `[findings]` import and verification files.

- `--allow-missing-run` forgives only an absent record, locally; refused in CI (exit 2). Labelled non-evidential on stderr.
- `rr report --skip-tests` and `rr matrix --skip-tests` mark documents NON-EVIDENTIAL; refused in CI.

## What the gates do NOT prove

- **A cited test is not a good test.** It proves a named test exists and the suite as a whole ran without failing. It does not read test bodies, judge assertions, or measure mutation resistance or branch coverage. It does not link a risk to the passing of its specific tests (out of scope for this phase).
- **A risk missing from the register is invisible.** Completeness and scores are not checked. `score` is read as written, not recomputed from likelihood times impact (planned).
- **The run record is not tamper-evident.** It stops stale and accidental passes. Anyone who can write to the repository can write a record. Consistency check, not attestation.
- **A passing coverage gate says citations exist, not that they are the right ones.** An unrelated but real test passes both gates.
- **Nothing here is a statement of compliance, certification, safety or regulatory readiness.** Reports are working papers for a human auditor to review.
