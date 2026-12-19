# Running the drift scan on every pull request (GitHub Actions)

This CI job fails a pull request when a decision in your code changed without a reviewed update to the decisions lock. It is for developers who own the CI.

Copy [`riskrated-drift.yml`](riskrated-drift.yml) to `.github/workflows/` and adapt the paths.

- **Runs:** `rr scan --check` (the gate) and `rr scan --impact` (a report).
- **Passes** when the decisions in scope match the reviewed lock.
- **Does not prove** that the tests for a changed decision are good. No GitHub-hosted run of this workflow has been made `[UNVERIFIED]`.

riskrated reports evidence against checks you state. It is not a compliance or certification tool. The lock, review record, dispositions and stale-evidence marker formats are provisional v1.

Technical detail below.

## What the job does

1. `rr scan --check` re-scans the code, compares it with the committed lock (`riskrated.decisions.lock.json`) and fails (exit 1) on any of:
   - `new-decision`, `changed-hash`, `removed-decision`
   - `orphaned-tag`, `stale-lock`, `config-changed`, `scope-changed`
   - `unanalyzable-in-scope`, `parse-failure`, `lock-unreviewed`
   - with `--dispositions`, the disposition findings

   Each finding prints `impact:` lines (register rows, tagged tests). A change that alters no decision is clean. See `docs/how-it-scans.md` section 5.
2. `rr scan --impact origin/<base>...HEAD` lists the register rows whose implementation or covering tests the PR touched, and the evidence that is stale until re-run (exit 1 when any row is stale). It is a report. Make it a required check only if every touching PR must re-run evidence.

A human changes the lock: `rr scan --update --reviewer "Name" ...` rewrites it and writes a review record next to it. Commit both. The reviewer name is self-declared, not authenticated. `--update` never edits tests.

## Workflow

The paths assume a typical service layout: `server/src/<package>`, `server/tests`, `vv/risk_register.yaml`. The full file is [`riskrated-drift.yml`](riskrated-drift.yml). The two steps that matter:

```yaml
- name: Drift scan
  run: |
    rr scan --check server/src/app \
      --tests server/tests \
      --register vv/risk_register.yaml --repo-root . \
      --dispositions riskrated.dispositions.json \
      --exclusion-log scope-exclusions.md
- name: Impact of this PR
  if: always()
  run: |
    rr scan --impact "origin/${{ github.base_ref }}...HEAD" server/src/app \
      --register vv/risk_register.yaml --repo-root . --no-marker \
      | tee impact.txt
```

The checkout step needs `fetch-depth: 0`, because `--impact` needs the merge base. Install it with `pip install "riskrated==0.1.0a1"` (or from a mirror or pinned git URL, if your organisation uses one).

Notes:

- `--check` uses the scope stored in the lock. Do not pass `--min-band` there unless you want a `scope-changed` finding when the register's tiers move. Change the scope with `--update --min-band HIGH` (or `--include GLOB`) in a reviewed commit.
- `--exclusion-log` writes every excluded row, unresolved `implementation[]` reference and excluded decision, with the reason. The artifact then shows what the scan did *not* cover.
- `unanalyzable-in-scope` fails closed. Clear it by changing the code so the decision can be analyzed, or with a complete, in-date disposition for `<decision id>#decision` (`rr scan gaps ROOT --template` prints the records to fill in).
- `--impact` writes `.riskrated/stale-evidence.json` unless you pass `--no-marker`. Use `--no-marker` in CI. Locally, `rr scan --stale-status` clears the marker once a newer, fully passing run record exists.
- With no disposition file, drop the `--dispositions` line. A missing file is an error.

## Measured time (not a GitHub runner)

Measured with `/usr/bin/time -p` on a developer laptop (Apple M1 Max, macOS 14.7.1, Python 3.12.14, warm disk cache). The input was a copy of a non-public backend service code base (79 source files, 132 test files) in a throwaway git repository. [raw record withheld: derived from a non-public codebase]

| Command | Scope | Wall time |
|---|---|---|
| `rr scan --update ... --min-band HIGH --reviewer X` (first lock) | Tier HIGH: 195 decisions in scope, 255 excluded. | 1.66 s (1 run) |
| `rr scan --check ...`, unchanged tree | Same. | 1.25, 1.24, 1.26 s (3 runs) |
| `rr scan --check ...` after a PR editing one in-scope SQL predicate | Same. | 1.25 s (1 run). Reports `changed-hash` and its two register rows. |
| `rr scan --impact main...pr ...` | Register-wide. | 0.32 s (1 run). 12 rows stale, 79 evidence items. |
| `rr scan --update ... --include '**/*.py'` (first lock, no register) | All 450 decisions. | 1.03 s (1 run) |
| `rr scan --check ...`, unchanged tree | All 450 decisions. | 1.01 s (1 run) |

The scan takes about 1.3 seconds. The numbers do **not** include runner start-up, `actions/checkout`, `setup-python` or installing riskrated. Those dominate on a hosted runner and were not measured. Single machine; only the `--check` row was repeated.

On that code base `--check` exits 1 even with no PR change: 19 in-scope decisions at tier HIGH (42 package-wide) are `unanalyzable-in-scope` (booleans assigned and read more than once, and so on; the output gives reasons). Adopting the gate there means restructuring those decisions or recording a disposition for each. That was **not** done.
