# How RiskRated handles scan evidence

A register row can cite a security scan (SAST, dependency audit, secret scan, API fuzz run) as evidence next to tests. `rr check scans` checks that each cited scan was recorded, is current, and has no new findings. It is for software and operations auditors.

```bash
rr scans record --name bandit --tool bandit --tool-version 1.7.9 --report bandit.json
rr check scans
```

- **Reads:** the `[scans]` table, scan records under `.riskrated/scans/`, the register, an accepted-findings baseline, and git.
- **Passes** when every expected scan has a record that is current, versioned, complete, and has no findings above the baseline.
- **Does not prove** that the scanner was set up well or that findings were triaged correctly. riskrated **never runs a scanner** and never uses the network. See [What the gates do NOT prove](#what-the-gates-do-not-prove).

Off unless `riskrated.toml` has a `[scans]` table. riskrated reports evidence against checks you state. It is not a compliance or certification tool. (`docs/how-it-scans.md` is a different feature.)

Technical detail below.

## What is read

- **`[scans]`** in `riskrated.toml`. Unknown keys, absolute paths and `..` are exit 2.
- **Records**: one JSON file per scan in `[scans].dir` (default `.riskrated/scans/`), made by `rr scans record` from a scanner report.
- **The register.** A row cites `scan:<name>` in `covering_tests`. Names are letters, digits, `.`, `_`, `-`.
- **The baseline** (default `riskrated.scans.baseline.json`) and **git**.

### Report formats

- `--tool bandit` / `bandit-json`: kind `sast`. Finding id `test_id:file:<12 hex of flagged code, line numbers removed>`. Severity is `issue_severity`.
- `--tool pip-audit` / `pip-audit-json`: kind `dependency-audit`. Id `advisory-id:package==version`. Severity always `unknown`.
- Anything else / `rr-scan-report`: any kind, id and severity as written. A wrapper script can use this envelope:

```json
{"schema": "rr-scan-report", "schema_version": 1,
 "tool": {"name": "gitleaks", "version": "8.18.4"},
 "database": {"name": "gitleaks default rules", "version": "8.18.4"},
 "ran_at": "2026-11-10T09:00:00Z",
 "findings": [{"id": "generic-api-key:server/.env:12", "severity": "high", "title": "..."}]}
```

A malformed or unrecognised report is exit 2, naming file and place.

## What a record says

Schema `rr-scan-record` v1 (provisional). Sorted keys, no timestamp of recording. It holds:

- Tool and version, optionally the tool's config file (path, SHA-256).
- Database name and version. bandit's is inferred from the tool version, pip-audit's is `queried-<scan date>`; both marked `inferred`. API-fuzz can bind the fuzzed schema (`--schema FILE`, SHA-256).
- `ran_at` (from the report, else `--ran-at`, else file modification time; `ran_at_source` says which) and the expiry.
- Subject: git commit, hash of uncommitted changes, dirty flag.
- Report: file name, SHA-256, findings (id, severity, title).

## What counts (the gaps)

`rr scans check` (also `rr check scans`) examines every *expected* scan: cited as `scan:<name>` or declared in `[[scans.scan]]`.

- `scan-missing`: no record, or invalid name.
- `scan-expired`: past expiry.
- `scan-stale-subject`: scanned code changed (severity set by `stale_subject`).
- `scan-db-unversioned`: tool or database version not recorded.
- `scan-incomplete`: tool reported errors.
- `scan-record-mismatch`: kind differs from `[[scans.scan]]`.
- `scan-findings-above-baseline`: findings at or above `fail_on_severity` outside an active baseline entry.

**Expiry.** The earlier of the record's `expires` and `ran_at + max_age_days`. `rr scans record` defaults `expires` to that ceiling. Shorten with `--expires YYYY-MM-DD` or `--expires-in 30d|4w`. The expiry date itself is still valid.

**Stale subject.** A committed record lands in a later commit than the one it was taken at, so "recorded commit is not HEAD" cannot mean stale. riskrated lists files changed between that commit and the working tree:

- It ignores its own evidence (scans directory, baseline, `[[scans.scan]].report` glob), and uses only `paths` if declared.
- Scanned code changed: stale. Record at HEAD: a differing hash of uncommitted changes makes it stale.
- A record made outside git, a non-checkout directory, or a commit this checkout cannot see (shallow clone) is reported with the reason. With `stale_subject = "warn"` it does not fail.

**Findings and the baseline.** `unknown` severity counts at every threshold. `rr scans baseline` accepts the findings that currently fail (or the `--id`s you choose). It needs `--reason` and `--accepted-by`, and takes optional `--expires`. An expired acceptance counts again. riskrated checks that an entry exists, not that the reason is sound.

**Other gates:** `rr check trace` resolves `scan:<name>`: no record is a dead reference (exit 1), a corrupt record is exit 2, existence only. `rr check coverage` ignores scans unless `satisfies_layer = "<layer name>"` is set; then a `scan:` citation counts as that layer's evidence (presence only). `rr report` adds a **Scan evidence** block (table and every gap).

## What the gates do NOT prove

- That the scanner was **configured well**, ran on the right directories, or covers the risk the row describes. A clean bandit run means bandit found nothing it knows about.
- That **findings were triaged correctly**. A baseline entry is a recorded decision; its reason is not checked.
- That the **report was not edited** before recording. The SHA-256 lets a reviewer compare; riskrated does not hold the original.
- That the **advisory data was current**. It records the version it was told (or inferred).
- That the **code now is the code scanned**, beyond "no file under `paths` changed since the recorded commit". Dependency changes outside `paths` are not seen.
- Compliance with any standard.

## Worked example

```console
$ rr check scans --as-of 2026-11-10
  - scan-missing: bandit: cited by SEC-11, but there is no scan record ...
```

Commands: `rr scans record|check|list|show|baseline`, `rr check scans`. Exit 0 pass, 1 gaps, 2 config or tool error (no `[scans]`, unreadable report, corrupt record, bad flag). `[mode] stage = "report-only"` prints gaps and exits 0. `--as-of YYYY-MM-DD` replaces today's date; there is no other clock. Commit scan records: `.riskrated/` is in this repository's `.gitignore`, so set `dir = "evidence/scans"`.

## Config

```toml
[scans]
dir = ".riskrated/scans"
max_age_days = 30
stale_subject = "gap"                 # "gap" | "warn" | "off"
fail_on_severity = "high"             # info | low | medium | high | critical
baseline = "riskrated.scans.baseline.json"
satisfies_layer = "validation"        # optional

[[scans.scan]]                        # optional; declares an expected scan
name = "bandit"
kind = "sast"                         # sast | dependency-audit | secret-scan | api-fuzz
tool = "bandit"
report = "build/bandit-*.json"        # default for `rr scans record`
max_age_days = 14                     # per-scan overrides: max_age_days, stale_subject,
paths = ["server/src/**"]             # fail_on_severity; `paths` limits staleness
```

Baseline schema `rr-scans-baseline` v1 is provisional.
