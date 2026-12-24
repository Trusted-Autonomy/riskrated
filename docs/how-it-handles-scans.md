# How RiskRated handles scan evidence

Three ways to look for gaps, and when to use which: [how-to-baseline-three-ways.md](how-to-baseline-three-ways.md).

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
- `sarif` (SARIF 2.1.0): any kind (`--kind` or `[[scans.scan]]` states it). Chosen by `--format sarif`, or automatically when the file's top level has `version: "2.1.0"` and a `runs` list and no `--format` was given, whatever `--tool` says. See [SARIF input](#sarif-input).
- Anything else / `rr-scan-report`: any kind, id and severity as written. A wrapper script can use this envelope:

```json
{"schema": "rr-scan-report", "schema_version": 1,
 "tool": {"name": "gitleaks", "version": "8.18.4"},
 "database": {"name": "gitleaks default rules", "version": "8.18.4"},
 "ran_at": "2026-11-10T09:00:00Z",
 "findings": [{"id": "generic-api-key:server/.env:12", "severity": "high", "title": "..."}]}
```

A malformed or unrecognised report is exit 2, naming file and place.

## SARIF input

`rr scans record --kind sast --report semgrep.sarif` reads SARIF 2.1.0 from any tool that writes it. Recipes for named tools: [ci/scanners.md](ci/scanners.md). Everything below is deterministic and needs no network.

- **Runs.** All `runs[]` are merged into one record. The tool name is `tool.driver.name`; runs of several tools give `A + B` and no tool version (record one scan per tool). The version is `semanticVersion`, else `version`. A SARIF file names neither the rule set nor the advisory data: pass `--db-version`. Query packs under `tool.extensions` are recorded as the database when present.
- **Finding id.** `<ruleId>:<path>:<12 hex>`. The path is the first location's file, made relative to the project root (also `file://`, percent-encoding and Windows slashes are normalised; an absolute path outside the root stays absolute and is noted). The 12 hex are a hash of the flagged code only (the region's snippet, else those lines cut from `contextRegion`; whitespace trimmed, line-number prefixes removed). Line numbers are not in the id, so moving code or editing its neighbours keeps the id. Changing the flagged code makes a new finding.
- **No snippet.** The hash is of the message text instead, the anchor starts with `m`, and a note says so. Rewording a message in a new tool version then renames those findings.
- **Same rule, file and code twice.** Numbered `#2`, `#3`. When every one has a different `partialFingerprints` value, a short hash of it is the suffix instead (so reordering does not rename them). A fingerprint alone never makes an id.
- **Severity.** A numeric `security-severity` (on the result, else the rule) wins: 9.0 and over `critical`, 7.0 to 8.9 `high`, 4.0 to 6.9 `medium`, above 0 `low`, 0 `info`; a value that is not a number from 0 to 10 is ignored. Else `level` (the result's, else the rule's default, else `warning`): `error` is `high`, `warning` `medium`, `note` `low`, `none` `info`, anything else `unknown`.
- **Tool confidence.** A result the tool itself marks low confidence is lowered one step. Low confidence is a rule or result tag `LOW CONFIDENCE` (any case, `low-confidence` too) or `precision: low` / `confidence: low`, or a `confidence`, `precision` or `issue_confidence` property whose value is `low`. The finding keeps what the tool said: its title ends `[low confidence: the tool rated it high]`, and a note counts them. The id does not change. A scan with a `fail_on_severity` of `high` then stops failing on a finding the tool rated `high` with low confidence; lower `fail_on_severity` if you want those counted.

  | Tool rated | Recorded, low confidence |
  | --- | --- |
  | `critical` | `high` |
  | `high` | `medium` |
  | `medium` | `low` |
  | `low`, `info`, `unknown` | unchanged |

- **Titles.** `<ruleId>: <message>`. When the message already repeats a dotted rule id (a long path such as `a.b.c.d`), the title uses the last segment once: `d: <message>`. The id keeps the full rule id.
- **Bandit's SARIF.** `bandit -f sarif` and `bandit -f json` give the same finding the same id when the file path is written the same way (`src/x.py` in both, not `./src/x.py` in one): for a run whose tool is `bandit`, the hash is of the code context bandit prints (`contextRegion`), like the JSON `code`. `[UNVERIFIED]` against a real bandit run; derived from bandit's SARIF formatter source. Severity can still differ, because the SARIF rule carries bandit's confidence and a low confidence lowers it (above). For any other tool a baseline belongs to the format and the tool version's output it was made from: re-run `rr scans baseline` after changing formats.
- **Suppressions and baselines in the file.** A result with an accepted suppression (or one with no `status`) counts as `ignored` and is not listed. `underReview` and `rejected` suppressions stay findings. `baselineState` `unchanged` or `updated` counts as `baselined`; `absent` is left out; `new` is a finding. Results of kind `pass` or `notApplicable` are skipped. Counts are in the record and notes name them.
- **Errors.** `invocations[].executionSuccessful: false`, and each `toolExecutionNotifications` or `toolConfigurationNotifications` entry at level `error`, count as tool errors, which is the `scan-incomplete` gap.
- **CWE.** CWE ids from tags (`CWE-89: ...`, `external/cwe/cwe-089`), `relationships` and `taxa` that point into a taxonomy named CWE are kept on the finding as `tags` (at most 8). `rule` and `path` are kept too.
- **Strict where the check needs it.** A result with no `ruleId` (and no `rule.id` or `ruleIndex` that names one) is exit 2 naming the file and `runs[i].results[j]`. A wrong `version`, a non-object where an object is required, a rule id over 256 characters or with control characters, a URI over 1,024 characters, more than 200,000 results, more than 1,000 runs, or a report over 64 MiB are exit 2. Missing optional parts (region, message, timestamps, rules) are tolerated and noted.

A record written by this version has optional finding keys `rule`, `path` and `tags` only when SARIF or bandit supplied them; a record without them reads as before. An older riskrated reads a record that has them as invalid (exit 2): upgrade everywhere the records are checked.

## What a record says

Schema `rr-scan-record` v1 (provisional). Sorted keys, no timestamp of recording. It holds:

- Tool and version, optionally the tool's config file (path, SHA-256).
- Database name and version. bandit's is inferred from the tool version, pip-audit's is `queried-<scan date>`; both marked `inferred`. API-fuzz can bind the fuzzed schema (`--schema FILE`, SHA-256).
- `ran_at` (from the report, else `--ran-at`, else file modification time; `ran_at_source` says which) and the expiry.
- Subject: git commit, hash of uncommitted changes, dirty flag.
- Report: file name, SHA-256, findings (id, severity, title, and when known rule, path and CWE tags).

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

- It ignores riskrated's own evidence: the scans directory, the baseline, `[[scans.scan]].report` globs, the register, `riskrated.toml`, `.riskrated/`, the decisions lock and the dispositions file. Citing a scan in the register, or accepting a finding, is not a change to the scanned code. It uses only `paths` if declared.
- **Declare where the reports go.** The folder a scanner writes its report to (for example `scan-reports/`) is left out only if a `[[scans.scan]] report` glob names it. A commit that adds `scan-reports/x.json` with no declared glob changes a scanned file and makes every earlier scan `scan-stale-subject`. Every scan's `report` glob is left out for every scan, not only for its own: two scans with `report = "scan-reports/bandit.json"` and `report = "scan-reports/deps.json"` do not make each other stale. Declare a glob (`report = "scan-reports/*"`) for each scan, or limit staleness with `paths`. (A record made by an earlier riskrated hashed those files too; re-record once.)
- Scanned code changed: stale. Record at HEAD: a differing hash of uncommitted changes makes it stale.
- A record made outside git, a non-checkout directory, or a commit this checkout cannot see (shallow clone) is reported with the reason. With `stale_subject = "warn"` it does not fail.

**A recorded scan nothing cites.** `rr check scans` passes when no scan is expected. When a recorded scan is neither cited by a register row nor declared in `[[scans.scan]]`, it also prints `N recorded scan(s) not cited or declared (not gated): NAME (K findings above threshold); cite scan:NAME in a register row or declare [[scans.scan]]`. The exit code does not change. `--json` prints the result as JSON, with those scans under `recorded_not_expected`; `rr report` shows the same line.

**Findings and the baseline.** `unknown` severity counts at every threshold. `rr scans baseline` accepts the findings that currently fail (or the `--id`s you choose). It needs `--reason` and `--accepted-by`, and takes optional `--expires`. An expired acceptance counts again. riskrated checks that an entry exists, not that the reason is sound.

**Other gates:** `rr check trace` resolves `scan:<name>`: no record is a dead reference (exit 1), a corrupt record is exit 2, existence only. `rr check coverage` ignores scans unless `satisfies_layer = "<layer name>"` is set; then a `scan:` citation counts as that layer's evidence (presence only). `rr report` adds a **Scan evidence** block (table and every gap).

## From findings to register rows

`rr scans propose` reads the recorded scans, the baseline and the register and writes a proposal file. It runs no scanner, uses no network and no model, never edits the register, and gives the same file for the same inputs.

```bash
rr scans propose
rr draft show
rr draft apply --dry-run
```

- **Which findings.** Not in the baseline and at or above the scan's `fail_on_severity` (or `--min-severity`). `--name` limits it to chosen scans.
- **Clusters.** Findings are grouped by class and folder. The class is the first CWE tag (a plain-words name from a small fixed table of about 30 weakness classes), else the scan kind (committed secret, vulnerable dependency), else the rule. The folder is the file's directory, three levels deep at most.
- **Covered.** A cluster is covered when a register row (provisional rows too) either names the same weakness in its description or mitigations (the CWE number, the class name or the rule id, as whole words), or cites `scan:<name>` for a scan that reported it AND names one of its files in `implementation` (the file or a folder above it). Sharing a file is not coverage, and neither is citing the scan alone. The proposal file lists each covered cluster with the rows and the reason.
- **Excluded paths.** `[scans] exclude = ["scripts/**", "tests/**"]` (default none): findings in matching paths are not proposed for. The text output and the proposal file's `inputs` count them per scan. `rr check scans` still counts them: exclude hides nothing from the gate.
- **Proposed rows.** An uncovered cluster becomes a proposed row, written as an `add_row` item (`not-evidence`) with a plain description, the files, the domain (from the class table, else a folder-name hint when the project's register uses that domain, else `SEC`, or `PROC` for dependency findings; a domain the project does not use is left for a person), no impact, no likelihood, a recommended test (a name and what it should assert; no test is written), and `scan:<name>` in its `covering_tests`. A cluster covered by a row's own text, where the row does not cite the scan, gets one `add_covering_test` suggestion per row and scan, to make by hand. A row that only shares a file gets none.
- **Two plain lists the other way.** Register rows that state a mitigation in a security domain (or in security words) and cite no test and no scan; and finding classes that no register row names.
- **The file** is `.riskrated/drafts/<run id>/register-proposals.yaml` (`--out DIR` to choose), the `rr-draft-proposals` shape, so `rr draft show`, `rr draft resolve` and `rr draft apply` take it. `rr plan apply` does not: it is tied to a standards pack. `rr draft apply` appends the chosen `add_row` items as `status: provisional` rows, which no gate counts, and writes an explained file; a person rates, promotes, and adds the scan to existing rows. A provisional row's `scan:` citation is not read by `rr check scans` until the row is promoted.
- **Does not prove** that a finding is real, that a row is the right description of it, or that a recommended test would catch it.

## Recorded scans as standards evidence

`rr plan recommend` and `rr report` read `.riskrated/scans/` (the `[scans]` directory) through the `scan_evidence` collector. It judges each record with the code `rr check scans` uses (expired, stale subject, unversioned database, incomplete, kind mismatch, findings above the baseline) and reports, per scan kind:

- **evidence** (`ok`, partial strength): at least one record of the kind exists and every record of that kind counts. The text says `a scan was recorded; this is not a verdict on the code`.
- **gap**: the kind has no record, or a record of it does not count. The gap names the record and the reason (`expired`, `stale-subject`, `unversioned`, `incomplete`, `kind-mismatch`, `findings-above-baseline`) and the `rr scans record` command to run. Delete or re-record a record you no longer use: one record that does not count fails its kind.
- **unavailable**: a record file cannot be read. No `[scans]` table is a gap, not unavailable.

`--as-of YYYY-MM-DD` on `rr plan recommend|check|apply` and `rr report` sets the date expiry is judged against (default: today, UTC). Nothing is run; the collector reads records and git state.

A scan record is an **alternative route** to a CI-config check, not a replacement: in `nist-ssdf` and `owasp-asvs` a clause lists the CI monitor and the scan collector under one `any_of_group`, and the clause counts as evidenced when either route is met. The groups (all mappings `required`; a mapping with no group is its own obligation):

| Clause | Obligations and how scan evidence combines |
|---|---|
| nist-ssdf `PO.3.1` | Group `sast`: CI runs a SAST tool, or a current clean `sast` record. Group `dependency`: CI runs a dependency vulnerability scan, or a current clean `dependency-audit` record. Both groups are needed |
| nist-ssdf `PO.3.3` | Group `reports`: CI keeps the tool reports, or any one of `sast`, `dependency-audit`, `secret-scan`, `api-fuzz` has a current clean record (`match: any`) |
| nist-ssdf `PW.4.4` | Group `vulnerability`: CI runs an enforced dependency vulnerability scan, or a current clean `dependency-audit` record. The licence check (CI runs a licence tool) stays CI-only and required: there is no licence scan kind |
| nist-ssdf `PW.5.1` | Group `rules`: a security rule set is configured in the repository, or a current clean `sast` record. Group `run`: CI runs an enforced SAST tool or linter, or a current clean `sast` record. A `sast` record alone meets both |
| nist-ssdf `PW.7.2` | Supporting only: `sast` record shown beside the decision-scan checks. Does not change the state |
| nist-ssdf `PW.8.2` | Supporting only: `api-fuzz` record shown. Does not change the state |
| nist-ssdf `RV.1.1` | Context only (judgment clause): `dependency-audit` record shown to the reviewer |
| nist-ssdf `RV.1.2` | Supporting only: `sast` or `api-fuzz` record (`match: any`) shown. Does not change the state |
| owasp-asvs `V15.2.1` | Group `vulnerability`: CI runs an enforced dependency vulnerability scan, or a current clean `dependency-audit` record. The update-automation check (`V15.2.1.m2`) stays required and separate |

`V15.1.2` (a software bill of materials and trusted package sources) is not wired: an SBOM or a package-index setting is not a scan record. The plan input `scan_records_sha256` fingerprints the records; `rr plan check` reports changed records as stale evidence, not as a forged plan.

A recorded scan moves a clause only to "a scan ran, recently, on this commit, with nothing above the baseline". It does not say the scanner was configured well or that the code is secure; see the next section.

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

Commands: `rr scans record|check|list|show|baseline|propose`, `rr check scans`. Exit 0 pass, 1 gaps, 2 config or tool error (no `[scans]`, unreadable report, corrupt record, bad flag). `[mode] stage = "report-only"` prints gaps and exits 0. `--as-of YYYY-MM-DD` replaces today's date; there is no other clock. Commit scan records: `.riskrated/` is in this repository's `.gitignore`, so set `dir = "evidence/scans"`.

## Config

```toml
[scans]
dir = ".riskrated/scans"
max_age_days = 30
stale_subject = "gap"                 # "gap" | "warn" | "off"
fail_on_severity = "high"             # info | low | medium | high | critical
baseline = "riskrated.scans.baseline.json"
satisfies_layer = "validation"        # optional
exclude = ["scripts/**", "tests/**"]  # optional; `rr scans propose` skips these paths (the gate counts them)

[[scans.scan]]                        # optional; declares an expected scan
name = "bandit"
kind = "sast"                         # sast | dependency-audit | secret-scan | api-fuzz
tool = "bandit"
report = "build/bandit-*.json"        # default for `rr scans record`
max_age_days = 14                     # per-scan overrides: max_age_days, stale_subject,
paths = ["server/src/**"]             # fail_on_severity; `paths` limits staleness
```

Baseline schema `rr-scans-baseline` v1 is provisional.
