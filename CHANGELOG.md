# Changelog

One section per release, newest first. The section for a version is the text of that version's GitHub Release:
`release.yml` fails the run if the section is missing. Format and rules: [RELEASING.md](RELEASING.md).

Every release so far is an alpha. **Reviewed by AI only; no human practitioner has reviewed it.** It reports evidence
against checks you state; it is not a compliance or certification tool.

## 0.1.0a6 (2026-12-24)

Changes since 0.1.0a5. **Monitors for the code-checkable clauses (`nist-ssdf` 20 of 20, `owasp-asvs` 164 of 258); SARIF scan input and `rr scans propose`; recorded scans move standard clauses; a `force_terminated` trace flag; the trace sandbox no longer leaves processes behind.** Every monitor and mapping is unreviewed (all mappings UNVERIFIED). If you use `rr scans`, older records still load; a record that carries the new `rule`, `path` or `tags` fields is rejected by an older rr. Re-record scans once: records made before this release hash the register and config, so they go stale once.

### Added
- `[tracing] force_terminated = [{ process = "glob", reason = "..." }, { test = "glob", reason = "..." }]`: a test that kills a process it started leaves a trace file with no `end` line, which still fails the gate by default. A listed process (the worker name in the trace file name) or test (every test the file names) makes that one finding a note, `ignored: force-terminated (reason)` with counts, in the report and in `trace-evidence.json`. Complete lines before the kill still count and a half-written last line is dropped. An entry that matches no cut-short file in the run is a finding, so entries do not rot. It covers nothing else (malformed or foreign files, untraceable or tainted decisions, missing pairs, exit statuses). A bad entry is a config error, exit 2. Run on invented fixtures only, a toy tracer and a small Rust crate whose test kills a daemon; not run on a real project `[UNVERIFIED]`.
- README, `docs/what-is-riskrated.md` and `docs/how-to-baseline-three-ways.md` now explain the three paths (tests and trace, scanners you choose, standards and the register) in plain terms: what each brings, what it cannot see, how they hand findings to each other, an invented worked example and a first-baseline order.
- Recorded scans move standard clauses. The `scan_evidence` collector reads `.riskrated/scans/`, judges each record with the code `rr check scans` uses (expired, stale subject, unversioned, incomplete, kind mismatch, findings above the baseline) and reports evidence, a gap with its reason, or unavailable. In `nist-ssdf` (`PO.3.1`, `PO.3.3`, `PW.4.4`, `PW.5.1`) and `owasp-asvs` (`V15.2.1`) a current clean record is an alternative to the CI-config check; `PW.7.2`, `PW.8.2`, `RV.1.1` and `RV.1.2` show it as a fact that decides nothing. It says a scan was recorded, not that the code is secure. `any_of_group` on a required pack mapping makes mappings alternatives to one obligation. `rr plan recommend|check|apply` and `rr report` take `--as-of YYYY-MM-DD`; the plan records `scan_records_sha256` and `rr plan check` reports changed records as stale evidence. Packs `nist-ssdf` and `owasp-asvs` are 0.3.0. Not wired: a licence scan kind (the `PW.4.4` licence check stays CI-only), `V15.1.2`.
- `ci.tools-run` and `ci.tool-reports-retained` follow a shell script a CI step calls (`./scripts/scan.sh`, `bash ci/audit.sh`), one level deep. A tool in the script counts as run by that step; a tool only in a comment, string or here-document does not; a script that cannot be read is named in the finding. Notes say where a tool was found and when the script never sets `-e`.
- `rr check routes` prints a report-only note for a passing route file whose security rows cite no test. The route docs now say the gate works per file, not per route.
- `rr gaps` prints a note on stderr with the number of register rows `rr check coverage` fails when no run record exists. It lists uncovered rows only with a run record; `rr check coverage` needs none, which is why `rr gaps` could say "No gaps." beside failing coverage rows. Output and exit code are unchanged.
- `rr scans record` reads SARIF 2.1.0 (Semgrep, gosec, Trivy, osv-scanner, CodeQL and any other tool that writes it): `--format sarif`, or detected from the file's content. Finding ids are `<ruleId>:<path>:<hash of the flagged code>`, so they survive edits elsewhere in the file. Severity comes from `security-severity`, else `level`; accepted suppressions and `baselineState` are counted, not listed; a result with no rule id is exit 2. Findings from SARIF and bandit now keep optional `rule`, `path` and CWE `tags`; an older riskrated reads a record that has them as invalid. Tested on invented reports only `[UNVERIFIED]` against real tool output.
- `rr scans propose` writes a proposal file for unbaselined scan findings no register row covers (grouped by weakness class and folder), plus two lists: rows that state a mitigation but cite no test and no scan, and finding classes no row names. Read it with `rr draft show`, preview with `rr draft apply --dry-run`. No model, no network, the register is not changed.
- `[scans] exclude = [globs]`: `rr scans propose` does not propose rows for findings in those paths and says how many it skipped; `rr check scans` still counts them. `rr check scans --json`; the check now also names recorded scans that no row cites and no `[[scans.scan]]` declares (not gated, exit code unchanged).
- `docs/ci/scanners.md` and `docs/ci/riskrated-scanners.yml`: CI recipes for Semgrep CE, osv-scanner, Bandit, pip-audit, gitleaks, gosec and Trivy, with a per-language table. None was run `[UNVERIFIED]`. riskrated bundles no scanner or rule set.
- `docs/how-to-baseline-three-ways.md`: tests and trace, scanners, standards and register: what each answers and does not prove, a clause matrix and how to choose what to require. A test checks that the fenced `rr` commands in it and in the recipes use flags that exist.
- Monitor framework: `source_rule`, `config_rule` and `test_rule` collectors run a named rule over project files and report `evidence`, `finding` (listed as `file:line`, up to 50) or `unavailable`, with the files and languages read and the rule's blind spots. A rule is one file, `src/riskrated/standards/monitors/<theme>.py` exporting `RULES`; rules are found by name, so a new rule needs no edit to a shared file. Python is read as a syntax tree and JavaScript/TypeScript is lexed, so a marker in a comment or string does not count; CI YAML, Dockerfiles, `pyproject.toml`, `package.json`, `tsconfig.json`, CMake and Makefile text, and settings files are read as data. A rule never reports evidence for a language it cannot read. The pack check fails on an unknown rule, a rule run by the wrong collector, or a bad argument. How to write one, with the fixture and test requirements: docs/adding-a-standard.md, "Writing a monitor". Tests: `tests/standards/test_monitor_rules.py` runs every rule against invented fixtures in `tests/standards/monitor_cases/`.
- Fourteen rules: `ci.tools-run`, `ci.tool-reports-retained`, `release.integrity-info`, `release.provenance-generated`, `deps.versions-locked`, `deps.update-automation`, `lint.security-rules`, `build.toolchain-pinned`, `build.hardening-options`, `defaults.no-insecure-values`, `defaults.settings-documented`, `docs.disclosure-policy`, `crypto.no-reimplemented-primitives`, `refusal.hostile-input-refused` (a `test` rule no standard clause uses yet).
- `nist-ssdf` 0.2.0: the 13 code-checkable clauses (PO.1.1, PO.3.1, PO.3.3, PS.2.1, PS.3.2, PW.1.3, PW.4.1, PW.4.4, PW.5.1, PW.6.1, PW.6.2, PW.9.2, RV.1.3) are now `compiled`, each with `automated_scope` and `human_review` saying which part is checked. `rr standard list` now reads 20 of 20 code-verifiable clauses encoded for `nist-ssdf` (was 7 of 20). The checks cover part of each clause (PO.1.1 checks only that a development security document exists; PW.1.3 only hand-written hash and cipher constants); the mappings stay UNVERIFIED. The pack hash changed, so existing `nist-ssdf` plans must be regenerated.
- `owasp-asvs` 0.2.0: 164 of the 258 code-checkable ASVS clauses are now `compiled`, each with a monitor that checks part of the clause on source, configuration or tests (149 new rules, `asvs<tag><theme>.<name>` ids). Each says in `automated_scope` what it checks and in `human_review` what a person still decides. The other 94 stay `judgment`. Every mapping is UNVERIFIED and every rule has known false positives and blind spots; read both before trusting a result.
- Monitors read Python and JavaScript/TypeScript source and YAML, TOML, JSON, INI, dotenv and Dockerfile configuration. A clause whose rule finds nothing it can read reports `unavailable`, never evidence.

### Changed
- `rr scans propose` covers a cluster only when a row's own text names the weakness (CWE number, class name, rule id), or the row cites the scan and names a file of the cluster. Sharing a file is not coverage; citation suggestions go only to rows that name the weakness, at most one per row and scan. The weakness table gains CWE-326, 605, 703, 915 and 939.
- SARIF: a result the tool marks low confidence (`LOW CONFIDENCE` tag, `precision: low`, `confidence`/`issue_confidence` low) is recorded one severity step lower; the title keeps what the tool rated it. A message that repeats a dotted rule id is titled once with the last segment. bandit's SARIF now gets the same finding ids as `bandit -f json` (`[UNVERIFIED]` against real bandit output).
- A scan record is no longer stale because the register, `riskrated.toml`, `.riskrated/`, the decisions lock or the dispositions file changed. `rr scans record` of a non-JSON report says what the chosen format needs, not bandit's flag.
- `rr trace run`: when the plain run fails, the finding names the failing tests (up to 10, then `and N more`) and, with `[tracing] copy_git` off, tells you to set `copy_git = true` if they read git state (a build script running `git rev-parse`, a test running `git`); with it on, it points at `logs/plain.log`. The rule that the plain run must pass before anything is traced is unchanged.
- `rr run`: a layer whose command is `cargo test` now shows cargo's totals as its summary (`1298 passed, 4 failed, 0 ignored`) instead of `(summary line not found -- see raw output)`.

### Fixed
- `rr trace run` left processes of a test run alive: the process group was killed only on a timeout, so a stand-in daemon a failing test never stopped (observed on a real Rust project: a `sh -c 'while :; do sleep 1; done'` left running 10 minutes after the run) outlived the run. Every test run's process group is now killed when the command exits, times out or `rr` is interrupted; SIGTERM and SIGHUP now end `rr trace run` with exit 143 and 129 after removing the sandbox (before, the sandbox stayed in the temp directory). A process that starts its own session is still out of reach.
- `ci.tools-run`: a tool run through a shell variable in a called script (`SPEC="pip-audit==2.10.1"` then `uvx "$SPEC"`) now counts. A literal `NAME=value`, `export`, `readonly` or `local` is expanded into later command lines (one pass, one level, in file order); an assignment in a comment, here-document or quotes is not one, and a variable set from `$(...)`, a backtick or another expression is not resolved: the finding names it. A bare `NAME=tool` is no longer a run of the tool. `[UNVERIFIED]` on a real project.
- `ci.tools-run` and `ci.tool-reports-retained`: each tool found in a script is attributed to the job and step that called the script (`job audit step 2`), not to the first job that calls it. When the call passes arguments the note says which subcommand reaches the tool is not analysed.
- `asvsdauthz.routes-guarded` (ASVS V8.2.1) no longer reports FastAPI routes that use `Depends(...)` / `Security(...)` dependencies named for a capability, scope, permission, principal, require, verify, authorize, guard, acl, policy, owner or tenant; a router's `dependencies=[...]`, `APIRouter(dependencies=...)` (per router, not the whole file) and `include_router(..., dependencies=[...])` (also from another file, matched by module name) guard their routes. `get_db`-style dependencies still do not count. A finding now ends "no access check found: if public by design, record that in the register".
- `lint.security-rules` says "ruff is configured in PATH but selects no security (S) rules" when ruff is configured without the S family. `PW.5.1` m3 looked for linter files at the repository root only and said "none found" for a `[tool.ruff]` table in `server/pyproject.toml`; it now uses a new rule `lint.linter-config` that searches ruff, flake8, pylint, bandit, ESLint, Semgrep and pre-commit configuration at any depth and `pyproject.toml` tables. `nist-ssdf` is 0.4.0.
- `rr check routes`: the report-only note no longer lists as passing a route file the gate fails for a score below the gate; exit codes are unchanged. The route docs say a low honest score can fail a file while a high one passes, and the score is not a reason to change.
- Scans: the docs now say the report output folder must be declared as `[[scans.scan]] report` (or `paths`), else a commit that only adds a report file makes earlier scans `scan-stale-subject`. A test with two scans shows every scan's report glob is left out for every scan.

## 0.1.0a5 (2026-12-22)

Changes since 0.1.0a4. **Release notes now carry an AI-generated notice; SQL predicates can be waived in the trace gate; every standard pack clause says whether code can verify it.** If you use `rr trace`, regenerate nothing: the run record gains fields and older records still load.

### Changed
- Every GitHub Release now begins with a notice that its notes were drafted by AI and not reviewed by a person, until a named person adds a `Human-reviewed-by: NAME` line to that version's CHANGELOG section (RELEASING.md, "AI-drafted release notes"). The notices on 0.1.0a1 to 0.1.0a4 were added by editing those releases.
- `rr trace` says why an SQL predicate (`sql-where`, `.where(a, b)`, `or_`/`and_`) is untraceable: the database evaluates it row by row, so Python never sees the condition values. The old text, "no compound expression found at the decision's recorded span", read like an internal error. docs/how-it-traces.md no longer says these are "not decisions".
- `rr trace` gate: summary is now `N passed, M waived, K failed`, and a waived decision prints `WAIVED (database-evaluated) until DATE: REASON`. The trace gate reads the shared dispositions file (`riskrated.dispositions.json`); its old private `records` format is removed.
- `rr ci pr`: every dispositions file named by `[ci.scan]`, `[tracing]`, `[authz]` or `[mutation]` is a gate-control file.

### Fixed
- `docs/commands.md` and the `rr` help text listed `rr standard compile`, which does not exist (`rr standard` has `list` and `show`). `docs/ci/rr-ci.md` gave `check standard --standard NAME` as a CI step; the working form is `check standard NAME`.
- `docs/languages.md` says per language what has met real code (Python, TypeScript, Rust) and what has only met small invented examples (Go, Java, Kotlin, C, C++).

### Added
- docs/how-it-applies-a-standard.md: how `rr standard`, `rr plan` and `rr report --standard` apply a standard, per clause, from a run on an invented project; linked from the overview, start-here, README and commands. `rr standard compile` was documented but never existed; the command table and help text now say `list|show`.
- Waiver for SQL predicates in `rr trace`: a `waived` record under `<decision id>#trace:database-evaluated` (reviewer, justification, `expires` within 180 days, `source_hash` pin) turns that decision from FAIL to WAIVED. A waiver on a traceable decision, one untraceable for another reason, an expired one, or one whose predicate changed (`stale-waiver`) fails. Waived is not coverage and skips the mutation check. See `docs/how-it-traces.md` section 6.
- `rr ci pr` lists waivers a pull request adds or extends as `new waivers: N` (comment and `ci-result.json`).
- Run record `targets.<id>.untraceable_code` and evidence JSON `untraceable_code`, `waiver`, `summary`.
- Every `judgment` and `out_of_scope` clause in the standard packs now has a `nature` (`code-checkable`, `system-behaviour`, `process`, `people` or `not-a-requirement`) and a one-sentence `nature_note`; a `code-checkable` clause may carry a `candidate_monitor`. The pack format (schema_version 1, still provisional) gained these fields: `rr check standard` fails on a missing or unknown `nature`, a note outside 10 to 30 words, or a `nature` on a `compiled` clause. The natures were assigned by AI agents and have not been reviewed by a person.
- `rr standard list`, `rr standard show`, `rr check standard` and the plan report say how many code-verifiable clauses of a pack have an encoded monitor, how many more could, and how many depend on people, process or system behaviour. `--json` on the first three prints the same numbers.

## 0.1.0a4 (2026-12-22)

Changes since 0.1.0a3. **A pull request could loosen the gate through its own config change and still pass `rr ci pr`; this release closes that (first Fixed item). If you use `rr ci pr`, upgrade.**

### Changed (regenerate your lock once: `rr scan --update`)
- TypeScript and JavaScript decisions now get `value-coupled` with JavaScript's own comparison rules (`===`, `==`, `<`, `typeof`, `null` and `undefined`, truthiness), as Python and Rust already had. Before, only conditions that happened to read as Python (`x > 5 && x < 3`) were checked, and with Python's meaning of `==` and `in`; `===`, `typeof`, `?.` and `null` made a decision `shared-variable`. A vector no JavaScript value can produce (`n >= 1 && n !== 0` with `n !== 0` false) is no longer required of the tests. Rules, assumptions and what is not modelled: docs/how-it-scans.md, section 4.
- A decision on one operand with more than 8 conditions is now classed `value-coupled` when any pair of them contradicts (TypeScript and JavaScript only), so the class always agrees with the vectors dropped.

### Fixed
- A pull request could loosen the gate through its own config change and pass `rr ci pr`: drop a step from `[ci] steps` (or select only `gates`), remove `[ci.scan]`, `[authz]` or an `extra_steps` entry, set `run_suites = false`, exclude a file from the scan, or delete `riskrated.baseline.json`. `rr ci pr` now takes the stricter of the base and the head for those settings, still runs a step the head dropped, and blocks the removal with `ci-config-loosened` unless a change record from `rr baseline update --base-ref BASE --approver NAME --reason TEXT` approves it. Deleting a baseline file that the base had always blocks. A pull request that changes a file that configures the gate (config, baseline, ratchet, lock, dispositions, CI definitions) no longer has any finding demoted to "not touched". What a pull request may change: docs/ci/rr-ci.md.
- Kotlin: a variable read inside a lambda body or a string template (`xs.any { it > a } && a > 3`, `"$a"`) was not seen, so decisions that share it were labelled `uncoupled`. They are now `shared-variable`. Regenerate the lock if you have Kotlin decisions (`rr scan --update`).
- The Markdown summary escapes a step name and gate taken from the config. JUnit output drops control characters that XML cannot carry, so a test name with one no longer makes `junit.xml` unparseable. SARIF percent-encodes file paths and never writes a line number below 1.
- `rr trace` run records now bind their `settings`, `flake` and `targets` with digests, so editing `require_req_tag` or the flake data in `run-record.json` is reported instead of changing the verdict. A record from 0.1.0a3 has no such digests: it is still accepted, with a printed, non-blocking `legacy-record` note; re-run `rr trace run` to clear it.
- `[tracing] copy_git = true` refuses a `.git` that points at another repository (a linked worktree or submodule `.git` file, `core.worktree`, `objects/info/alternates`) instead of copying a sandbox whose git commands act on the original.
- A glob with a malformed character class (`[z-a]`) given directly to `pathglob.matches` raised a bare `re.error`; it is now the same config error that configuration validation reports.
- Release automation: a date-less `## VERSION` heading no longer loses its first note line, a `## ` line inside a fenced code block no longer ends the notes, and the workflow marks `dev` releases (and `a1.dev2`) as pre-releases but not `.postN` or a `+local` version.

### Known limits (documented, not changed)
- A stateful call repeated in one decision (`r.Next() == 1 && r.Next() == 2`) reads as two equal calls, so the vector that makes both true is dropped from the required set (docs/how-it-scans.md, section 7).
- GitHub autolinks (a bare URL or `#123`) in repository text still render as links in the Markdown summary (docs/ci/rr-ci.md).

## 0.1.0a3 (2026-12-22)

Changes since 0.1.0a2.

### Changed (regenerate your lock once: `rr scan --update`)
- The decision lock is schema 2. An old lock is refused with a message that names the command.
- A decision whose conditions cannot all be read is labelled `coupling: unknown` instead of being treated as independent; the scan prints how many.
- The readers that find which variables a condition uses were improved for Rust, TypeScript, Python, Go, Java, Kotlin and C (closure parameters, optional chaining, method-chain roots, `matches!`): decisions that really share a variable are now labelled so.
- Literal operands such as `x ?? ''`, `x or {}` and `cond && "text"` are folded, so the scan no longer requires a vector no test can produce. The tracers match observations to the remaining conditions. Rules and the remaining false-negative risks: docs/how-it-scans.md, section 4.1.
- `rr --provisional` applies the trial score only to provisional rows that have no score. `--provisional-override-scored` restores the old behaviour for what-if runs.
- The run record is schema 2: it stores the names of failed tests (pytest, cargo test, go test; `null` with a reason otherwise). Old records are still read.

- The condition text of `x ??= y` (TypeScript) is `x`, not `x ??=`. This changes the hash of `??=` decisions once; `||=` and `&&=` are unchanged.
- `for x in a or []` in a Python comprehension has the form `other`, not `comprehension-filter` (only `if` clauses are filters). The form is metadata; hashes do not change.
- `rr check req-links` prints one note when decisions cite no requirement, saying to set `requirement_ids` on the scan scope and tag tests (docs/vv-tags.md), or to trace with `--allow-untagged-tests`. The findings and the verdict are the same.
- A plain-suite failure in `rr trace run` now says that tests which read git state fail in the sandbox copy and points at `[tracing] copy_git`.

### Fixed
- Flake-control reruns exited 4 on every rerun (and every witness test showed as "flaky: mixed pass/fail") when pytest's rootdir was below the project root (`test_args = ["svc/tests"]` with `svc/pytest.ini`). The reruns now use the paths and the rootdir of the full run, and the mutation check does too. A rerun whose runner did not run the tests (pytest exit 2, 3, 4 or 5) is `rerun-not-run`: a gate finding naming the exit status and the first line of its log, never "flaky".
- A pull request could hide a new file's decisions by adding a `[scan] exclude` entry: `rr scan --check` still passed. The lock now records `[scan] include` and `exclude`, and `--check` reports `config-changed` when they differ. A lock written before they were recorded reads as having none, so a project that already has an `exclude` gets one `config-changed` until `rr scan --update --reviewer NAME`. `rr baseline` treats an added `exclude` entry, a removed `include` entry or a new `include` list as a loosening that needs a change record. `--update --reviewer` still re-records the lists, and the reviewer name is self-declared (docs/folders.md).
- A `[scan] include` or `exclude` glob with many `**` could hang `rr scan` and `rr ci` (regular-expression backtracking). Matching is now linear in the pattern and path length.
- Failing-test names and other text taken from the repository could carry a link, an image tag or an `@mention` into the Markdown summary and the pull request comment. They are escaped there; JSON, JUnit and SARIF keep the raw text.
- An operand that a literal swallows (`token` in `a and (token or True)`) is now part of the decision's hash: swapping it is `changed-hash` instead of passing unseen. Regenerate the lock if a decision has one (`rr scan --update`).
- The release workflow's `github-release` job no longer keeps its write token in the checkout; the token reaches only the `gh release` step. RELEASING.md recommends a tag ruleset for `v*`.

### Added
- `[tracing] copy_git = true` copies `.git` into the trace sandbox, for tests that run `git` (default `false`; `.git` stays out of the tree digests).
- `rr register provisional-report`: every provisional row, its own score, the trial score, and where they disagree.
- `[scan] exclude` accepts file globs (`**/build.rs`); an exclude that matched nothing prints a note, and the scan summary counts what each exclude removed.
- A Rust attribute inside a struct pattern no longer fails the whole file: it is blanked after a failed parse and reported with file and line.
- `rr graph` records unresolved dynamic calls (`importlib.import_module`, `getattr`, `obj[name]()`, `import(x)`), resolves string-keyed dispatch tables with a hint label `string-table`, and warns when an answer may be incomplete. The graph file is schema 2.
- `CHANGELOG.md`; the release workflow creates the GitHub Release from it.

### Known limits
- Every change here was tested on invented fixtures and on public and non-public projects by its author; nothing has been reviewed by an independent person.
- Constant folding has residual false-negative risks (shadowed names, operator overloading, a language truthiness rule read wrongly): docs/how-it-scans.md, section 4.1.
- Java and Kotlin tracing was unit-tested only after this release's changes (no JRE was available); Go, Rust, C and C++ folded decisions were run live on invented projects.
- `rr graph` reads Python and TypeScript only; dynamic-call resolution is a hint (`string-table` label), not proof.
- The `github-release` job has not run yet: this is the first tag that uses it (`[UNVERIFIED]` until it does).
- The tracer's sandbox copy omits `.git`; tests that read git state fail there unless `[tracing] copy_git = true`.

## 0.1.0a2 (2026-12-21)

Second alpha. Install: `pip install "riskrated[owasp]==0.1.0a2"` (drop `[owasp]` for the core only).

### Added
- `rr ci export-goal`: turns the findings of the last `rr ci` run into a correction goal for an agent, one task per
  finding (text or JSON). It never applies a fix. Not yet run in a hosted pipeline.
- `rr init`: writes a minimal working `riskrated.toml` and `risk_register.yaml`.
- `rr graph build|callers|reach` (spike): an approximate call graph for Python and TypeScript with a confidence label
  on every edge, measured against SCIP indexes. Only three labels are precise enough to score with; read
  [docs/design/code-graph.md](docs/design/code-graph.md) before relying on it. Nothing in a gate reads it.

### Fixed
- First run on Linux: the tracer's refusal of an interpreter that loads a `sitecustomize` now names the file and the
  exact config line to allow it. Checked on Ubuntu 24.04 and `python:3.12-slim` containers.
- Tests for the optional language grammars skip instead of failing when the extra is not installed.
- `rr --help` lists every command group; a test keeps it in step with `docs/commands.md`.
- `rr ci` configuration errors print the snippet to add instead of a bare message.
- `rr scan --update` no longer crashes on a machine without `git`.
- A crash (exit 139) in `rr draft plan` and `rr draft run` on long Rust files (a memory error inside the tree-sitter
  binding).
- A bare `&` in JSX text made the whole TSX file fail to parse.
- `rr ci gate --out ../x` blamed a symlink that did not exist; a "tool error" note showed the wrong text.
- `rr draft languages` suggested excluding a Cargo crate's `src/bin`, which holds real source.
- The README quickstart and the `examples/seatwise` demo now work from a fresh clone (the demo needed a `reports/`
  folder that git ignores).

### Known limits
- Verified on macOS and on two Linux containers (arm64). Windows is not verified.
- Conditions the scanner cannot parse are treated as independent; a literal operand such as `x ?? ''` can leave an
  impossible vector marked required. Both are tracked for the next release.

## 0.1.0a1 (2026-12-20)

First public alpha. Apache-2.0; the OWASP standards packs are a separate package, `riskrated-owasp` (CC BY-SA 4.0).

### What it does
- Finds every compound decision (conditions joined with and/or) in Python, TypeScript, Rust, Go, Java, Kotlin and C
  and lists the test vectors each one needs (masking MC/DC); the reviewed list is a lock file that detects drift.
- Traces your tests and records which vectors they actually showed (`rr trace run`, `rr trace check`).
- Keeps a risk register and gates on it: every risk row needs a named test that exists and passes
  (`rr check coverage`, `rr run`, `rr check all`).
- Standards packs that map clauses to evidence: NIST SSDF and GDPR in the core; OWASP API Top 10, OWASP ASVS 5.0 and
  the SOC 2 trust criteria in `riskrated-owasp`. Clause text is not shipped; each pack says what it reads.
- `rr ci` for pull-request pipelines (GitHub template; other platforms untested), a ratchet and baseline so only new
  findings fail, and `rr draft` to have a model propose provisional risk rows that no gate counts until a person
  promotes them.
- `rr review` (advisory test-quality review through a local model server).

### Known limits
- Reviewed by AI only. The practitioner review is open: [docs/review-checklist.md](docs/review-checklist.md).
- Run on macOS only; Linux and Windows were not verified. The `rr ci` GitHub template had not run on GitHub.
- The Go, Java and Kotlin tracers ran only on invented fixtures.
