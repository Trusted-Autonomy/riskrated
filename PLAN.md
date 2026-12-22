# riskrated — Development Plan

## Versioning

Version format: `MAJOR.MINOR.PATCH-alpha`. Phases map directly to semver.

The design plans are in `docs/plans/` (start at `00-plan-of-plans.md`); this file is the phase list that `ta plan` reads and writes. A phase here is a unit of work; the reasoning behind it lives in the plan files and in the docs it names.

---
<!-- Add phases below using `ta plan add` or the Plan tab in Studio. -->

### v0.0.0.1 — RR usage guide and quickstart example
<!-- status: done -->
*Inserted goal — not in original plan.*

### v0.0.0.2 — RR language registry and Rust decision analyzer
<!-- status: done -->
*Inserted goal — not in original plan.*

### v0.0.0.3 — RR review: advisory test-quality layer
<!-- status: done -->
*Inserted goal — not in original plan.*

### v0.0.0.3.1 — RR TypeScript decision analyzer
<!-- status: done -->
*Inserted goal — not in original plan.*

### v0.0.0.4 — Apache-2.0, P0 fixes, `rr draft groom`
<!-- status: done -->
Apache-2.0 with NOTICE; `rr ci pr` uses the stricter of base and head config; unscanned-language notice and `--check`; `PASS (listed, not executed)` coverage wording and `--require-executed`; draft deny list; labelled health-field scrubbing; `rr draft apply --renumber`; `rr draft groom` and `groom eval` (docs/groom.md).

### v0.0.0.5 — Public repository cutover
<!-- status: pending -->
Adopters pin the public repository at a commit that has the P0 fixes, re-run their gates and re-record; then the old internal repository is archived (read-only), not deleted. Install docs show the PyPI form once the package is published.

### v0.0.0.6 — One folder policy for scan, plan and draft
<!-- status: done -->
One shared set of skipped folders with defaults (VCS, virtualenvs, dependency and build output, `.riskrated/`), a configurable allowlist (`[scan] include`), per-folder suggestions from `rr draft languages` when a folder looks generated or built, and `rr scan` reading `riskrated.toml` without a flag. Today `scan`, `plan` and `draft` each keep their own list.

### v0.0.0.7 — Go decision analyzer
<!-- status: done -->
`rr scan --languages go` (`go-ts-v1`, extra `go`): decision forms, a 63-file author-labelled corpus compile-checked with `gofmt` and `go vet`, docs/languages.md section 5. Static analysis only; the tracer is v0.0.0.13.

### v0.0.0.8 — Java and Kotlin decision analyzers
<!-- status: done -->
`rr scan --languages java` (`java-ts-v1`, 54-file corpus) and `--languages kotlin` (`kotlin-ts-v1`, 58-file corpus), extras `java` and `kotlin`. Corpora are author-labelled and parse-checked only: no JDK or `kotlinc` was available, so compile validity is `[UNVERIFIED]` (the compile tests skip with the cause until a toolchain exists). Static analysis only; tracers are v0.0.0.13.

### v0.0.0.9 — Groom: latent code and duplicates
<!-- status: done -->
Done: a public or unknown-visibility definition with no callers is flagged `unwired_public` and goes to `needs-human`; only a private one can still be `likely-dead-code`. Not re-measured on the 845-draft data `[UNVERIFIED]`. Not done: a duplicate rule that uses `same_risk_as` plus a lexical twin, evaluated on data not used to tune it.

### v0.0.0.10 — SOC 2 standards pack (draft)
<!-- status: done -->
Done 2026-12-17. `soc2-tsc` in riskrated (Apache-2.0 core): all 61 criteria of the AICPA 2017 Trust Services Criteria with the 2022 points of focus (CC1 to CC9, A1, C1, PI1, P1 to P8): 3 `compiled` (CC3.2, CC4.1, CC8.1; partial evidence only), 46 `judgment` with rubrics and unverified context mappings, 12 `out_of_scope` with the approver `PENDING`. The criteria are AICPA-copyrighted and not under a Creative Commons licence, so the pack stores paraphrases and letters-only fingerprints, no source text (the maintainers' reading, not legal advice). Built by `scripts/build_soc2_pack.py` from fragments in `scripts/soc2-source/fragments`; fragments written by AI agents, checked by script for ids, size and six-word overlap, and read once for meaning. Ordering note: ASVS was done first, so the open question of which came first is moot. Not done: review by a SOC 2 practitioner; any way to show operation over a period (a Type 2 report), which this point-in-time tool cannot do.

### v0.0.0.11 — Human practitioner review
<!-- status: pending -->
A person who builds or audits assurance systems reads the docs, the P0 fixes and the standards packs. The status line "Reviewed by AI only" stays until this is done. The walk-through list is docs/review-checklist.md; its section D says exactly what must be true (B1 to B7 named reviewers, A8 evidence on working code, these decisions recorded, platform limits stated).

### v0.0.0.12 — Publication: contribution policy and PyPI
<!-- status: done -->
Done 2026-12-20. Repository public; DCO (`dco` workflow, required check `signoff`) with CONTRIBUTING.md and SECURITY.md; rulesets on `main` (one code-owner approval, checks `signoff` and `test`) and on `v*` tags; private vulnerability reporting, secret scanning, push protection and Dependabot alerts on (docs/repository-settings.md). `riskrated` 0.1.0a1 and `riskrated-owasp` 0.1.0a1 published to PyPI by `release.yml` with trusted publishing, one environment per project (`pypi`, `pypi-owasp`); `pip install "riskrated[owasp]"` checked in a clean macOS venv. Install text changed to `pip install riskrated`. Not done: the same check on Linux and Windows; the DCO-over-CLA decision is the maintainers' (review-checklist A3).

### v0.0.0.13 — Go, Java and Kotlin tracers
<!-- status: done -->
Done 2026-12-16: `rr trace run --language go` (`go test`, one process per top-level test, offline), `--language java` (Maven or Gradle with JUnit 5) and `--language kotlin` (Gradle with JUnit 5), the last two on a shared pinned JVM runtime. Run on invented fixtures only, on macOS arm64 with Go 1.27.5, JDK 21, Maven 3.9.9, Gradle 8.14.3 and kotlinc 2.1.21. Also settled: the Java and Kotlin analyzer corpora compile (54 of 54 and 57 of 58; `06_when_comma.kt` is rejected by `kotlinc`). Not done: JUnit 4 and TestNG, Kotlin on Maven, Android and multiplatform, any real project, Linux and Windows, `-race` and cgo for Go.

### v0.0.0.14 — TypedAsk as a built-in option
<!-- status: done -->
Done 2026-12-17, after `typed-ask` 0.1.0 reached PyPI and crates.io. `riskrated[typedask]` installs the `typed-ask` library; `[review] backend = "typedask"` reaches a Decider server through it (`DeciderBackend.connect`), and an absolute `serve_script` plus a `url` with a port starts the server for the run (`.spawn`) and stops it on exit. Used by `rr review tests` and by the draft domain check and `rr draft groom` (started only when something is asked, never for `--dry-run`). Differences from `decider`: one request per question, no choice probability map, typed-ask's fixed 30 s request timeout. Tested against a stand-in Decider server and a stand-in script, not a real model `[UNVERIFIED against a real Decider]`. Not done: other typed-ask backends (rules, a callable) are not selectable from `riskrated.toml`, because naming a Python callable in project config would run project-chosen code; this needs its own design. The gate-isolation rule stays: no gate reads a model answer (`tests/review/test_gate_isolation.py` passes).

### v0.0.0.17 — OWASP packs in their own package (CC BY-SA 4.0)
<!-- status: done -->
Done 2026-12-17. `owasp-api-top10` moved out of riskrated into `packages/riskrated-owasp` (own pyproject, CC BY-SA 4.0 `LICENSE`, `ATTRIBUTION.md`; excluded from riskrated's sdist). riskrated finds installed packs through the `riskrated.standards` entry point group (located, never imported; shipped ids win; a path cannot shadow an id; two installed packs with one id is an error). `pip install "riskrated[owasp]"` adds it. Next: retire the API Top 10 as the headline OWASP pack (kept for now). Published to PyPI 2026-12-20 (0.1.0a1). The licence reading is the maintainers', not counsel's.

### v0.0.0.18 — OWASP ASVS 5.0.0 pack
<!-- status: done -->
Done 2026-12-17. `owasp-asvs` in `riskrated-owasp`: all 345 requirements of ASVS 5.0.0 (tag `v5.0.0_release`, commit `5cf9b03`, source JSON sha256 `bcdbec21...cb35`), every one `judgment` with a rubric and only unverified supporting context mappings (no compiled collector is honest at this granularity). Level (L1 70, L2 183, L3 92) is in the title because the clause schema has no level field. Fragments in `asvs-source/fragments/` are the editable source; `tools/build_asvs_pack.py check|build|passages` validates (coverage, length, no 6-word run copied) and generates the pack. Paraphrases and rubrics were written by AI sub-agents and not read by a person for meaning. `rr check standard owasp-asvs --passages` passes (345 of 345 fingerprints). The API Top 10 pack is kept. Next: a practitioner review; then SOC 2 after publication.

### v0.0.0.19 — A local model that works out of the gate
<!-- status: done -->
Done 2026-12-17. `pip install "riskrated[decider]"` (typed-ask, `decider-ai[serve,metal]`, `torchvision`, which decider-ai needs but does not declare) then `rr review setup`: downloads the model, starts the built-in server on a free loopback port, asks two closed questions, prints the `[review]` table. `[review] serve_script = "decider"` makes rr start that server per run from the installed package (private 0700 launcher with this interpreter, 127.0.0.1 only; no project-chosen file runs); `model_label` is then a Hugging Face id or absolute directory, default `Mapika/decider-4b`; a model not on the machine is never downloaded during a review. Run for real once: Apple silicon, macOS 14, CPU (`DECIDER_DEVICE=cpu`; the default Metal device fails with the installed PyTorch). Not run: Linux, CUDA, Windows (refused), `rr review tests` through this path. Not done: publish typed-ask-dependent riskrated to PyPI, so `riskrated[decider]` resolves outside a checkout.

### v0.0.0.15 — Findings to a correction goal
<!-- status: done -->
Done 2026-12-19: `rr ci export-goal` (text and JSON, `riskrated-ci-goal/1`; docs/ci/rr-ci.md). Not done: no JSON schema file (the repo keeps none for other outputs); the goal does not carry the register row text or the step log excerpt (only what `ci-result.json` persists); the acceptance command re-runs the whole `rr ci` (not only the step that raised the finding); not run on a hosted pipeline `[UNVERIFIED]`.

No hand-off exists today: `rr ci` writes json, md, junit and sarif, and a person reads them. Add `rr ci export-goal`: one task per finding (id, file and line, rule, evidence, the check that must pass afterwards) as text or JSON that an agent runner can take as a correction goal, with the re-run command as its acceptance test. Never auto-applies and never changes a gate result.

### v0.0.0.16 — Code graph for impact and scope
<!-- status: spike done -->
Risk factors (impact, scope) need to know what calls a function, which entry points reach it and which data it touches. Today: name-based caller search (`rr draft groom`), Python-only `rr scan --impact`, and the data map. Plan: a call graph from the tree-sitter grammars already used (approximate, by name, labelled as such), checked against a precise index (SCIP indexers) on one language before anyone relies on it; entry points from `rr check routes`; data from the data map. Spike done 2026-12-19: `rr graph build|callers|reach` (Python and TypeScript/JavaScript, opt-in, nothing reads it yet) and a check against SCIP indexes (scip-python, scip-typescript) on click 8.2.2, requests 2.32.3 and hono, 60 sampled functions each. `exact-local`, `imported` and `self-method` edges were right on 97-100% of judged edges (hono 100%) and found 82-97% of the calls the index sees; `method-by-name` was right on 9-79% and `ambiguous:N` on 6-15%. Only the first three are safe for impact or scope scores. Entry points have no ground truth and `function-by-name` never fired, so both are unmeasured. Not done: Rust and Go, `.tsx` against SCIP, feeding the graph into scoring, data from the data map. Dynamic call reporting added: calls whose target is a string are recorded as dynamic sites (`rr graph build` counts them, `callers`/`reach` warn when one could matter) and, when the string comes from a readable table, followed with a `string-table` hint edge; graph file schema v2. Numbers, limits and reproduce commands: [docs/design/code-graph.md](docs/design/code-graph.md).

### v0.0.0.20 — Scanner accuracy, records and release notes
<!-- status: done -->
Done 2026-12-21, from the owner's decisions on the design list found by the 2026-12-19 trial on four real projects:
1. Coupling: when a condition's text cannot be read the decision is `coupling: unknown` (fail closed), and the readers were improved per language (closure parameters, optional chaining, method-chain roots, `matches!`) so it is rare. Measured on four public projects: `unknown` 0.
2. Literal operands (`x ?? ''`, `x or {}`, `cond && "text"`) are constant-folded so no impossible vector is required; only true literals, never names or calls; the tracers project observations onto the remaining conditions. The lock schema is now 2 (one-time regenerate). Residual false-negative risks are in docs/how-it-scans.md 4.1.
3. `--provisional` gives the flat trial score only to rows with no score; `rr register provisional-report` lists discrepancies; `--provisional-override-scored` is the what-if escape.
4. `[scan] exclude` accepts file globs, with a note for an exclude that matched nothing.
5. `rr run` stores the names of failed tests (pytest, cargo, go; otherwise `null` with a reason).
6. A Rust attribute inside a struct pattern is blanked after a failed parse and reported (file:line); the upstream grammar fix is open as tree-sitter-rust PRs #301 and #319 and is not merged. A ready patch is held back until the owner decides whether to post it.
7. `rr graph` reports unresolved dynamic calls, resolves string-keyed dispatch tables (`string-table` label, hint only) and warns when an answer may be incomplete.
Release notes: `CHANGELOG.md`, checked by `release.yml`, published as the GitHub Release by its last job; releases 0.1.0a1 and 0.1.0a2 were back-filled.
Open: import SCIP indexes as a graph source (one-day experiment in the research note); teach the Java/Kotlin tracers' live runs (no toolchain here); run on a real project with a real register (review-checklist A8).

### v0.0.0.21 — SQL predicate evaluation (planned)
<!-- status: pending -->
Plan: `docs/plans/13-sql-predicate-evaluation.md`. SQL `.where` decisions are database-evaluated, so the tracer sees no values and they are untraceable today (a person can waive them: built in 0.1.0a5). Two kinds of evidence to replace the waiver, kept apart: (A) coverage evidence, a hook on SQLAlchemy execution events that probes each leaf per row on the same transaction to learn which truth vectors the project's own tests produced, with NULL as a third value; (B) a generated test that builds fake rows per required MC/DC vector from the project's metadata, runs the real statement on SQLite (then Postgres) and asserts the result matches the boolean model. Ladder: 10.1 SQLAlchemy select/update/delete on SQLite, 10.2 Postgres and more leaf forms, 10.3 raw SQL via a parser, 10.4 other ORMs. Starts with a 2-day spike on one invented app (how many predicates (B) can solve). Nothing built; no database URL from a project is ever used; row data is never logged.

### v0.0.0.22 — Clause natures for the standard packs
<!-- status: done -->
Every `judgment` and `out_of_scope` clause in the five packs has a `nature` (`code-checkable`, `system-behaviour`, `process`, `people`, `not-a-requirement`) and a one-sentence note, assigned by AI and unreviewed. `rr standard list|show`, `rr check standard` and the plan report print "N of M code-verifiable clauses have an encoded monitor". Counts at 2026-12-22: 20 encoded, 285 more code-checkable (ASVS 258, SSDF 13, API Top 10 5, GDPR 6, SOC 2 3), 207 not code-verifiable (6 people, 106 process, 95 system behaviour). Open: a practitioner review of the natures.

### v0.0.0.23 — Monitors for the code-checkable clauses (planned)
<!-- status: pending -->
Build encoded monitors for the 13 code-checkable SSDF clauses first, then the 258 ASVS clauses, so the N in "N of M" rises. Each monitor is a check over the repository (source, tests, configuration, CI files) with positive and negative invented fixtures; it gives partial evidence only. See `docs/plans/09-standards-layer.md` for the collector model.
