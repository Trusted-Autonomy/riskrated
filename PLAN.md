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
<!-- status: pending -->
One shared set of skipped folders with defaults (VCS, virtualenvs, dependency and build output, `.riskrated/`), a configurable allowlist (`[scan] include`), per-folder suggestions from `rr draft languages` when a folder looks generated or built, and `rr scan` reading `riskrated.toml` without a flag. Today `scan`, `plan` and `draft` each keep their own list.

### v0.0.0.7 — Go decision analyzer and tracer
<!-- status: pending -->
`rr scan --languages go`: the decision forms, `go test` tracing, corpus and docs/languages.md row. Scoped in the assessment of 2026-12-14.

### v0.0.0.8 — Java and Kotlin decision analyzers and tracers
<!-- status: pending -->
Java first (shared JVM tracing runtime and build-tool handling with Kotlin), then Kotlin. Gradle and Maven test running.

### v0.0.0.9 — Groom: latent code and duplicates
<!-- status: pending -->
Separate "no callers, public or unwired" (still a risk, latent) from dead code; never demote a public item; evaluate a duplicate rule that uses `same_risk_as` plus a lexical twin on data that was not used to tune it.

### v0.0.0.10 — SOC 2 standards pack (draft)
<!-- status: pending -->
A pack under `standards/packs/` for the SOC 2 trust criteria that code and CI can evidence (logical access, change management, monitoring and logging, availability, confidentiality, processing integrity), paraphrased, each clause `compiled`, `judgment` or `out_of_scope`. Needs a licensed copy of the criteria and an auditor to review before anyone relies on it (docs/adding-a-standard.md).

### v0.0.0.11 — Human practitioner review
<!-- status: pending -->
A person who builds or audits assurance systems reads the docs, the P0 fixes and the standards packs. The status line "Reviewed by AI only" stays until this is done.

### v0.0.0.12 — Publication: contribution policy and PyPI
<!-- status: pending -->
Pick DCO or CLA, install its bot and write CONTRIBUTING.md; publish to PyPI at the same time the repository becomes public.
