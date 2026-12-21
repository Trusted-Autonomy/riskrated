# Changelog

One section per release, newest first. The section for a version is the text of that version's GitHub Release:
`release.yml` fails the run if the section is missing. Format and rules: [RELEASING.md](RELEASING.md).

Every release so far is an alpha. **Reviewed by AI only; no human practitioner has reviewed it.** It reports evidence
against checks you state; it is not a compliance or certification tool.

## Unreleased

Changes since 0.1.0a2. The heading becomes the version and date at release time; `release.yml` needs that section.

### Changed (regenerate your lock once: `rr scan --update`)
- The decision lock is schema 2. An old lock is refused with a message that names the command.
- A decision whose conditions cannot all be read is labelled `coupling: unknown` instead of being treated as independent; the scan prints how many.
- The readers that find which variables a condition uses were improved for Rust, TypeScript, Python, Go, Java, Kotlin and C (closure parameters, optional chaining, method-chain roots, `matches!`): decisions that really share a variable are now labelled so.
- Literal operands such as `x ?? ''`, `x or {}` and `cond && "text"` are folded, so the scan no longer requires a vector no test can produce. The tracers match observations to the remaining conditions. Rules and the remaining false-negative risks: docs/how-it-scans.md, section 4.1.
- `rr --provisional` applies the trial score only to provisional rows that have no score. `--provisional-override-scored` restores the old behaviour for what-if runs.
- The run record is schema 2: it stores the names of failed tests (pytest, cargo test, go test; `null` with a reason otherwise). Old records are still read.

### Added
- `rr register provisional-report`: every provisional row, its own score, the trial score, and where they disagree.
- `[scan] exclude` accepts file globs (`**/build.rs`); an exclude that matched nothing prints a note, and the scan summary counts what each exclude removed.
- A Rust attribute inside a struct pattern no longer fails the whole file: it is blanked after a failed parse and reported with file and line.
- `rr graph` records unresolved dynamic calls (`importlib.import_module`, `getattr`, `obj[name]()`, `import(x)`), resolves string-keyed dispatch tables with a hint label `string-table`, and warns when an answer may be incomplete. The graph file is schema 2.
- `CHANGELOG.md`; the release workflow creates the GitHub Release from it.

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
