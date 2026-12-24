# Command reference

Every command, grouped. `rr --help` lists every group with a line of help; `rr GROUP --help` shows its subcommands. A test keeps both in step with this page. Terms are in the [glossary](glossary.md).

Exit codes: `0` pass, `1` a gate failed, `2` configuration, register or run-record error, `3` reserved. Everything is driven by a `riskrated.toml` (strict: unknown keys are errors).

## Everyday

```
rr init [--config F] [--force]         write a minimal riskrated.toml and risk_register.yaml (never overwrites without --force)
rr scan decisions DIR [--languages L]  list the decisions and the vectors a test set must show (static; docs/languages.md)
rr scan --update . --include GLOB      write the decisions lock
rr scan --check .                      fail if decisions changed since the lock
                                       (skipped folders and [scan] include/exclude: docs/folders.md;
                                       `exclude = ["**/build.rs"]` leaves files out; --config FILE also on
                                       --sample, --census, --impact)
rr trace run [--language L] [--python P]  run your tests and record which vectors they showed (python, rust, typescript, c, cpp, go, java, kotlin)
rr trace check|report|mutate           re-verify, re-render or mutation-check a stored trace run
                                       (--dispositions FILE: waive a SQL predicate the database evaluates,
                                       by hand-written record; docs/how-it-traces.md section 6)
rr map                                 which tests exercise which register rows and decisions (test-mapping.json/.md)
rr run                                 run each layer's suite, write .riskrated/run-record.json (names of failed tests included, when known)
rr check coverage                      every risk >= min_score cites evidence in every layer
rr check trace                         every citation resolves to a real test or scenario
rr check all                           run every configured check
rr register render                     the register as markdown tables
rr register provisional-report [--format text|json]  every provisional row: own score, trial score applied, discrepancy with the gate (read-only)
rr matrix --report-version 1.0.0       traceability matrix
rr report --report-version 1.0.0       audit working-paper report (hashes, tool version, git SHA)
rr --provisional CMD                   try run, check, report, matrix or register render with model-drafted rows counted; a row with no score gets one flat trial score (not a rating), a row a person scored keeps its score; marked NOT a verdict (docs/how-it-drafts.md)
rr --provisional [--provisional-score N] CMD   the trial score (default [gate].min_score)
rr --provisional --provisional-override-scored CMD   what-if only: the trial score also replaces scores a person wrote
```

Language extras: `rust`, `typescript`, `c`, `cpp`, `go` (`pip install "riskrated[rust]"`; see [languages.md](languages.md)).

`rr scan decisions`, `rr scan --check` and `rr scan --update` end with count lines, each printed only when the count is above zero:

```
N decisions have unknown coupling          the language reader could not read a condition (docs/how-it-scans.md, section 4)
N constant operands folded in M decisions  literal operands were removed from M decisions (docs/how-it-scans.md, section 4.1)
```

`--verbose` (on `rr scan decisions`, `--check` and `--update`) lists the decision ids behind both lines; with `--summary` it adds `unknown_coupling_ids` and `folded_operand_decision_ids`. `--summary` always has `unknown_coupling_decisions`, `constant_operands_folded` and `decisions_with_folded_operands`. The decisions lock is `schema_version` 2; an older lock is refused with "regenerate it with `rr scan --update`" and `rr scan --update` replaces it (`[lock-schema-upgrade]` in the re-review list).

## Pull requests and CI

Plain code, no model ([ci/rr-ci.md](ci/rr-ci.md)).

```
rr ci pr [--base REF]                  pull request report: each finding labelled touched or not; fails on touched ones
rr ci gate                             publish gate: whole repository, fails on any finding the ratchet has not accepted
rr ci publish github [--comment]       annotations, job summary and one pull request comment (the only network call outside the model commands)
rr ci template [PLATFORM] [--out F]    print a pipeline file (github, gitlab, circleci, buildkite, azure, bitbucket, jenkins, codebuild, generic)
rr ci export-goal [--format text|json]  turn the findings of the last `rr ci` run into a correction goal, one task per finding (never applies a fix)
rr ratchet init|update|check           accept today's findings so only new ones fail
rr baseline update|diff                record or compare the control baseline (row removals, loosened settings)
rr score compare|export|map-legacy     compare ratings between raters, export them, map legacy scores
rr assurance --report-version V        write the assurance-case document
```

## Evidence gates

Each is off unless its `riskrated.toml` table is present; none changes the output of the commands above. Using tests, scanners and standards together: [how-to-baseline-three-ways.md](how-to-baseline-three-ways.md). Scanner CI steps: [ci/scanners.md](ci/scanners.md).

```
rr scans record|check|list|show|baseline  scan results (SARIF 2.1.0, bandit, pip-audit, generic) as evidence with versions and an expiry
rr scans propose                          register-gap proposals for unbaselined scan findings no row covers (writes a draft file; the register is not changed)
rr check scans                            cited scans exist, are unexpired, current and not above baseline
rr findings import|status|check           external-review findings, provenance, fixed-unverified state
rr verify-fix F-01                        rerun the covering tests of a finding, record the commit
rr gaps --format t-sec                    the open gaps as a T-SEC gap list (round-trips through import); rows below the coverage gate are listed only when a run record exists, else stderr says how many `rr check coverage` fails
rr routes map|baseline|accept             route file -> security risk rows
rr check routes --base-ref REF            every new route file has a security row (per file, not per route; a note names passing files whose row cites no test; a low honest score can fail a file while a high one passes, and the score is not a reason to change)
rr authz list / rr check authz            authorization decisions have the MC/DC vectors the solver requires
rr mutation run|list / rr check mutation  security decisions are mutation-tested, evidence bound to source hashes
rr pattern list|show|apply                test-scaffold pattern packs (cross-tenant-object-auth)
rr vv scan|check|compare|trace            V&V tags and their static cross-check (docs/vv-tags.md)
```

## Drafting and review

Models are used here only when you run them; no gate reads the output.

```
rr draft languages|plan|run|show|resolve|apply|eval  model-drafted risks; `apply` writes PROVISIONAL rows that no gate counts (default deny; not evidence)
rr draft run --dry-run                               what would be sent: paths, line ranges and counts
rr draft groom DRAFTS... --source PATH               ADVISORY triage of drafted risks: keep, needs-human or a named demotion; edits nothing (docs/groom.md)
rr draft groom eval --groomed DIR --review FILE.tsv  score a groom run against a person's verdicts
rr review tests                                      ADVISORY per-test quality review via a local model server (docs/review.md)
```

## Code graph (experimental)

A spike. Edges are resolved by name and each carries a label; no gate, `rr scan --impact` or `rr draft groom` reads the graph. Which labels to trust: [design/code-graph.md](design/code-graph.md).

```
rr graph build [--root DIR] [--config F] [--languages python,typescript] [--out F] [--dynamic]   definitions and labelled call edges, written to .riskrated/code-graph.json; prints "N unresolved dynamic call sites in M functions"; --dynamic lists every site
rr graph callers TARGET [--depth N] [--labels L,...] [--no-tests] [--dynamic] [--json]          who calls TARGET, directly and through other callers
rr graph reach TARGET [--depth N] [--labels L,...] [--no-tests] [--dynamic] [--json]             which entry points reach TARGET
```

Calls whose target is a string (`import_module(x)`, `getattr(o, name)`, `T[k]()`, `import(x)`, `obj[k]()`, `eval`) are recorded as dynamic sites, not edges. When the string comes from a table the graph can read, it adds an edge labelled `string-table` (a hint, never trusted). `callers` and `reach` print `WARNING: the answer may be incomplete: K dynamic call sites could reach this` when an unresolved site could change the answer; `--dynamic` lists those sites and `--json` carries them under `dynamic`. `reach` with no entry point says whether the graph has dynamic sites. The graph file is schema v2; a v1 file is refused with "regenerate with `rr graph build`". Details and limits: [design/code-graph.md](design/code-graph.md#dynamic-calls).

## Privacy

```
rr check data-map                      data classes, AI-vendor register and Python egress (docs/data-map.md)
rr privacy regimes|candidates|where    personal-data regimes (GDPR first), a finder for names that look personal, and where each system stores and sends the data; proof of concept, untested beyond invented examples (docs/privacy.md)
```

## Standards

Nothing these generate is evidence. How it works: [how-it-applies-a-standard.md](how-it-applies-a-standard.md); packs: [standards-and-choices.md](standards-and-choices.md); authoring: [adding-a-standard.md](adding-a-standard.md).

```
rr standard list|show                   list or show a standard's constitution
rr plan recommend --standard nist-ssdf  write an editable coverage plan (`--as-of YYYY-MM-DD`: the date recorded scans are judged against; recorded scans and CI config are alternative evidence for some clauses)
rr plan check|apply                     generate failing scaffold stubs and proposed register changes
rr report --standard nist-ssdf          evidence against each clause
```
