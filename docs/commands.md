# Command reference

Every command, grouped. `rr --help` lists every group with a line of help; `rr GROUP --help` shows its subcommands. A test keeps both in step with this page. Terms are in the [glossary](glossary.md).

Exit codes: `0` pass, `1` a gate failed, `2` configuration, register or run-record error, `3` reserved. Everything is driven by a `riskrated.toml` (strict: unknown keys are errors).

## Everyday

```
rr init [--config F] [--force]         write a minimal riskrated.toml and risk_register.yaml (never overwrites without --force)
rr scan decisions DIR [--languages L]  list the decisions and the vectors a test set must show (static; docs/languages.md)
rr scan --update . --include GLOB      write the decisions lock
rr scan --check .                      fail if decisions changed since the lock
                                       (skipped folders and [scan] include/exclude: docs/folders.md)
rr trace run [--language L] [--python P]  run your tests and record which vectors they showed (python, rust, typescript, c, cpp, go, java, kotlin)
rr trace check|report|mutate           re-verify, re-render or mutation-check a stored trace run
rr map                                 which tests exercise which register rows and decisions (test-mapping.json/.md)
rr run                                 run each layer's suite, write .riskrated/run-record.json
rr check coverage                      every risk >= min_score cites evidence in every layer
rr check trace                         every citation resolves to a real test or scenario
rr check all                           run every configured check
rr register render                     the register as markdown tables
rr matrix --report-version 1.0.0       traceability matrix
rr report --report-version 1.0.0       audit working-paper report (hashes, tool version, git SHA)
rr --provisional CMD                   try run, check, report, matrix or register render with model-drafted rows counted; marked NOT a verdict (docs/how-it-drafts.md)
```

Language extras: `rust`, `typescript`, `c`, `cpp`, `go` (`pip install "riskrated[rust]"`; see [languages.md](languages.md)).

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

Each is off unless its `riskrated.toml` table is present; none changes the output of the commands above.

```
rr scans record|check|list|show|baseline  scan results (bandit, pip-audit, generic) as evidence with versions and an expiry
rr check scans                            cited scans exist, are unexpired, current and not above baseline
rr findings import|status|check           external-review findings, provenance, fixed-unverified state
rr verify-fix F-01                        rerun the covering tests of a finding, record the commit
rr gaps --format t-sec                    the open gaps as a T-SEC gap list (round-trips through import)
rr routes map|baseline|accept             route file -> security risk rows
rr check routes --base-ref REF            every new route file has a security row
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
rr graph build [--root DIR] [--config F] [--languages python,typescript] [--out F]   definitions and labelled call edges, written to .riskrated/code-graph.json
rr graph callers TARGET [--depth N] [--labels L,...] [--no-tests] [--json]          who calls TARGET, directly and through other callers
rr graph reach TARGET [--depth N] [--labels L,...] [--no-tests] [--json]             which entry points reach TARGET
```

## Privacy

```
rr check data-map                      data classes, AI-vendor register and Python egress (docs/data-map.md)
rr privacy regimes|candidates|where    personal-data regimes (GDPR first), a finder for names that look personal, and where each system stores and sends the data; proof of concept, untested beyond invented examples (docs/privacy.md)
```

## Standards

Nothing these generate is evidence ([standards-and-choices.md](standards-and-choices.md), [adding-a-standard.md](adding-a-standard.md)).

```
rr standard list|show|compile           list, show or compile a standard's constitution
rr plan recommend --standard nist-ssdf  write an editable coverage plan
rr plan check|apply                     generate failing scaffold stubs and proposed register changes
rr report --standard nist-ssdf          evidence against each clause
```
