---
type: guide
title: What RiskRated is, and how to use it
description: "Plain explainer of riskrated for engineers, QA and auditors: what it does, what is deterministic and what uses a model, how to use it for tests, QA and compliance evidence, and how the risk register is made today."
tags: [overview, risk-register, qa, audit, standards, llm]
timestamp: 2026-12-02
---

# RiskRated: what it is and isn't, and how to use it

> **Status.** pre-release (0.1.0a6). Reviewed by AI only; no human practitioner has reviewed it. The GDPR and privacy features are a proof of concept, untested beyond invented examples.

> **License.** Apache-2.0.

## What it is

riskrated checks that the risks you say matter are backed by tests that exist and pass, and it finds every compound decision in your code (conditions joined with and/or) and shows which test cases each one needs. You keep a risk register; riskrated re-checks it against your tests on every change.

The **risk register** ([glossary](glossary.md#register)) is a list of things that could go wrong, each with a score. riskrated reads the register and your tests and tells you, the same way every time:

* which high risks cite no test, or cite a test that was deleted;
* which tests belong to no risk;
* which [compound decisions](glossary.md#decision) in the code (`if a and (b or c): deny`) are not tested every way that matters ([MC/DC](glossary.md#mcdc));
* evidence against a standard you choose, clause by clause;
* whether the security scanners you chose ran recently and left nothing new, and which findings no risk row covers yet. riskrated reads their reports; it never runs a scanner.

Tests, scanners and standards each see things the others cannot, and none of them sees what is missing, such as a missing size limit. How they fit together: [how-to-baseline-three-ways.md](how-to-baseline-three-ways.md).

Reports record the tool version, the git commit and hashes of the config and the register, so a result can be repeated (exactly which hashes: see the table below). A register is written once and then drifts; riskrated makes a machine re-check the risk-to-test link on every change.

## What it is not

It does not certify compliance against any standard, but can provide supporting evidence of what tests are in place against each risk to aid the audit process. Green means the register and the tests agree with each other. It does not judge whether a test is good or the register is complete. Nothing a model produces is evidence.

## What is deterministic and what uses a model

Plain code: the same input gives the same output, with no model. That includes every gate and `rr ci`. A model is used in exactly three places, only when you run them, and no gate reads their output: `rr draft` (Claude proposes draft risk rows; sends only the files you allow), the optional `rr draft --domain-check` (asks a TypedAsk Decider server on your own machine, loopback only) and `rr review` (advisory test review by a model service you run yourself, loopback only).

Outside those, the only network call is `rr ci publish github --comment`, which posts to the GitHub API with your `GITHUB_TOKEN`.

TypedAsk: a small local service that answers one closed question with a typed answer and a confidence; riskrated ships no server or model. `pip install "riskrated[decider]"` then `rr review setup` installs typed-ask and the open-source Decider server (PyTorch, a large download), downloads a model from Hugging Face, and proves it answers; `pip install "riskrated[typedask]"` adds only the typed-ask library, which can reach or start a server you run.

Draft rows are unscored and count for nothing until a person promotes each one. The one exception is a deliberate per-run trial: `--provisional` is a deliberate per-run trial that counts drafted rows and marks the output NOT a verdict.

<!-- pdf-front-ends -->

## How to use it

| Mode | You do | Run |
|---|---|---|
| 1. Check a register you wrote | list your risks, cite tests, gate CI on it | `rr run`, `rr check coverage`, `rr check trace` |
| 2. Draft a register first | a model proposes rows from your code; you review each | `rr draft run --provider claude-cli --allow 'src/**' --dry-run` |
| 3. Run it on every pull request | add the pipeline file; findings the change touches fail the build, the rest are reported (plain code, no model) | `rr ci template github`, then `rr ci pr` and `rr ci gate` |

Start with mode 1: the 15-minute quickstart in [usage-guide.md](usage-guide.md). Add mode 3 once the gates are green or the gaps are recorded in a ratchet: [ci/rr-ci.md](ci/rr-ci.md). Which language and which checks fit your project: [start-here.md](start-here.md).

## What is built

| Part | State |
|---|---|
| Coverage, trace, run-record, baseline and route gates; matrix and report | Built |
| `rr ci`: pull request report and publish gate (GitHub first; templates for eight other pipelines). No model | Built; GitHub template not yet run on GitHub, other platforms untested **[UNVERIFIED]** |
| Decision scan (MC/DC): Python, Rust, TypeScript, C, C++, Go, Java, Kotlin. Tracing: Python (reference), Rust (`cargo test`), TypeScript (`node --test`), C and C++ (source probes), Go (`go test`), Java and Kotlin (Maven or Gradle with JUnit 5); small fixtures only | Built |
| Standards packs: NIST SSDF, SOC 2 trust criteria, GDPR (unreviewed drafts), and OWASP ASVS and API Top 10 in the separate CC BY-SA package `riskrated-owasp` | Built |
| Personal-data checks and the `gdpr` pack | **Proof of concept, untested beyond invented examples** (see the personal-data chapter) |
| `rr draft` (a model proposes draft rows), data map | Built; `rr draft` needs a Claude login or API key |
| `rr review` (advisory) | Built, but needs a model service you run yourself; none ships |
| Drafting extras: an accept command with an override log, local models, a pull request reviewer, multi-repo, an automotive profile | Not built |
| `rr discover`, `rr llm`, waivers | Not built |
| Other standards (ISO 26262, DO-178C and more) and other privacy laws | Not built |


## Use it to improve your tests

1. **Register the risks you would be embarrassed by**, not everything: security, money, data loss, audit trail. Give each an impact and likelihood.
2. **`rr check coverage`.** Each high risk without a cited test is a to-do, ordered by score.
3. **`rr check trace`.** A dead citation (test renamed or deleted) is a defect in your evidence. Fix first.
4. **`rr map`.** Shows tests that reach a risk's code but are uncited (promote them) and cited tests that reach nothing (suspect).
5. **`rr scan`.** Lists the test vectors that show each condition changes the outcome. A missing vector is a missing test.
6. **Scaffolds.** `rr scan scaffold` and `rr pattern apply` write failing stubs. A stub fails until a person fills it in, so it never counts as evidence by accident.
7. **Mutation checks.** A surviving mutant means no test noticed a negated condition.
8. **CI.** `rr ci pr` on every pull request fails only on findings the change touches; `rr ci gate` checks the whole repository before a release. Report-only first, then enforce. Baseline-and-ratchet records existing gaps and fails new ones.

This improves the *link* between risk and test. riskrated tells you a test is named, exists, runs, reaches the code and (with tracing and mutation) reacts when a condition changes. It does not say the test is good; `rr review` gives a partial, advisory opinion.

## Use it to inform QA

* **Where to test next:** the failing coverage and decision gates are a ranked test plan.
* **What a change touches:** `rr scan --impact REF` and the route gate flag new decisions and handlers since a base commit.
* **Verified versus validated:** you define layers. The first project has two: unit and integration tests (verification) and real-service scenarios (validation). Reports show a risk covered in one but not the other.
* **Outside findings:** `rr findings import` reads a review report, `rr gaps` lists tests to write, `rr verify-fix F-01` reruns the covering tests and records the commit. Until then a fix is "fixed, unverified".
* **A KRI:** gate state per release makes "how many high risks lack evidence" a number you track.

## Use it for compliance and audit

riskrated gathers evidence. It does not assess compliance.

| The auditor wants | riskrated provides |
|---|---|
| The risk method | Scoring model (impact-led or likelihood times impact). Rater, date and rationale per row are fields you fill in; if you leave them empty, nothing records them |
| Risk to requirement to test | Traceability matrix and requirements gate, both directions |
| Repeatable evidence | The report's Document Control table records the tool version, the git commit and branch, whether the working tree was clean, the SHA-256 of the config file and the SHA-256 of the register file. It does not record a hash of the run record or of any source file. The suites are re-run when the report is generated, and the result is pasted in as text, unsigned (checked by generating a report on `examples/seatwise`) |
| Current evidence | Scan results carry versions and an expiry; stale scans fail |
| Controls not loosened | Control baseline compared to the protected base branch |
| Where it is weak | Gaps listed as gaps; skipped-test reports are non-evidential and refused in CI. Waivers, when built, are human-only |
| Evidence against a standard | `rr report --standard <id>`, per clause: automated evidence, what needs a human, what is out of scope |

### Standards it understands today

Applying a standard means riskrated takes each clause of it, runs the checks it has for that clause on your risk register, tests and decisions, proposes the register rows and test stubs that would fill the gaps, and reports per clause what evidence it found and what still needs a person, so you see where your code base has no evidence against the standard, never whether you comply. How it works, step by step: [how-it-applies-a-standard.md](how-it-applies-a-standard.md).

| Pack | Clauses | Disposition | Code-verifiable: encoded of total | Status |
|---|---|---|---|---|
| NIST SSDF 1.1 (SP 800-218) | 42 | 20 compiled, 17 judgment, 5 out of scope | 20 of 20 | unreviewed draft, 66 mappings UNVERIFIED |
| OWASP ASVS 5.0.0 | 345 | 164 compiled, 181 judgment | 164 of 258 | unreviewed draft, written by AI, 557 mappings UNVERIFIED |
| OWASP API Security Top 10 (2023) | 10 | 1 compiled, 9 judgment | 1 of 6 | unreviewed draft, 15 mappings UNVERIFIED |
| SOC 2 Trust Services Criteria (AICPA 2017, points of focus 2022) | 61 | 3 compiled, 46 judgment, 12 out of scope | 3 of 6 | unreviewed draft, written by AI, 82 mappings UNVERIFIED; most criteria are organisational, and a Type 2 report covers a period, which riskrated does not show; not affiliated with or endorsed by the AICPA |
| GDPR, Regulation (EU) 2016/679, selected articles | 54 | 9 compiled, 42 judgment, 3 out of scope | 9 of 15 | unreviewed draft, 43 mappings UNVERIFIED; not reviewed by a data protection officer or counsel |

Counts from `rr standard show gdpr` (or another pack id; the id is required): OWASP 2026-11-22, `gdpr` 2026-12-01 (VERIFIED), NIST SSDF 2026-12-22 (after the monitors were added). The `gdpr` clause ids were compared with an unofficial transcription only, not the official text. The code-verifiable counts come from `rr standard list` (NIST SSDF 2026-12-22, the others 2026-12-21).

* **compiled:** automated checks give *partial* evidence, never evidence the practice is carried out.
* **judgment:** a person assesses it; riskrated supplies the question and context.
* **out of scope:** not assessed, with a reason and an approver.

Each `judgment` and `out of scope` clause also says what kind of thing it asks for. "Code-verifiable" counts the clauses with an encoded monitor plus those a check over the repository could decide or give real evidence on, but that have no monitor yet. The rest depend on people, organisational process or how the running system behaves, and no test over a repository can decide them. The classification is an unreviewed draft, like the packs. See [standards-and-choices.md](standards-and-choices.md).

Every clause must be given one of those three outcomes; a clause with none (undisposed) fails the pack check, so a pack cannot quietly skip a clause. Packs store a paraphrase and a fingerprint of the official wording, never the copyrighted text.

**Planned, not built:** NIST CSF, PCI DSS, ISO 27001 Annex A, IEC 62304 with ISO 14971, ISO 26262, DO-178C, SOX ITGC, and other privacy laws (UK GDPR, CCPA/CPRA, LGPD). Each needs a licensed text where paid and a practitioner to review every mapping. Adding one is data (YAML), not engine code.

A pass is evidence against a check, not compliance, and coverage shows that the register and tests agree, not that the register is complete. No tool-qualification claim is made.

### What you can honestly tell an auditor or a questionnaire

riskrated lists tests that exist and ran, and which risk each one is cited for. It does not show that a control works, that a test is good, or that the register is complete. No ISO 27001, PCI DSS or HIPAA pack exists; only NIST SSDF, SOC 2, OWASP ASVS, OWASP API Top 10 and GDPR packs ship, and all are unreviewed drafts. Having a SOC 2 pack is not having a SOC 2 report: only a licensed CPA firm issues one. You can say "a tool re-checks on every change that each risk we rated high cites a test that exists and passed". You cannot say "we comply with" any standard on this tool's word.

Read the generated documents with these limits in mind:

* The report is titled "Risk-register coverage report" (`--legacy-title` restores the old, overstated title "V&V Compliance Audit Report"). It is an aid for an auditor, not a compliance statement.
* A row status of `CLOSED` means a test is named for the row in every layer and each cited layer was executed. `covered (cited, not executed)` means a cited layer was only listed. Neither means the risk is closed or the control works.
* A validation layer of kind `manifest` lists scenarios. `rr run` records it as `not-run`, and the Validation column of the report names scenarios that riskrated never executed.
* The ratchet file is a list of accepted findings with a name and text, not a signed waiver. It has no date, expiry or signature. Protect it with code owners and branch protection.
* Provisional (model-drafted) rows are not listed in the generated report or matrix. The report's row count and covered count cover the reviewed register only. An auditor who is given only the report will not learn that drafted rows exist; tell them.
* After `rr matrix` writes its output into a folder that git does not ignore, the next `rr report` can print "Working Tree State: DIRTY", because of the matrix file itself.

## The pieces, in plain terms

| Piece | What it does | Command |
|---|---|---|
| Register | Your risks: what can go wrong, score, code location, covering tests | `riskrated.toml` points at it |
| Coverage gate | Every risk at or above a score cites evidence in every test layer | `rr check coverage` |
| Trace gate | Every cited test really exists | `rr check trace` |
| Run record | Runs your suites, records pass or fail per layer | `rr run` |
| Decision scan | Finds compound yes/no decisions and the test cases (MC/DC) that prove each condition matters | `rr scan` |
| Tracing | Checks real test runs exercise those cases, not just that a test is named | `rr trace` |
| Mutation check | Flips one condition of a security decision; does any test fail? | `rr mutation`, `rr check mutation` |
| Test map | Static map of which tests reach which code | `rr map` |
| Route map | Every new HTTP handler file needs a security risk row | `rr routes`, `rr check routes` |
| Scans and findings | Records bandit, pip-audit and outside-review results as dated evidence | `rr scans`, `rr findings`, `rr gaps` |
| Pattern packs | Test scaffolds for a recurring weakness | `rr pattern` |
| Standards layer | Recommends what to cover for a standard; reports evidence against each clause | `rr plan`, `rr report --standard` |
| Reports | Traceability matrix and audit working paper | `rr matrix`, `rr report` |
| Pipeline | Runs the checks on every pull request (touched findings fail) and before a release (any finding fails); writes JSON, Markdown, JUnit and SARIF and posts one pull request comment | `rr ci pr`, `rr ci gate`, `rr ci publish github` |
| Control baseline | Records gate settings; loosening needs a visible change record | `rr baseline update\|diff`, `rr check baseline` |
| Draft rows | A model proposes rows from code; checked against the source, shown without a rating. `rr draft apply` adds them to your register only as provisional rows that no gate counts | `rr draft` |
| Test review | A model answers typed questions on whether a test reduces risk; advisory | `rr review` |
| Data map | Which systems hold which data classes; is an AI vendor approved for that class | `rr check data-map` |
| Personal-data checks (proof of concept, untested) | Which systems hold personal data and what was decided about each; a rule check per privacy regime (GDPR first; another law is a data file); a finder for code names that look personal | `rr check data-map`, `rr privacy` |
| Tag cross-check | `vv:` comment tags tie tests to rows and decisions | `rr vv scan\|check\|compare` |

One strict `riskrated.toml` drives everything; an unknown key is an error. Gates exit 0 (pass), 1 (gate failed) or 2 (configuration or register error). A missing or broken input fails closed.

## Where AI is used, in detail

**Plain code (no model; the one network call is `rr ci publish github --comment`, which posts to the GitHub API with your `GITHUB_TOKEN`):** `rr ci` (every step it runs and the report it writes), `rr run`, every `rr check ...` (coverage, trace, routes, authz, mutation, baseline, data-map, standard), `rr scan`, `rr trace`, `rr mutation`, `rr map`, `rr routes`, `rr plan`, `rr report`, `rr matrix`, `rr scans`, `rr findings`, `rr pattern`, `rr privacy` (including the finder that lists code names that look personal), and the checks that validate whatever a model returns.

**Uses a model, only when you run it:**

| Command | What the model does | Which model, today | What leaves your machine |
|---|---|---|---|
| `rr draft run` | Reads slices of your code and proposes draft risk rows (and, for personal data, outcomes to consider) | Claude only. `anthropic-api`: your Anthropic API key, read from the `ANTHROPIC_API_KEY` environment variable. `claude-cli`: the `claude` command on your machine, using whatever it is logged in with, for example a subscription. `file`: replays recorded answers and uses no model. No other provider is built. | Only files you allow with `--allow`, after a best-effort filter for secrets and personal data. `--dry-run` sends nothing and prints the file paths, line ranges and character counts, not the text. To read the exact text, see [how-it-drafts.md](how-it-drafts.md#see-the-exact-text-before-you-send). Do not run it on code that holds regulated personal data: [Before you run it on regulated code](how-it-drafts.md#before-you-run-it-on-regulated-code). |
| `rr draft run --domain-check` | Optional second question about a draft's register domain | A TypedAsk Decider server you run yourself on a loopback address. riskrated ships none. | riskrated talks only to loopback. |
| `rr review tests` | Says whether a test a row cites checks what the row claims. Advisory only. | A model service you run yourself on a loopback address (`decider`). riskrated ships none. `fixture` gives canned answers for tests. | riskrated talks only to `127.0.0.1`. |

**What stops a model from deciding anything.** Code, not the model, checks every answer: a path, function, test or clause id that does not exist, a quote that is not in the file, or text claiming compliance is rejected. Draft rows are written `proposed` and `not-evidence`, and the model's suggested rating stays hidden until you ask for it with `--reveal`, so you rate the row first.

**What was run.** `claude-cli` was run live on an invented project and on a public Rust repository. `anthropic-api` was never run live (no key was available). Whether your subscription's terms allow scripted use of `claude -p` is for you to check **[UNVERIFIED]**. The false-positive rate of drafts has not been measured by a second reviewer.

## Where the register comes from

By hand. riskrated writes no register on its own. The usage guide shows one row and the fields it takes.

None of these creates an accepted row:

| Source | Produces | Status |
|---|---|---|
| `rr plan recommend/apply` | Proposed rows and stubs for a standard's clauses | `proposed`, `not-evidence`, separate file |
| `rr draft` | Rows proposed from code by a model. `rr draft apply` writes them into the register file | `status: provisional`, no score, `not-evidence`; no gate counts them until a person promotes each row |
| `rr findings import`, `rr gaps` | Outside-review findings, tests to write | Working paper; a person adds rows |
| `rr check routes` | Forces a security row per new route file | A gate |
| `rr scan` | Lists compound decisions no row covers | A prompt |
| `rr map` | Suggests rows for a test | Suggestion |

**Not built:** automatic discovery of risks from rule packs and model triage of the candidates (`rr discover` and `rr llm` are not commands).

Today the register is as good as whoever read the code. `rr draft` can speed up the first read; a person still decides every row.

## Where the register goes wrong without help

| Failure | What catches it today |
|---|---|
| A risk nobody thought of | Nothing complete. Route and decision gates catch two shapes; automatic discovery is not built |
| A risk scored low to avoid work | Impact-led scoring (likelihood raises a tier by one, never lowers it); baseline blocks loosened thresholds |
| A cited test that does not test the risk | Tracing and mutation, for decisions only |
| Stale evidence | Dead-citation gate, scan expiry |
| Reviewer rubber-stamps a draft | `rr draft` hides ratings until `--reveal`; `apply` writes only provisional rows with no score that no gate counts, so each needs a person's score to count. Untested with a second reviewer |

