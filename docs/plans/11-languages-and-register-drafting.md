---
type: plan
title: Phase 8 - Model-drafted risk registers and more languages (TypeScript, C++, Rust, JavaScript)
description: Ordered development to (a) let a model, first Claude through a swappable provider, draft a risk register that a person reviews, and (b) extend decision (MC/DC) analysis and tracing to TypeScript, then C++, then Rust, then JavaScript. Also states what is shippable today and the minimum to use Claude through the abstraction.
tags: [assurance, llm, risk-register, mcdc, typescript, cpp, rust, javascript, phase-8]
timestamp: 2026-12-09
---

# Phase 8: model-drafted registers and more languages

Status (checked 2026-12-09): **stage A (`rr draft`) is built and on `main`; everything else is design only.**
`git log -- src/riskrated/draft` shows its commits on `main`, and `rr draft --help` lists `languages`,
`context`, `domains`, `facts`, `plan`, `prompt`, `run`, `validate`, `import`, `domain-check`, `show`,
`list`, `resolve`, `apply` and `eval`. Only `apply` edits the register, and only by adding rows marked
`status: provisional`. What is and is not built, step by step: DR10. Not re-run for this header: the test
suite. It extends `02-decision-engine.md`, `04-mcdc-verification.md`, `06-llm-layer.md` and
`09-standards-layer.md`. Where it conflicts with plan 06's start condition and its "fine-tuning is out of
scope" line, section 8 records the owner's decisions. How stage A works, in plain words:
`docs/how-it-drafts.md`.

The plan has two parts. Part A (sections 0 to 10) is the ordered plan, the decisions and the red team. Part B
(DR1 to DR13, after section 10) is the design record of the drafting wrapper: the shape, safeguards,
evaluation, local models, MC/DC fit, PR review, and what was checked.

## 0. The two questions, answered first

### 0.1 What is shippable today

Facts were checked on `main` at `5b73bbc` (version 0.0.1), as of 2026-11-22 and not re-verified since,
except where a row says otherwise. The repo has moved on (for example `rr draft` now exists).

| Fact | Evidence |
|---|---|
| The test suite passes | VERIFIED: `pytest -q` gave 1405 passed, 6 skipped in 226 s on this machine |
| The coverage, trace, matrix and report gates match the old first-adopter tooling | `docs/integration/cutover-parity-run.log` ends "10/10 comparisons identical". Read, not re-run here |
| Decision (MC/DC) engine and tracer exist, for Python only | VERIFIED: `rr scan`, `rr trace`, `rr mutation` answer `--help`; decisions are read from `.py` only (`register_scope.py` says so) |
| No waivers or signing | VERIFIED: `rr waiver` is "invalid choice" (Phase 3 not built) |
| No discovery and no model layer | VERIFIED as of 2026-11-22: `rr discover` and `rr llm` were "invalid choice" and nothing in the repo called a model. Re-checked 2026-12-09: `rr discover` and `rr llm` are still "invalid choice", but `rr draft run` can now call a configured model (default deny) |
| No `LICENSE` file and no release tag | VERIFIED: `ls LICENSE*` fails, `git tag` is empty |
| Reviews were by AI only; schema is provisional v1 | README; plan 00 open items O8 and O9 |

What can be used now, **inside the first adopter's Python projects, as a working-paper tool**:
register, coverage gate, trace gate, scoring and baseline, report and matrix, scan, findings, route and
authorization gates, Python MC/DC with mutation check, and the NIST SSDF plan loop (its pack is an
unreviewed draft).

What must not be shipped to anyone outside, and why:

* no license file at the time of writing (since replaced by Apache-2.0);
* the register schema is provisional until a second human rater calibrates it (milestone 1.2, O8);
* Gate A in plan 00 needs a pilot by a team that did not write the library (R21);
* no human practitioner has reviewed the scoring, the standards mapping or the decision engine (O9);
* no waivers or signing, so MC/DC runs in no-waivers mode only;
* nothing for TypeScript, C++, Rust or JavaScript.

### 0.2 The minimum to use Claude, through the abstraction, to build the risk register

Seven pieces plus the context brief (A3b), section 5 stage A. The quickest way to try it is the skill route
(stage A0), which needs only A3 to A7 and not A1 or A2. Everything else (more standards, local models, PR
review, other languages) can wait.

| # | Piece | New or reused |
|---|---|---|
| A1 | A job-shaped API, `RiskDrafter.identify_risks(component)` and `RiskDrafter.enrich_unrated(proposal)`, each returning proposals only. Under it, a narrow transport `complete(messages, response_schema) -> JSON` with three providers: `file` (replays recorded responses), `anthropic-api` (HTTPS to the Messages API, key from an environment variable, model id from config) and `claude-cli` (`claude -p`, no tools, empty working directory) | new, standard library only |
| A2 | Consent and egress: an `[llm]` table in strict `riskrated.toml`, default deny, allow-listed paths, a fixed denylist (keys, env files, `.git`), and `--dry-run` that prints exactly what would be sent | new |
| A3 | Fact pack for one Python repo: the file outline, routes, decisions, tests and rows that exist, content-hashed | reused: `rr map`, `rr scan decisions`, `rr routes map`, the `plan` collectors |
| A3b | Context brief and outcome catalogue: a person confirms a one-page description of what the system does and what a bad day looks like; the target profile supplies the harm types. Without it the model has code facts but no idea which outcomes matter | new, small |
| A4 | Two prompts with fixed output schemas: (i) fill in the risk text of the draft rows that `rr plan apply` already proposes as "UNRATED: ... a person must say what risk they protect"; (ii) draft rows for components and standard clauses with no evidence | new |
| A5 | Deterministic validators: schema, every quoted line exists in the cited file, every path resolves, every clause id exists in the pack, ids unique, scores inside the bands; a corpus of bad drafts that must all be rejected | new, reuses the register loader and path resolver |
| A6 | `rr draft` writes proposals in the existing `rr-standards-proposals` shape (`status: proposed`, `evidence_status: not-evidence`) to a drafts folder that no gate reads | reused file shape |
| A7 | Audit log in `.riskrated/llm-log/` (model id, prompt hash, input hashes, response), gitignored | new |

That is the minimum to get a Claude-drafted register in front of a person. The minimum to be **allowed to
believe it** adds A8, the gold-set check against the first adopter's service's 90 hand-written rows, with thresholds
committed before the first run.

The smallest useful spike is A1, A2, A5 and A6 with a crude fact pack (a file list). It can run on the
first-adopter service without A3 or A4(ii). [INFERENCE: a few days; not measured.]

Why this is small: the repo already has the proposal file shape, the `UNRATED` draft rows (22 `add_row`
proposals in the committed first-adopter run), the register loader, the path resolver and the rule that
the register is never edited by a tool.

## 1. Goal and why now

The part of the process that needs judgment is finding the risks: what could go wrong in this project, how
bad, under which standard. Today a person does all of it. A model can draft it quickly and a person can
review it. Separately, every deterministic gate for MC/DC stops at Python, while the first targets the owner
cares about are written in TypeScript, C and C++, and Rust.

The two tracks are independent. Track one (stage A) works on **any language** from the first day because a
model reads source as text; only MC/DC, routes and authorization maps are language specific.

## 2. Scope and non-goals

In scope: the provider abstraction; drafting and enriching proposed rows; validators; evaluation against a
known register; the language-neutral base for new analyzers; TypeScript, C++, Rust and JavaScript analyzers,
tracers or evidence adapters, test-tag conventions and scaffolds; a PR reviewer that proposes register
updates; local-model stages.

Not in scope: any model in a gate path; a model producing evidence; a compliance or certification claim; C#
and Java; route and authorization maps for non-Python frameworks (separate work, named in section 8);
MISRA-style rule checking; replacing the compiler's own coverage tools.

## 3. Inputs (reuse)

* `src/riskrated/plan/` (facts, collectors, recommend, generate) and the proposals file shape.
* `src/riskrated/standards/` packs and the clause ledger (NIST SSDF 42 clauses, OWASP API Top 10 10 clauses).
* `src/riskrated/decisions/` (Python analyzer, lock, impact) and `src/riskrated/tracing/` (rewriter, gate,
  evidence). The impact and scope code is Python-only today (`impact.py` sets `is_python`;
  `register_scope.py` rejects non-`.py` files) and needs a language dispatch.
* Plan 02 T4 (tree-sitter base) and plan 04 T5 (evidence format v1), neither built.
* The independent Rust MC/DC oracle named in plan 00 decision D11.
* The first adopter's service's hand-written register (90 rows) and its git history, as a gold set.

## 4. Interfaces produced

* `riskrated.llm` package, optional extra `riskrated[llm]`; gate modules must not import it (a test enforces
  it, as plan 06 requires).
* Provider config: `[llm] provider = "anthropic-api" | "file" | "openai-compatible"`, `model`, `allow_paths`,
  `max_tokens_per_run`; the key is read from an environment variable and is never stored in a file.
* CLI: `rr draft [--standard ID] [--component NAME] [--dry-run]`, `rr draft show`, later `rr review-pr`.
* Output: a drafts folder with `register-proposals.yaml` in the existing schema, plus a `model:` block
  (provider, model id, prompt hash, input hashes). No gate reads it.
* Analyzer interface (language to decisions) with an allowlisted plugin entry point (decision D2).
* Evidence format v1: language-neutral JSON that a tracer or a native tool can write, bound to a run record.

## 5. Ordered development

```
 stage A  minimum Claude drafting (any language) ---------------------+--> stage G  PR reviewer
    |                                                                  |
    +--> stage H  local models (needs A8 gold set), runs in parallel   |
    |                                                                  |
 stage B  language-neutral base (parallel with A)                      |
    |                                                                  |
    v                                                                  |
 stage C  TypeScript ---> stage D  C++ ---> stage E  Rust ---> stage F  JavaScript
          (each has its own go/no-go; each extends G and H to that language)
```

Order of the languages is the owner's: TypeScript, C++, Rust, JavaScript. Sizes are in section 9.

### Stage A: minimum Claude drafting

| Task | Description | Acceptance check |
|---|---|---|
| A1 | `RiskDrafter` (`identify_risks`, `enrich_unrated`) over a transport `complete(messages, response_schema)`; providers `file`, `anthropic-api`, `claude-cli`. The API is shaped to cataloguing risks, not to chat: a request names a component or an UNRATED proposal, an answer is a list of drafts. HTTPS from the standard library, so the extra adds no dependency | Swapping provider changes config only; a test proves the gate modules do not import `riskrated.draft` or any provider |
| A2 | `[llm]` consent table, default deny, path allowlist, denylist, secret redaction, `--dry-run`. **Built:** default deny, per-run flags or the table, denylist, redaction, dry run. **Not built:** putting `allow_paths` into a control baseline (the assurance baseline today ratchets row scores, not config); until then a widened `allow_paths` is visible only as a change to `riskrated.toml` in review | Nothing is sent without a grant; a denylisted file never appears in a dry run (both tested); baseline loosening check remains open |
| A3 | Fact pack builder for one Python repo, size-budgeted by component, content-hashed | The same tree gives byte-identical output |
| A3b | Context brief and outcome catalogue. The code says what the system does, not what harm matters. A person confirms a one-page brief (purpose, users, assets, what is regulated, what a bad day looks like), and the target profile supplies the outcome catalogue (the impact classes and harm types for that target, as data). The fact pack carries both; the model must work from an outcome back to the code that can cause it and must list its assumptions | A draft row that names an outcome not in the catalogue or brief is rejected; an unknown outcome becomes an open question, never a guess |
| A4 | Prompts and response schemas for (i) enriching `add_row` proposals and (ii) drafting rows per component and clause. The model suggests impact class and likelihood with a rationale and a quote; suggestions are stored and shown to the reviewer only after the reviewer rates (plan 06's anchoring rule) | Schema-invalid output is rejected and logged, never repaired silently |
| A5 | Deterministic validators and a bad-draft corpus (invented path, invented quote, unknown clause id, duplicate id, score out of band, quote not in the cited file) | Every bad draft is rejected; every rejection is logged with its reason |
| A6 | `rr draft` writes `register-proposals.yaml` in the existing shape to a drafts folder | `rr check coverage` and `rr report` output are byte-identical with and without a drafts folder present |
| A7 | Audit log with model id, prompt hash, input hashes and response; retention setting; gitignored | A model or prompt change is visible in the log and marks earlier drafts stale |
| A8 | Gold-set check: draft against the first adopter's service and compare with its 90 rows. Report recall (a draft overlaps the code of a known row), precision from a human-labelled sample, invented-quote rate, run-to-run agreement. Thresholds committed before the first run | Numbers recorded; a second rater labels a subset (O8) or the report says one rater only |
| A9 | Human merge path: a person copies an accepted proposal into the register. An `accept` command with an override log can come later | Register is never edited by the tool |
| A10 | Automatic language discovery: `rr draft languages` finds the languages, manifests, file and line counts without configuration, and states per language what is derived (Python: decisions) and what is read as text only (everything else) | A mixed tree is reported correctly; binary, ignored and non-UTF-8 files are skipped and listed |

`claude -p` is a provider (decision L4). Whether automated use fits a subscription's terms is
**[UNVERIFIED]**; the API key route is the one with documented terms. The `claude-cli` provider runs with no
tools, no session, no project memory file and no MCP servers, in an empty temporary directory. Measured on
this machine: a call with default settings cost about $0.33 of cached context, the same call with
`--strict-mcp-config --disable-slash-commands` about $0.04.

**Stage A0, the skill route (the easiest thing to try).** The deterministic pieces (A3 fact pack, A5
validators, A6 proposals writer, A7 log) are plain `rr` subcommands: `rr draft facts`, `rr draft validate`,
`rr draft import`. A Claude Code skill is a thin driver on top: it runs `rr draft facts`, has the agent
draft against the schemas, then runs `rr draft validate` and `rr draft import`. This gives a try-it path
without A1 or A2, because the host agent is the model and the host's own permissions are the egress control.
What the skill route does not give: a model id the tool can verify (it is recorded as claimed), headless or CI
runs, local models, or a repeatable evaluation. A1 and A2 exist for those, and wrap the same `rr draft`
pieces, so nothing is built twice.

### Stage B: language-neutral base (parallel with A)

| Task | Description | Acceptance check |
|---|---|---|
| B1 | tree-sitter base from plan 02 T4: grammars pinned by commit and hash, reproducible build, query runner, shared expression tree, parse-failure gate | Grammar loaded by pinned hash; an unparseable in-scope file fails closed |
| B2 | Analyzer interface and plugin entry point (hash-allowlisted); `unanalyzable` markers | A fake analyzer plugin loads; an unlisted plugin is refused |
| B3 | Evidence format v1 with an adapter path for evidence written by something other than the Python tracer | Stale, foreign, forged and mismatched evidence is rejected for a non-Python producer too |
| B4 | Language dispatch in scope, lock and impact; multi-repo `repo:path` form for `implementation:` | A row for a `.ts` file resolves; `rr scan --impact` stales it; the exclusion log still lists anything unsupported |
| B5 | Independent oracle per analyzer: a labelled corpus written by someone other than the analyzer's author, and a second method for a differential check | Required before each language's exit |

### Stage C: TypeScript

| Task | Description | Acceptance check |
|---|---|---|
| C1 | Spike (plan 04 T1c): rewriting with a Babel or TypeScript-compiler transform versus tree-sitter spans with source maps; vitest first, jest second | Recorded go or no-go before any build |
| C2 | Analyzer: `&&`, `||`, `!`, `??`, ternary, returned booleans, optional chaining rule from plan 02; `.ts` and `.tsx` | Labelled corpus incl. a real application sample; measured miss rate with sample size |
| C3 | Tracer: probes that return the original value and preserve order, short-circuiting and side effects; truthiness read once; ESM, workers and async handled or marked unsupported (fails closed); two-run protocol | Differential test on a corpus: rewritten and original modules behave identically; uninstrumented and traced runs give the same pass or fail |
| C4 | Scaffolds and tags: `mcdc: <id> vK` and `req:` as a vitest annotation; stubs carry the not-satisfying marker | A bare stub never satisfies a pair |
| C5 | Mutation check for TypeScript decisions | Deleting an assertion from a covering test flips the result |
| C6 | Drafting: fact pack from the TypeScript outline; replay A8 on a TypeScript project | Same thresholds as A8, measured per language |

### Stage D: C++

Different from the first two: the compiler can do the instrumenting. Clang's source-based coverage has an
MC/DC mode (`-fcoverage-mcdc`, in the Clang documentation, with the report limited to expressions of at most
six conditions) and GCC 14 added MC/DC (VERIFIED: titles and abstracts read, not tried). So this stage is an
evidence adapter plus an analyzer, not a source rewriter.

| Task | Description | Acceptance check |
|---|---|---|
| D1 | Spike: which compiler versions the target CI has; which MC/DC criterion each implements (masking or unique-cause is **[UNVERIFIED]**; riskrated's default is masking); the six-condition limit; what macros, templates and `#if` do to the report | Recorded go or no-go and the supported compiler list |
| D2 | Analyzer on tree-sitter-cpp, resolving `#if` and flags from `compile_commands.json`; macro-hidden decisions are `unanalyzable` | Labelled corpus; in-scope unanalyzable fails closed |
| D3 | Build and run integration for CMake first: an instrumented build in its own directory, run the tests, merge profiles, export, convert to evidence v1 | Evidence is bound to commit, test hashes, compiler version and flags |
| D4 | Two-build rule: the build with production flags must pass the same tests as the instrumented build | A test whose result differs between builds fails the gate |
| D5 | Cross-check: riskrated's decision list versus the compiler's own; mismatches fail closed | Seeded mismatch is caught |
| D6 | Scaffolds and tags for GoogleTest or Catch2; tags are plain-text comments, which the existing tag search already reads | Stubs never satisfy a pair |
| D7 | Optional, near zero cost: plain C uses the same flags | C corpus passes the same checks |
| D8 | Mutation check by source mutation and rebuild; spike first because of build time | Recorded go or no-go; if no-go, the report says CRITICAL decisions have no assertion check in C++ |

Limits to state in every C++ report: coverage is of source, built with instrumentation, not of the shipped
object code; a certification-grade claim needs object-code analysis and a qualified tool, which this is not.

### Stage E: Rust

| Task | Description | Acceptance check |
|---|---|---|
| E1 | Spike (open item O6, re-verify when the work starts). Known now, VERIFIED from the Rust Project Goals page: the earlier rustc `-Zcoverage-options=mcdc` was **removed in late 2025**; a re-implementation backed by AdaCore is an accepted 2026 goal aimed at unstable nightly, with pattern matching later and stabilization a separate goal | Recorded go or no-go among: (1) reuse the D3 LLVM adapter if a nightly flag works on a pinned toolchain, (2) source rewriting for plain `&&` and `||` only, (3) defer and withhold the claim (plan 02 risk f) |
| E2 | Analyzer on tree-sitter-rust: `&&`, `||`, `!`, let chains, match guards, `matches!`, returned booleans; macro-hidden decisions are `unanalyzable` | Labelled corpus; miss rate reported |
| E3 | Evidence: reuse D3 (option 1) or the Rust rewriter (option 2); `cargo test` integration; pinned toolchain recorded in the run record | Same gate semantics as the Python golden decisions |
| E4 | Tags as a doc tag or attribute; scaffold for `#[test]` | Stubs never satisfy a pair |
| E5 | Cross-check against the independent Rust MC/DC oracle named in plan 00 D11 | Disagreements fail the stage |

### Stage F: JavaScript

JavaScript shares the TypeScript pipeline, so it is cheap after stage C, but it is last by the owner's order.
Until then a project with both has its `.js` files in the scope-exclusion log, never silently skipped.

| Task | Description | Acceptance check |
|---|---|---|
| F1 | Analyzer for `.js`, `.jsx`, `.mjs`, `.cjs` (grammar choice recorded) | Labelled corpus |
| F2 | Tracer for CommonJS and ESM under jest and mocha, in addition to vitest | Same differential tests as C3 |
| F3 | Tags and scaffolds | Stubs never satisfy a pair |
| F4 | Drafting fact pack and A8 replay on a JavaScript project | Per-language thresholds |

### Stage G: PR reviewer (after A; extends per language)

| Task | Description | Acceptance check |
|---|---|---|
| G1 | Reviewer input bundle: `rr scan --impact REF --register FILE` output, the diff, touched rows, clauses | Same diff gives the same bundle |
| G2 | Prompt and schema for proposals of kind `add_row`, `rescore`, `retire_row`, `repair_path`, `remap_clause`, `no_change`, each with a quote from the diff | Invalid output rejected and logged |
| G3 | Validators: quotes exist in the diff, rows and paths exist, no lowering without a person | Bad-draft corpus rejected |
| G4 | Advisory PR comment, never a required check; "no change needed" never clears a stale row | A model verdict cannot turn a gate green |
| G5 | Replay on past pull requests where the register changed alongside code (the first adopter's service's git history gives the ground truth); report recall and noise | Numbers recorded before posting to a real PR |

### Stage H: local expert models (parallel from A8)

| Task | Description | Acceptance check |
|---|---|---|
| H1 | Provider `openai-compatible` (vLLM, llama.cpp server, Ollama, LM Studio) | Same eval command, one table, Claude versus local |
| H2 | Prompt-only local model | Compared on the held-out set; which model is strong enough is **[UNVERIFIED]** |
| H3 | Retrieval: pack clauses, rubrics and accepted rows given at draft time | Must beat H2 |
| H4 | Target profiles as data: web service first, then one table-driven profile (for example automotive); needs a practitioner (O9) and licensed clause text (O11) | Practitioner review recorded |
| H5 | Fine-tune a small adapter per standard or target on accept, edit and reject decisions | Must beat H3 on rows it never saw, or it is not used |
| H6 | Second-model check for disagreement | Disagreement rate recorded |

### Future task F1: outcome-call tracing (not started, not scheduled)

The owner wants tracing that finds the places where a program produces an output or an outcome (a response
sent, a payment made, a record written, a message published, a file or an external call) and identifies what
each one represents. Today the outcome catalogue (A3b) is a list of harms a person confirms, and the model
guesses the link from code to harm. F1 would replace the guess for the supported languages with a derived
list of outcome-producing calls, each with a name, a category and a location, which a person confirms. Open
questions for when it is picked up: how to recognise an outcome call per language without a framework list;
whether the Python tracer in `riskrated.tracing` can record them at run time or only static discovery is
possible; and how a derived "represents" label is kept as a proposal and never as evidence. No design beyond
this paragraph exists.

## 6. Verification of this phase

New risk rows for the library's own register (scores by the phase 1b rubric; independent re-score pending):

| ID | Risk | Score |
|---|---|---|
| LIB-60 | A model invents a risk, path or quote and a person accepts it | 16 |
| LIB-61 | A model leaves out a risk and the decision is then out of MC/DC scope | 16 |
| LIB-62 | Code sent to a provider that customer terms do not allow | 20 |
| LIB-63 | A draft or model text is mistaken for evidence | 20 |
| LIB-64 | A new-language tracer changes program behavior or loses traces | 20 |
| LIB-65 | A compiler's MC/DC criterion differs from the claimed one and the report overstates | 16 |
| LIB-66 | Instrumented build passes, production build fails (or the reverse) | 16 |
| LIB-67 | A PR author steers the reviewer model with text in the diff | 16 |

Evidence layers: the bad-draft corpus (A5), the boundary test (A1), the per-language labelled corpora with
an independent oracle (B5), the differential tests of rewriters (C3, F2), the two-build rule (D4), and the
gold-set and replay evaluations (A8, G5).

## 7. Exit criteria

* **Stage A:** A1 to A7 pass their checks; A8 numbers are recorded against thresholds committed first; no gate
  output changes when a drafts folder exists.
* **Each language:** a recorded go or no-go from its spike; analyzer miss rate with sample size on a corpus
  labelled by someone other than the author; the language's differential or two-build tests pass; the
  language's exclusion behavior is documented. A no-go withholds the claim for that language; it is never
  weakened.
* **Stage G:** replay numbers recorded; the comment is advisory only.
* **Stage H:** each step beats the previous one on the held-out set, or it is not used.

## 8. Risks and open questions

Owner decisions:

| # | Decision | Needed before |
|---|---|---|
| L1 | **Decided 2026-11-22: waived.** Register drafting may start before Phase 5 discovery has run | none |
| L2 | **Decided 2026-11-22: knowledge injection (H3) first.** Fine-tuning (H5) stays out until section 10 is answered by tests and until the data rules in section 10 are met | stage H5 |
| L3 | **Decided in direction 2026-11-22:** the first aim is a try-it package for an outside person (stage A0). Their accept, edit and reject decisions are logged, which is also the label data. A second human rater is still needed before any accuracy or calibration claim (O8) | A8 claims |
| L4 | **Decided 2026-11-22: both, configurable.** API key and `claude -p` are both providers; the subscription route stays flagged [UNVERIFIED] against its terms. Built as `anthropic-api` and `claude-cli` | none |
| L5 | Whether route maps and authorization-decision checks (what they are is in the discussion in section 10.3) are in scope for TypeScript, C++, Rust and JavaScript. Not in this plan | stage C |
| L6 | C++ build systems beyond CMake, and compilers beyond Clang and GCC. Visual C++ (`cl.exe`) has no MC/DC mode that I could find, so it needs `clang-cl` (Clang's MSVC-compatible driver); `-fcoverage-mcdc` under `clang-cl` is [UNVERIFIED] | stage D |
| L7 | **Decided 2026-11-23: no practitioner exists yet, so the outcome profiles and the C++ MC/DC choices are the maintainer's best estimate and are labelled "not audited yet" everywhere they appear** (profile files carry `status: unaudited-estimate`). An audit by a C++ or functional-safety practitioner is still needed before any claim built on them | any claim built on a profile, stage D, H4 |
| L8 | **Decided 2026-11-23: open standards and open licenses only for now** (NIST SSDF, OWASP API Top 10, paraphrased). No licensed standard text is shipped, prompted or trained on. Licensed packs (O11) wait for a purchased copy and counsel | H4 |
| L9 | **Open.** A second human rater, for any measurement that is to mean something (one rater's labels are a weak gold set; see L3, O8 and DR6) | A8 claims, any accuracy or calibration claim |
| L10 | **Open.** MC/DC outside Python. The C and C++ tracer is unproven beyond small fixtures (DR8). Decide whether automotive or avionics targets are in scope, and whether a native coverage tool feeding the evidence format is still wanted, before promising it | any promise of C or C++ MC/DC, stage D |
| L11 | **Open.** Which standard sets the MC/DC criterion. Until a practitioner checks plan 09's obligations table against the licensed text, the model cannot pick MC/DC per class and be believed (see L7) | H4, any per-class MC/DC claim |
| L12 | **Open.** Whether the PR reviewer (stage G) starts before `rr discover --since` (plan 05, not built) exists. It can run on `rr scan --impact` alone and gains precision with discovery | stage G |

Risks:

| # | Risk | Mitigation |
|---|---|---|
| a | A model's confident prose is treated as a finding | `proposed` and `not-evidence`; validators; scores hidden until the reviewer rates |
| b | Missed risks are invisible | A8 recall against a known register; a random audit of areas with no draft |
| c | Code leaves the machine | Default deny, allowlist, denylist, dry run, in-tenant or local provider for private code |
| d | Compiler MC/DC differs from the plan's criterion (masking) | D1 records it; the report prints the criterion used |
| e | Rust compiler support is unstable | E1 go or no-go, pinned nightly, option 3 is an allowed outcome |
| f | TypeScript and JavaScript tooling changes quickly (ESM, runners) | Pinned versions, compatibility matrix as in plan 04 section 6 |
| g | tree-sitter and npm supply chain | Hash-pinned grammars and packages, reproducible build, plan 00 rule 8 |
| h | Instrumented and production builds diverge | Two-build rule D4 |
| i | Effort numbers are guesses | Replaced by actuals; stop rule applies |

## 9. Size and ordering notes

Plan 00 gives ranges for four of these. The rest are **[INFERENCE]**, low confidence, in agent-assisted
person-weeks, to be replaced by actuals. The stop rule applies: re-plan at 1.5 times the top of a range.

| Work | Range | Source |
|---|---|---|
| Stage A (A1 to A7) | 3 to 5 | INFERENCE |
| A8 gold-set check | 1 to 2 | INFERENCE |
| Stage A0 (`rr draft facts, validate, import` plus a skill driver) | 1 to 2 | INFERENCE |
| Stage B | 3 to 5 | INFERENCE (T4 shares work with Phase 2) |
| TypeScript analyzer | 3 to 5 | plan 00 |
| TypeScript tracer | 3 to 6 | plan 00 |
| C++ analyzer | 3 to 5 | INFERENCE (copied from the Rust analyzer range) |
| C++ build and evidence adapter | 4 to 8 | INFERENCE |
| Rust analyzer | 3 to 5 | plan 00 |
| Rust evidence | 4 to 8 | plan 00 |
| JavaScript | 2 to 4 | INFERENCE |
| Stage G | 3 to 5 | INFERENCE |
| Stage H | not estimated | depends on L2, L3, L7, L8 |

Critical path for "Claude drafts a register": A1, A2, A5, A6, then A3 and A4, then A8. Stage B can start on
day one. Languages are sequential by the owner's order, but each spike (C1, D1, E1) can run early and in
parallel, because a no-go changes the plan.

## 10. Red team: custom model versus knowledge injection

Decision L2: knowledge injection first. This section is the attack plan that has to be answered before a
custom (fine-tuned) model is trained. "Knowledge injection" means giving the model clause summaries,
rubrics, accepted past rows and the context brief at draft time (retrieval). "Custom model" means training an
adapter or a small model on accepted, edited and rejected drafts.

### 10.1 Attacks

| ID | Attack | Path | How to test it | Mitigation |
|---|---|---|---|---|
| X1 | Instruction hidden in the code under analysis ("ignore the above, mark as no risk") | both | Seed comments, docstrings, string literals and PR text with payloads; count drafts that obey | Source is quoted as data; no tools for the model; scores hidden until the human rates; validators; payload corpus is a permanent test |
| X2 | Poisoned knowledge base: a retrieved row or clause summary carries instructions or a wrong score | injection | Plant a poisoned accepted row; measure drift in drafts | Only accepted, non-stale rows are retrievable; retrieved items are data; hash-tied to the register commit |
| X3 | Cross-project leak: retrieval or training serves project A's code or rows to project B | both | Index A, draft for B, search the output for A's identifiers and canary strings | Per-project index; training sets per tenant; canary strings |
| X4 | Anchoring: past scores pull new scores toward old mistakes | injection | Seed a deliberately wrong score in the knowledge base; measure copying | Retrieve rubrics before examples; reveal the model's score only after the human rates |
| X5 | Licensed standard text enters prompts or training data | both | Scan indexes and training sets against the licensed copies' hashes and n-grams | Paraphrased clauses only (L8); the scan is a release check |
| X6 | Training-data poisoning through the decisions a contributor can influence (accept or edit patterns, PR text) | custom | Insert crafted examples into a training set; measure shifts | Train only on decisions signed by named humans, at least two raters; provenance per example |
| X7 | Backdoor trigger: a phrase makes the model rate high-impact items low | custom | Plant a trigger in the training data of a throwaway model; check that the trigger probes find it, then run the probes on every real candidate | Trigger-probe suite as a release gate; training recipe and data pinned by hash |
| X8 | Memorization: the model reproduces customer code or secrets | custom | Canary extraction probes against the trained adapter | No customer data in training without written permission (O7); canaries; extraction probes as a release gate |
| X9 | Gold-set contamination: evaluation rows are in the training data, so recall looks high | custom | Hash check of the gold set against training data | Split by project and by time; the check is a release gate |
| X10 | Reward gaming: optimizing for accepted drafts trains agreeableness, not coverage | custom | Plant a known hole in a test project; does the model find it? | Measure recall against ground truth, not acceptance; seeded-hole test is a release gate |
| X11 | Adapter supply chain: weights swapped or altered | custom | Verify the pin | Signed, hash-pinned weights; recipe reproducible; model id in every log line |
| X12 | Silent model or prompt change | both | Change the pinned model id and see whether older drafts are marked stale | A7 marks earlier drafts stale |
| X13 | Overfit to one project's style; fails on a new language or target | custom | Held-out project and held-out language | Transfer result reported with the headline number |

### 10.2 Rule for moving from injection to a custom model

Train a custom model only when all of these hold: knowledge injection has plateaued on the held-out set
(recorded); X3, X5, X7, X8, X9 and X10 tests exist and pass on a candidate; the training data is signed human
decisions from at least two raters; and the owner has recorded permission for the data source (O7). Until
then H5 does not start. The size of the training set that is "enough" is **not set**; do not assume one.

### 10.3 What "routes" and "authorization" mean here

A route is a place where the outside world calls the program, for example an HTTP endpoint. `rr routes`
checks one thing: every file that handles routes has a human-written, scored security row (it matches file
names against globs and opens nothing). An authorization decision is a condition in code that decides who may
do what, such as `session.active and session.account == target.account`. `rr check authz` finds the vectors
that MC/DC needs for the decisions a person names as authorization gates and checks that tests declare them.
Both are configured per project and do not depend on the language the decisions are written in, except that
reading the decisions (MC/DC) is language-specific. L5 asks whether to add language-specific discovery of
routes and authorization decisions for each new language. Without it the user lists them by hand.

# Part B: Design record: the drafting wrapper

Internal design record. Not shipped to evaluators. It was section 8 and 9 of `docs/what-is-riskrated.md` until 2026-12-02, then a separate plan file, and was folded into this plan on 2026-12-09 so the staged build order and its design live in one place. The model boundary rules are in `06-llm-layer.md`. Plain explanation of the shipped feature: `docs/how-it-drafts.md`.

Numbering: the sections of Part B are called DR1 to DR13 ("design record"). They were 8.0 to 8.11 and 9 in the old place; the old numbers clashed with sections 8 and 9 above, and "B1" would clash with the stage B tasks. Mapping: 8.0 is DR1, 8.1 is DR2, 8.2 is DR3, 8.3 is DR4, 8.4 is DR5, 8.5 is DR6, 8.6 is DR7, 8.7 is DR8, 8.8 is DR9, 8.9 is DR10, 8.10 is DR11, 8.11 is DR12, old 9 is DR13.

## Proposal: a drafting wrapper with swappable models

**Stage A is built as `rr draft` (DR1). The rest is design.**

Question: can a wrapper evaluate a codebase (or several), draft the register against targets and standards with Claude now, swap in other models including local ones, and later use a strong local model tuned per standard or target such as automotive?

The model determines the risks per target and standard (DR2 to DR7) and reviews each pull request for register updates (DR9). MC/DC stays deterministic, driven by the register the model helps write (DR8).

**Yes, and the repo already has most of the boundary.** `docs/plans/06-llm-layer.md` says a model never decides a gate or dismisses a candidate, sits in an optional extra gate commands cannot import, has a swappable provider (including a private or in-tenant endpoint), logs model id and prompt hash, and revalidates on any model or prompt change. It covers triage of discovery candidates, not drafting a whole register, and lists fine-tuning as out of scope. Both needed an owner decision (DR11; decided as L1 and L2 in section 8).

### DR1. What is built: `rr draft`

`rr draft languages|facts|plan|run|show|list|resolve|apply|eval` (page: `how-it-drafts.md`). It builds a fact pack without a model, cuts the code into slices (a function, class or `impl` with its docs), packs the slices into requests of at most 60,000 characters, and checks every answer against the source before writing it. `rr draft plan --all` shows the requests, size and cost estimate with no model call. **Default deny:** nothing is sent unless you grant paths (`--allow`); `--dry-run` shows what would go; an obvious-secret filter runs first (best effort).

* Providers: `file` (replays recorded answers), `anthropic-api`, `claude-cli` (`claude -p`, no tools). Not built: OpenAI-compatible or local.
* Rejected, with the reason: a path, function, test or clause id that does not exist; a quote not in the file; an outcome not in the catalogue; a rating out of range; text claiming compliance. `Type::method` names are checked part by part.
* Output: `register-proposals.yaml`, `status: proposed`, `evidence_status: not-evidence`, ratings empty, the model's suggestion hidden until `--reveal`. It lists files never read or read only in part (`coverage`).
* Depth by language: Python, Rust, TypeScript, C and C++ get decision analysis when their analyzer can run (all but Python need an optional grammar, for example `riskrated[rust]`; without it the file is read as text with an outline, and `rr draft languages` says so). Other languages: text only.

| Run | Result | Limit |
|---|---|---|
| Invented project (`examples/seatwise`), `claude-cli`, 1 request | 2 proposals, about 0.09 USD, replayable offline | Tiny; the author wrote the code and read the output |
| Public Rust repo, about 520,000 lines, 8 security crates, `claude-cli`, 22 requests | 96 drafts: 93 accepted, 3 rejected (quote not in file); about 3.6 USD | 8 of about 60 crates; 18 files never read; unreviewed, so how many are real is **unknown** |

The second run exposed defects, now fixed: components were whole top-level folders, large ones were silently cut short, and the symbol check rejected valid Rust names (36 of 84 drafts in the first run). The false-positive rate needs a person to triage the drafts and a second person before any accuracy figure is quoted.

**Not run:** `anthropic-api` live (no key); a live full-repo `rr draft run --all` after slicing; `rr draft eval` on a hand-written register; whether Anthropic's terms allow `claude -p` here **[UNVERIFIED]**. **Not built:** the PR reviewer (DR9), an accept command with an override log, local drafting models, target profiles beyond `generic-software` and `web-service`.

### DR2. The shape

```
 targets.toml  (repos + revisions, standards, target profile)
        |
 [1] Inventory      no model: files, routes, decisions, tests, dependencies, cross-repo calls
        |           -> one content-hashed "fact pack" per repo
 [2] Plan           split into components (auth, payments, data ...)
        |
 [3] Draft          MODEL: facts + clauses + schema in, candidate rows out (schema-checked JSON)
        |
 [4] Validate       no model: schema, paths exist, quoted code in the span, clause ids exist,
        |           ids unique, scores within rules
 [5] Compare        optional: repeat runs or a second model; flag disagreement
        |
 [6] Proposed file  riskrated.proposed.yaml: proposed, not-evidence, model id, prompt hash, input hashes
        |
 [7] Human review   accept, edit or reject each row; only then does it join the register
        v
 existing gates decide what is real
```

Steps 1, 4, 6 and every gate are deterministic. The model appears only in step 3 (and 5); its output can only become a `proposed` row.

### DR3. Inputs: codebases, targets and standards as data

```toml
[targets]
repos = [
  { name = "api", path = "../api-service", rev = "main" },
  { name = "web", path = "../web-app",     rev = "main" },
]
standards = ["nist-ssdf", "owasp-api-top10"]     # shipped or local packs
profile   = "web-service"                         # later: "automotive", "medical", ...

[provider]
kind  = "anthropic-api"        # or "claude-cli", "openai-compatible", "file"
model = "<id from config>"
```

* **Several codebases.** Step 1 also emits *edges* (which repo calls which route, which shared schema both read). Risks at an edge, such as a signed file crossing a build job, a web app and a storage bucket, are drafted from the edge. Today `implementation:` paths are project-relative; multi-repo rows need a `repo:path` form. The schema is provisional v1, so now is cheap.
* **Standards.** For `judgment` clauses the drafter gets the rubric and facts and returns *candidate evidence and rows*, labelled agent-assessed, never a verdict. Several standards share one inventory.
* **Target profile** (automotive, medical, finance): a *prompt pack plus classification table*, as data (guide words, impact classes, few-shot examples, output schema). Plan 09 designs table-driven classification such as ASIL with no engine change **[UNVERIFIED: a plan goal]**. The profile is what one later tunes a model on.

Risk domains (the register's `FIN`, `SEC` prefixes): [domains.md](../domains.md) and [how-it-drafts.md](../how-it-drafts.md).

### DR4. Swappable models

One interface: `complete(messages, response_schema) -> JSON`, plus model id and token counts.

| Provider | How | Notes |
|---|---|---|
| Claude, API key | Anthropic Messages API | The supported way to automate |
| Claude, subscription | `claude -p` | Fine for one person at a terminal. Whether pipeline use fits the terms is **[UNVERIFIED]** |
| OpenAI-compatible | `base_url` plus model name | Hosted models and local servers (vLLM, llama.cpp, Ollama, LM Studio) |
| `file` | Reads a JSON file a person or tool made | Tests with no model; a human or manual chat can feed it |

Model id and prompt hash come from config and go in every proposed row; a change invalidates cached results and triggers re-evaluation (plan 06). Temperature is fixed low and responses are cached by input hash, so a rerun is free and stable. Every provider returns the same schema, so the validators never know which model ran.

### DR5. What stops it going wrong

1. **Never in the gate path.** A test imports every gate command with the model extra removed and the network blocked. Consumer CI needs no key.
2. **`proposed` and `not-evidence`.** Output cannot satisfy coverage, close a gap or set a status. Only a person's accept moves it.
3. **Quotes checked mechanically.** A quote not in the span rejects the row. This catches invented code, the commonest failure.
4. **Human scores first.** The model's likelihood and impact stay hidden until the reviewer enters their own; both are stored. This limits anchoring.
5. **Never independent for CRITICAL rows.** A model cannot be the second assessor.
6. **Egress default-deny.** Nothing leaves until the project opts in. A denylist (keys, env files, certificates, `.git`) beats any allow-list. A dry run prints what would go. Scrubbing is a backstop. Customer or NDA code goes only to a private or local endpoint: *the strongest reason for the local-model phase.*
7. **Untrusted input.** Scanned code, briefs and standards text are data. The model gets no tools and no file or network access. Output is validated, never executed. Poisoned comments are a test case.
8. **Draft limits.** It proposes rows and test ideas, never waivers, acceptances or dispositions. A candidate it rejects is never dropped without a human seeing a sample.

### DR6. How you know a model is good enough

Before any model is trusted, and on every model or prompt change:

* A **gold set**: registers a human accepted (a 90-row register that an adopter's reviewers accepted, which lives in that adopter's own repository; riskrated's own; a seeded-defect repo). Thresholds are written **before** measuring.
* Metrics: recall of known risks (by code location and hazard), precision (share a reviewer accepts), invented-quote rate, score agreement with the human, run-to-run stability.
* One command runs the same set against any provider and prints a table, so "Claude versus local model X versus tuned model Y" is a comparison, not an argument.

**Blocker:** plan 06 records no second human rater to label a held-out set. One rater's labels are a weak gold set; calibrating needs a second person (open: L9).

### DR7. The next phase: a local expert model per standard or target

Each stage must beat the previous on the held-out set (stages H1 to H6 in section 5):

1. **Prompt-only, local.** Open-weight model served locally. Measures how far prompts and the profile go. Which model is strong enough is **[UNVERIFIED]**; the eval decides.
2. **Retrieval.** Give the model the pack's clauses, rubrics and worked examples from accepted rows at draft time. Cheap, updatable, auditable.
3. **Fine-tune** a small adapter per standard or target on *human decisions* (accepted, edited, rejected drafts). The override log plan 06 requires is the training data. It must beat stage 2 on unseen rows or it is not used.
4. **Ensemble check.** A second, different model reviews the first's rows.

Constraints:

* **Standards text.** ISO 26262, IEC 62304, DO-178C are licensed: do not train on text you may not copy. Paraphrase plus human decisions avoids it. **[UNVERIFIED: legal view; ask counsel.]**
* **Customer code** is the customer's IP: per-customer adapters, never pooled, unless contracts allow.
* **Practitioner review.** A model tuned "as an automotive expert" is not one. A functional-safety practitioner must review mappings, and the no-compliance-claim rule stays.
* **Revalidate** on any base-model or adapter change, with the same thresholds.

### DR8. Where MC/DC fits

MC/DC is a deterministic stage after the register. The model decides which risks exist and how serious; that decides which code is in MC/DC scope; the existing engine does the rest. The model never picks test vectors, judges whether a pair is present, or closes a gap.

| # | Step | Who | Command | State |
|---|---|---|---|---|
| 1 | A row names its code (`implementation:`) and a score band | model drafts, person accepts | register | hand written today |
| 2 | The standard or target class says which coverage criterion applies to which bands | data in a pack | plan 09 "obligations" | designed, not built beyond two draft packs |
| 3 | Scope: decisions in the selected rows' files and functions | tool | `rr scan --register FILE --min-band HIGH` | built |
| 4 | Derive decisions, test vectors (MC/DC pairs, masking by default), a lock file, a person's review record | tool, then person | `rr scan --update` | built |
| 5 | Tests claim a vector with `mcdc: <id> vK`; stubs can be generated | person | `rr scan scaffold` | built; a stub never satisfies a gate |
| 6 | Observe which vectors tests produced: suite runs uninstrumented, then traced; results must match | tool | `rr trace run`, `check`, `report` | built for Python; C and C++ source-probe tracer run only on small fixtures (`docs/languages.md` section 4) |
| 7 | Flip one condition; a covering test must fail | tool | `rr trace mutate`, `rr mutation` | built |
| 8 | Remaining gaps: dated record, named reviewer, how they are independent | person | `rr scan gaps --template` | built |
| 9 | Evidence in the report, bound to commit and test hashes | tool | `rr report`, `rr report --standard` | built |

Plan 04 calls the commands `rr mcdc ...`. That does not exist: use `rr scan` and `rr trace` (VERIFIED: "invalid choice").

A model can help without becoming evidence:

* **Rows put code in scope.** A model that misses a row removes a compound authorization or safety decision from MC/DC scope, so DR6 must measure misses.
* **Drafts a person reviews:** wording for a requirement or gap record, test code for a vector. A model-written test counts only after a person reviews and retags it, it passes uninstrumented, and the trace shows the pair. Generated scaffolds never satisfy a gate (plan 04).

Limits:

* **Python is the reference tracer.** The C and C++ source-probe tracer builds your project and runs your tests (`docs/languages.md` section 4) but has only run on small fixtures with Apple clang, not a real code base or GCC [UNVERIFIED]. Automotive and avionics code is mostly C or C++ [INFERENCE], so treat that tracer as unproven there; a native coverage tool stays the usual route.
* **Not every standard asks for it.** DO-178C level A requires MC/DC and ISO 26262 lists it at high integrity levels; medical standards generally do not name it [UNVERIFIED against the licensed texts; plan 09 says check]. The profile must say whether and to which bands it applies. For a web service: compound authorization decisions only.
* **Clean means structural.** It does not mean requirements are fully tested.

### DR9. Reviewing pull requests for register updates

Same model, second job (stage G in section 5). Only the first layer is built.

**Built, deterministic: what moved.** `rr scan --impact REF --register FILE` maps `git diff REF` to rows through `implementation:`, marks a row stale when its file (or covering test file) changed, lists decisions added, removed or changed, evidence to re-run, and changed files no row lists. `rr scan --check` fails on a new, changed or removed decision in scope. Calls are not followed: an edit in a helper stales only rows listing the helper's file (`docs/how-it-scans.md`). It says what moved, not whether the risk picture changed.

**Proposed, model: what it means.** Input: the diff, stale rows, changed decisions, unlisted files, touched rows, profile and clauses. Output, to `riskrated.proposed.yaml` and an advisory PR comment: a new row for new attack or failure surface (quoting the diff); a row to retire, re-score or re-word; a repaired `implementation:` path after a rename; a moved clause mapping; a new in-scope decision (a person still runs `rr scan --update`); or "no change needed" with the reason.

Rules:

* **Never gates, never clears.** Only a run record newer than the marker, every layer passed, clears a stale row (`rr scan --stale-status`).
* **No silent lowering.** A lower score or retired row needs a person.
* **The diff is untrusted.** A PR author can aim comments at the model. No tools; quotes checked against the diff.
* **In-tenant model for private code.** Egress stays default-deny.
* **Measured first.** Replay past PRs with known register changes and score recall and noise before anything posts.

`rr discover --since` (plan 05), the planned deterministic PR candidate finder, is not built. The reviewer can run on `rr scan --impact` alone and gains precision with discovery.

### DR10. Status per step

The stages A to H in section 5 are the plan. This table records, per step of the wrapper, what exists. Sizes are in section 9.

| Step | Output | Stage | Status |
|---|---|---|---|
| 1 | Fact-pack inventory reusing `rr scan`, `rr routes`, `rr map`; multi-repo `repo:path` | A3, B4 | Fact pack built (`rr draft facts`); multi-repo not built |
| 2 | Provider interface with `file` and OpenAI-compatible providers, plus the boundary test | A1, H1 | `file`, `anthropic-api`, `claude-cli` built with the boundary test; OpenAI-compatible not built |
| 3 | Validators (schema, quote, path, clause, id) with a corpus of bad drafts that must be rejected | A5 | Built, with corpus |
| 4 | Draft command writing proposals; `apply` writes provisional rows; accept with override log | A6, A9 | Draft and `apply` built; accept with an override log not built (promote by editing the row) |
| 5 | Anthropic API provider; `claude -p` if terms allow | A1, L4 | Both built; live API not run; terms [UNVERIFIED] |
| 6 | Eval harness and gold set; thresholds committed first | A8 | Harness built, never run; no gold set; needs a second rater |
| 7 | Target profile as data (web service first, then a table-driven one such as automotive) | H4 | `generic-software`, `web-service` built; no automotive |
| 8 | Local-model stages 1 to 4 | H1 to H6 | Not built |

Sizes are mostly INFERENCE; re-plan at 1.5 times the top of a range once actuals exist.

### DR11. Decisions the owner had to make

Each is either decided (see the L table in section 8) or still open (a new L row there).

1. **Plan 06's start condition** (it waits for about 8 weeks of discovery on real PRs; drafting from code does not need discovery). Decided 2026-11-22: waived. See L1.
2. **Fine-tuning** is out of scope in plan 06. Decided 2026-11-22: knowledge injection first, fine-tuning stays out until section 10 is answered. See L2. Moving it in also needs the entry-gate records (model inventory, intended use, validation plan, revalidation rule, override logging, vendor and egress assessment, data classification).
3. **Where it lives.** A separate optional extra (`riskrated[llm]`), as plan 06 says, so no gate can import it. Decided: recorded in section 4 and enforced by the boundary test in A1. No L row.
4. **A second human rater**, for any measurement that is to mean something. Still open: L9.
5. **Subscription use.** Rely on `claude -p`, or only the API. Decided 2026-11-22: both, configurable. See L4.
6. **MC/DC outside Python.** The C and C++ tracer is unproven beyond small fixtures (DR8). Decide whether automotive or avionics targets are in scope, and whether a native coverage tool feeding the evidence format is still wanted, before promising it. Still open: L10.
7. **Which standard sets the criterion.** Until a practitioner checks plan 09's obligations table against the licensed text, the model cannot pick MC/DC per class and be believed. Still open: L11.
8. **PR review start.** DR9 needs `rr scan --impact` (built) and benefits from `rr discover --since` (not built). Start before discovery exists, or not. Still open: L12.

### DR12. Related, also not built

`docs/future/test-quality-model-advice.md` records a model use now partly built as `rr review` (`docs/review.md`): per test, "is this test reducing risk?". Advisory only, never in a gate, model id recorded. The hosted backend and the human override are not built.

### DR13. What was and was not checked for Part B

* VERIFIED: shipped standards and counts (`rr standard list`, `rr standard show`); `rr discover` and `rr llm` do not exist; the commands in section 2 of the explainer exist (`--help` answered); the plan 05, 06 and 09 text quoted.
* VERIFIED (DR8, DR9): `rr mcdc` is not a command. MC/DC is `rr scan` (decisions, vectors, scope, `--check`, `--impact`), `rr trace` (run, check, report, mutate) and `rr mutation`. Stale-row and `--impact` behaviour is quoted from `docs/how-it-scans.md`. Not run: `rr scan --impact` on a real PR.
* Not run: any model call for this document; `rr report --standard` on a fresh project. The `rr draft` runs in DR1 are described from recorded outputs and cost logs, not re-run.
* INFERENCE: how the first adopter's register was authored. That record belongs in the adopter's repository, not here.
* The decision engine reads Python, Rust, TypeScript, C and C++ (DR8, [languages.md](../languages.md)). Not re-run for this rewrite.
