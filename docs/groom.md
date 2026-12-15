# rr draft groom: triage model-drafted risks

`rr draft` can draft hundreds of risks from a code base. A person has to read every one. `rr draft groom` labels each draft so the person can start with the ones most likely to be real and look harder at the ones that argue against themselves.

It is **advisory**. It never edits your register. It never deletes or changes a draft. No gate reads its output. `keep` means "nothing argued against this draft". It does not mean the draft is true.

## What is plain code and what is a model

| Step | How |
|---|---|
| Read the drafts, find the cited code, build the context | plain code, no model |
| Search the source tree for callers of the cited function, and read whether it is public | plain code, no model |
| Find comments and docs that talk about the cited code | plain code, no model |
| Find drafts that look like twins (shared words, shared code lines) | plain code, no model |
| Answer a closed question (yes or no) about that context | **a model**: a local TypedAsk Decider server, on your own machine |
| Turn the answers into `keep`, `needs-human` or a demotion | plain code, a fixed rule, no model |
| Scrub secrets from what is sent | plain code, the same scrubber `rr draft` uses |

The model is only asked closed questions from a question bank. It never picks the outcome. riskrated has no dependency on a TypedAsk library; it speaks HTTP to a server you run. It talks only to loopback (127.0.0.1, ::1, localhost), over plain http, with no proxy and no redirect. A `--url` that is not on this machine is refused.

## Quick start

```
rr draft groom .riskrated/drafts --source . --dry-run          # nothing is sent; shows the plan
rr draft groom .riskrated/drafts --source . --url http://127.0.0.1:8700
```

`DRAFTS` is one or more `register-proposals.yaml` files, run folders, or a folder of runs (the latest run is used). `--source` is the source tree the drafts cite; quote paths are read relative to it.

Output goes to `--out` (default `.riskrated/groom`):

* `groomed.tsv`: one row per groomed draft. Columns: `id`, `groom`, `confidence`, `flags`, `reason`, `cluster`, and `review` when you gave `--review`.
* `groomed.json`: the same, plus every question asked, every answer and its probability, the evidence found, and the run settings. `--save-context` adds the exact text sent for each request.
* `summary.md`: counts by outcome and category, flags, duplicate clusters, request counts and latency.
* `groom-state.jsonl`: the checkpoint (see below).

To apply only the drafts groom kept, the ids in `groomed.tsv` are the draft ids `rr draft apply` already takes. `rr draft apply` itself is unchanged:

```
rr draft apply --only $(awk -F'\t' 'NR>1 && $2=="keep"{print $1}' groomed.tsv | paste -sd, -)
```

That applies rows marked provisional, as `apply` always does. You decide whether to promote them.

## The outcomes

* `keep`: nothing argued against the draft.
* `needs-human`: something argued against it but not enough to demote, or groom could not look properly (see flags).
* `likely-by-design`: the code or docs say the behaviour is intended, or the input cannot cross a trust boundary.
* `likely-mitigated`: a check, a bound or a fixed value already prevents the harm.
* `likely-dead-code`: private and not named anywhere outside tests (or the cited lines are all test code). Public, exported or unknown-visibility code that nothing calls is **not** this: it gets the flag `unwired_public` and `needs-human` (see below).
* `duplicate-of:ID`: a lower-ranked twin of draft `ID`. The higher-ranked twin stays `keep`.

### The rule (plain code)

Groom is built to lose as few real risks as possible.

1. A draft is demoted only when **two independent signals** agree on the same demotion (for a duplicate, the same other draft). Each must be confident: a model answer counts only at `--min-confidence` (default 0.85) or more.
2. One confident signal gives `needs-human`, never a demotion.
3. If a confident signal of the opposite kind exists (for example "reachable" against "unreachable"), the draft gets the flag `answers_disagree` and `needs-human`.
4. Any problem (the server was down, an answer was rejected, the cited code was missing or cut) gives `needs-human`. Never `keep`, never a demotion.
5. If several demotions qualify, the one with the most independent signals wins, then the higher mean strength, then a fixed order. The others are named in the reason.

6. Code that nothing calls is dead only when it is private. A public definition (Rust `pub`, any form; Python name without a leading underscore; C or C++ function not marked `static`), an exported one (TypeScript, JavaScript `export`), or one whose visibility groom cannot read, that nothing names outside tests may be a library API, a plugin entry point, or code that is ready and not wired in yet. The risk starts when someone wires it in, so it is not dead. Such a draft gets the flag `unwired_public`, no demotion signal from the caller search, and `needs-human` with a reason that says it looks unwired. Only a private definition with no callers counts as the `no_callers` signal, and `likely-dead-code` still needs a second agreeing signal (for example the `reachable` answer "no"). When a draft cites several definitions, one public one is enough to make it `unwired_public`.

Visibility is read from the definition line of each cited definition: Rust `pub` (also `pub(crate)`; a method inside a trait or a trait impl counts as public), TypeScript and JavaScript `export` (also `export { name }`, `export default name` and any `module.exports` in the file), Python a name with no leading underscore, C and C++ a file-scope function not marked `static`. Any other language, and any line groom cannot read, is treated as public: a wrong "public" keeps a person in the loop, a wrong "private" could call unwired code dead. `groomed.json` records `public` for each cited definition under `features.no_callers.definitions`.

Independent means two different signals. Two questions are not independent when they rest on the same evidence, and documentation hits alone are context only (they set the flag `docs_intent_seen` and add no vote).

`confidence` in `groomed.tsv` ranks drafts. It is not a probability and it is not calibrated. See "What was observed".

### Flags

Machine-checkable, in `groomed.tsv`:

| Flag | Meaning |
|---|---|
| `no_callers` | the caller search found no non-test caller of the cited names |
| `unwired_public` | `no_callers`, and a cited definition is public, exported or of unknown visibility: it looks unwired, not dead. Gives `needs-human` and never a demotion on its own |
| `test_only` | the only callers are tests |
| `docs_intent_seen` | a comment or doc line near the cited code reads as intent (informational) |
| `near_duplicate` | plain code found a twin by shared words and overlapping cited lines |
| `snippet_truncated`, `claim_truncated` | the evidence was cut to fit the cap; the question was asked on less than the whole |
| `evidence_missing` | a cited file or quoted line was not found in `--source` |
| `server_unavailable` | the server did not answer; the draft was not judged |
| `question_error` | an answer did not match the question's schema and was dropped, not guessed |
| `answers_disagree` | confident signals point both ways |

`snippet_truncated`, `claim_truncated`, `evidence_missing`, `server_unavailable` and `question_error` always give `needs-human`.

## The question bank

The shipped bank is `src/riskrated/draft/groom_bank.yaml`. `--bank FILE` replaces it. The file is strict YAML; an unknown key, an unknown signal or evidence section, a duplicate id, or a question text shared by two entries is an error that names the entry.

```yaml
schema: rr-groom-bank
version: 1
questions:
  - id: reachable
    text: Using the CODE and the CALLER SEARCH, can code outside tests reach ...?
    schema: yesno            # the only answer type in version 1
    evidence: [candidate, snippet, callers]
    categories: ["*"]        # or a list of domains, for example [SEC]
    signal: {"yes": reachable, "no": unreachable}
    pairwise: false          # true: asked about a draft and a possible twin
```

* `evidence` lists the sections shown to the model for that question: `candidate`, `snippet`, `callers`, `docs_intent`, and for pairwise questions `other_candidate`, `other_snippet`. A question whose evidence is empty is **skipped and recorded** (`not_asked`), never asked blind.
* `signal` maps each answer to a fixed signal name. The names, what they argue for, and what opposes them are in `groom_bank.py`. A signal that argues for no demotion (for example `reachable`) only opposes one that does.
* Questions that share a context are sent in one request. Their texts must be distinct, because the server keys its reply by the question text.
* Shipped questions: `reachable`, `documented_intent`, `mitigated_nearby`, `same_risk_as` (pairwise) for every domain; `crosses_trust_boundary` (SEC), `record_can_be_wrong` (AUD), `unbounded_resource` (AVAIL), `amount_agent_controlled` (FIN).

## Evidence and limits on what is sent

For each draft, plain code builds the context: the draft's claim, the cited code with a few lines around each quoted line (`--context-lines`), the callers found by name search, and nearby comment and doc lines. The text is scrubbed (`riskrated.llm.egress`) and cut to `--max-context-chars` (default 4500). The server itself cuts silently after 1536 tokens, so groom does the cutting first and marks it. A cut means `needs-human`.

The caller search is by name, over every source file in the tree (tests are excluded). It does not follow dynamic dispatch, macros or reflection. "No callers" is a hint, not a proof.

Duplicates are asked only from the lower-ranked draft toward up to `--max-pairs` higher-ranked neighbours, and only when plain code found a neighbour. Rank is impact, then id.

## Options

```
rr draft groom DRAFTS... --source PATH [--review FILE.tsv] [--bank FILE] [--url URL] [--out DIR]
               [--limit N] [--only ID,ID] [--only-reviewed] [--dry-run] [--json]
               [--min-confidence P] [--context-lines N] [--max-context-chars N] [--max-pairs N]
               [--timeout S] [--label TEXT] [--save-context] [--fresh] [--config FILE]
```

* `--review FILE.tsv`: a person's verdicts (`id` and `verdict` columns). They are copied into `groomed.tsv` and used by `eval`. They never change the outcome.
* `--only-reviewed`: groom only the ids in `--review` that are in the drafts. Review ids that are not in the drafts are noted, not an error. An explicit `--only` with an unknown id is an error.
* `--dry-run`: builds every request and prints counts, flags and context sizes. It contacts no server and writes no file.
* `--url`: default `[review].url` in `riskrated.toml`, else `http://127.0.0.1:8700`.
* Requests run one at a time.
* Exit code: 0 done; 1 if any draft ended `server_unavailable`; 2 on a usage error (including a refused URL).

### Stopping and resuming

Each finished draft is appended to `groom-state.jsonl`. Run the same command again and finished drafts are reused. A draft is asked again when its evidence or questions changed (the code it shows, the claim, the question list) or when it ended `server_unavailable`. Settings that change the answers (bank, `--min-confidence`, context options, source path, label, version) must match the checkpoint or the run stops with an error; `--fresh` discards it. After three drafts in a row end `server_unavailable`, the run stops asking, marks the rest `needs-human`, and says so.

## Scoring a run: `rr draft groom eval`

```
rr draft groom eval --groomed DIR --review FILE.tsv [--json]
```

Plain code. It compares `groomed.json` with a person's verdicts. How verdicts map: `confirmed` and `needs-owner` should stay `keep` or `needs-human`; `by-design` is right for `likely-by-design`; `mitigated-elsewhere` and `fixed-in-head` for `likely-mitigated`; `not-reproducible` for `likely-dead-code`; `duplicate-of:X` for `duplicate-of`; `false-positive` accepts any demotion.

Reports, in this order: **recall of confirmed** (how many confirmed drafts were left alone, with the ids of those that were demoted), precision per demotion class (strict, and against "the reviewer did not confirm it"), the share of non-kept drafts correctly demoted, duplicate precision and recall, a confusion matrix, per-question accuracy and probability buckets. When the groomed file has drafts flagged `unwired_public`, a short section counts them by reviewer verdict. A groomed file written before that flag existed has none, is read as before, and shows no such section.

A reviewer often marks a draft a duplicate of a register row that is not in the drafts. Groom is not given the register, so it cannot find those. Duplicate recall is reported twice: among duplicates whose group holds another groomed draft ("detectable"), and among all.

## What was observed

One run, against one local server (model `decider-4b`, on a laptop GPU), on one data set. Counts only; the data and its text are not in this repository.

**Data.** 2,009 drafts from four `rr draft` runs on one code base; a review by AI agents (not a human; no person has checked these verdicts) had given a verdict to 846 of them (391 confirmed, 172 by-design, 50 needs-owner, 49 mitigated-elsewhere, 29 not-reproducible, 11 fixed-in-head, 6 false-positive, about 138 duplicates). Groom was run live on a stratified sample of 159 of the reviewed drafts (45 confirmed, 30 by-design, 30 duplicate, 20 mitigated-elsewhere, 15 not-reproducible, 10 needs-owner, 6 fixed-in-head, 3 false-positive). `--dry-run` over all 845 reviewed drafts that are in the drafts planned 1,149 requests, a median context of 2,814 characters and a maximum of 4,222.

**Result on all 845 reviewed drafts that are in the drafts (a second, complete run).** Same server and model; the shipped bank at that point (8 questions). 1,149 requests for 845 candidates, median latency 1.9 s, 90th percentile 2.4 s, maximum 3.8 s, about 35 minutes in total. The server ran on an Apple GPU; it crashed on the first request with a current PyTorch on macOS 14, and ran with `torch==2.8.0` and `transformers==5.17.0`.

* Outcomes: keep 459, needs-human 381, likely-dead-code 4, likely-by-design 1. No duplicate and no likely-mitigated.
* **Recall of confirmed: 386 of 390 (99.0%).** The 4 lost were all demoted as likely-dead-code, and the reviewer had confirmed all four. Likely-dead-code was right 0 times in 4. A no-callers search by name cannot see trait implementations, macros or calls through a function pointer, and in this Rust code base it found no caller for code that is called. Treat `likely-dead-code` as a prompt to look, never as a reason to drop a draft.
* Precision: the one likely-by-design agreed with the reviewer.
* Workload removed: 1 of the 405 drafts the reviewer did not keep (0.2%). **Groom is a safe filter here, and not a useful one.**
* The 459 `keep` held 227 confirmed (49%), against 46% confirmed in the whole set (390 of 845). That is no usable lift. By reviewer verdict, `keep`/`needs-human`: confirmed 227/159, by-design 79/92, duplicate 79/59, mitigated-elsewhere 26/23, needs-owner 26/24.
* Duplicates: groom named none, and the reviewer marked 138 as duplicates (118 with a twin in the groomed set). The question `same_risk_as` pointed the way the reviewer went in 86.8% of 304 answers, by far the best question, but its answer alone is one signal, so the rule gave `needs-human`. A rule that also trusted lexical twins could use it. That was not tried, because tuning the rule on these same 845 would only fit them **[UNVERIFIED]**.
* Other questions were near chance: `reachable` 43%, `crosses_trust_boundary` 39%, `mitigated_nearby` 52%, `documented_intent` 46%.
* Probabilities are saturated: 2,730 of 2,785 answers were at 0.99 or higher, and those were right 50% of the time. The server's probability does not rank answers.

**Result on the 159 (the earlier stratified sample).**

* Outcomes: keep 80, needs-human 77, likely-by-design 1, likely-dead-code 1. No duplicate and no likely-mitigated.
* **Recall of confirmed: 44 of 45 (97.8%).** The one lost was demoted as likely-dead-code.
* Precision: the one likely-by-design matched the reviewer; the one likely-dead-code did not.
* Workload removed: 1 of the 104 drafts the reviewer did not keep. **In practice groom demoted almost nothing.** It is a safe filter and not yet a useful one.
* Among the 80 `keep`, 29 were confirmed (36%), against 28% confirmed in the sample. That is a small lift.
* The 77 `needs-human` came mostly from one signal: `internal_only` alone (39), `unreachable` alone (12), both together (7), `same_risk` alone (6), and a few others.
* Duplicates: groom named none. 30 sample drafts were reviewer duplicates; 18 had a twin in the groomed set. When the model answered "same risk" (10 answers), 7 were reviewer duplicates; those drafts are `needs-human` because plain code found no second signal (no lexical twin edge fired).
* Per-question, only a few answers pointed the way the reviewer went more often than chance: `record_can_be_wrong` (10 answers) and `same_risk_as`. `crosses_trust_boundary`, `reachable` and `mitigated_nearby` (all but one answer was "not mitigated") did not separate confirmed from not-confirmed drafts. A question `needs_attacker` was tried and removed: its answers matched the confirmed rate (28% on both sides).
* Probabilities are saturated: 692 of 709 answers had probability 0.99 or more, and those were right 39% of the time. The server's number does not rank answers; `--min-confidence` filters almost nothing.
* Cost: 227 requests for 159 drafts (1.4 each); latency median 2.3 s, 90th percentile 3.0 s, maximum 7.8 s.
* No draft was truncated in the sample; `evidence_missing` and `question_error` did not occur.
* A reply to a context that was cut by the server (past 1,536 tokens) was not tried **[UNVERIFIED]**.

**The dead-code rule changed after this measurement.** All four `likely-dead-code` demotions above were confirmed by the reviewer, as "latent" risks: the risk starts when someone wires the code in. The cause is that `no_callers` is also true for a public function that nothing in the repository calls yet (library API, a plugin entry point, code ready and not wired in), and the `reachable` answer "no" is not an independent second signal, because the model reads the same context as the caller search. The rule now splits on visibility (see "The rule" and "Flags"): a public, exported or unknown-visibility definition with no callers is `unwired_public` and `needs-human`, and only a private one can still be `likely-dead-code`. **The numbers above are the result of the old rule.** The new rule was not re-measured on live data **[UNVERIFIED]**: the model server was not running. It was only run on invented fixtures in the tests. A rerun on the same drafts would show how many of the four now become `needs-human`; `groom eval` reports the drafts carrying `unwired_public` next to the reviewer's verdicts. Checkpoints written by the old rule are not reused.

**What this means.** The rule keeps recall high because one model answer is never enough. With this model and these questions, the answers are too weak to give a second independent signal, so almost nothing is demoted. A stronger model, a bank written for your own code base, or more plain-code signals would be the next thing to try. None of that was tried **[UNVERIFIED]**. Run `rr draft groom eval` on your own reviewed drafts before relying on any number here.

## Limits

* Advisory. A person reads the drafts.
* One data set, one model, one sample. The numbers above are not a promise for other code.
* The drafts were not independently re-verified by groom; "confirmed" is a reviewer's verdict, here an AI agent's, and no human has checked it.
* Name-based caller search; no call graph. Visibility is read from one line, so a Rust item re-exported or a Python name listed in `__all__` is not seen.
* The wire format was checked by hand against one real server. It speaks bool and choice questions only.
* Only SEC, AUD, AVAIL and FIN have a category-specific question; other domains get the four general ones.
