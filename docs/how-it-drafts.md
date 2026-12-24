# How RiskRated drafts a risk register

`rr draft` is for an auditor or engineer who has code and no risk register yet. A model reads your code and proposes register rows. You review every one.

Run `rr draft plan --provider claude-cli --allow 'src/**'` to see what would be read, how many requests it takes and what it leaves out. It makes no model call. `rr draft run ... --dry-run` prints the same plan and, for each request, the file paths, line ranges and character counts it would send. It does not print the text itself (to read the exact text, see [See the exact text before you send](#see-the-exact-text-before-you-send)). Nothing is sent until you drop `--dry-run`.

A model is used here only when you run `rr draft run` without `--dry-run` (or add `--domain-check`, which asks a TypedAsk server on your own machine, loopback only; TypedAsk: a small local service that answers one closed question with a typed answer and a confidence; riskrated does not ship one). Nothing else in riskrated reads what a model returns, and no gate does. If the code is regulated (health, payment, personal data), read [Before you run it on regulated code](#before-you-run-it-on-regulated-code) first.

It does not certify or approve anything. Nothing a model writes is evidence. It edits your register only when you run `rr draft apply`, and then only by adding provisional rows.

riskrated reports evidence against checks you state. It is not a compliance or certification tool. Status: pre-release, not audited. No gate (`rr check`, `rr report`, `rr plan`) reads what `rr draft` writes. A test proves that gate code never imports it and that a drafts folder changes no gate result. `rr draft apply` is the one command that touches your register, and it only adds rows marked provisional, which every gate ignores (below).

Technical detail below.

## Try it in five minutes

```
rr draft languages                       # what is in your tree, and how well it is understood
rr draft plan --provider claude-cli --allow 'src/**' --all     # what a full read would take; no model call
rr draft run --provider claude-cli --allow 'src/**' --dry-run
rr draft run --provider claude-cli --allow 'src/**' --all
rr draft show                            # review; rate each risk yourself first
rr draft show --reveal                   # then see what the model suggested
rr draft apply --dry-run                 # what would go into your register; writes nothing
rr draft apply                           # write the drafts into the register as provisional rows
```

A worked run on invented code, with the proposals it made and an offline replay: [examples/seatwise](../examples/seatwise/README.md) (see `drafts-demo/`). No `riskrated.toml` is needed. `--dry-run` prints every file and line range that would be sent, the character count and a token estimate (characters divided by 4; a rough guide). It does not print the text of the files.

### See the exact text before you send

`--dry-run` shows where the text comes from, not the text. To read the bytes a request would carry, after the scrubber has run:

```
rr draft facts . --out facts.json
rr draft prompt --facts facts.json --component NAME --text
```

`rr draft prompt --request N` alone fails with `error: the following arguments are required: --facts`. Give it the same `--facts` file; `--request N` then picks one request of that component. `NAME` is a component from the plan (for a flat project the plan prints `(root)`). Run `rr draft plan` first to see the names. Verified on `examples/seatwise` (`rr draft facts` wrote the file; `rr draft prompt --facts ... --component seatwise --text` printed the request). `facts` and `prompt` take no `--allow`: the allow and deny filter is applied by `run`, and `run --dry-run` is the list of files it will send. That the file set in `prompt --text` always equals that list is **[UNVERIFIED]**; check the two against each other.

## What it sends, and what it never sends

Default is **deny**. Nothing leaves your machine unless you grant it, per run (`--provider`, `--allow GLOB`) or in an `[llm]` table in `riskrated.toml`. Even with a grant:

* A file is checked in two steps before it can be sent: by **name**, then by **content**. Nothing is sent that fails either step.
  * **Name.** Built-in rules and your `deny_paths` always win over `--allow` and `allow_paths`. Never sent, whatever the content: `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.keystore`, `id_rsa*`, `id_ed25519*`, `.netrc`, `.npmrc`, `.pypirc`, `.git/`, `.riskrated/`, `node_modules/`, `.venv/`; vendored, generated and build directories at any depth (`vendor/`, `third_party/`, `target/`, `obj/`, `bin/`, `Library/`, `dist/`, `build/`, `out/`, `.next/`, `__pycache__/`, and the other names in [folders.md](folders.md)); this list is built from the same table `rr scan` uses but ignores its marker files: `rr scan` reads a `target/` with no `Cargo.toml` beside it, `rr draft` never sends it; `*.min.js`, `*.min.css`; and lock files (`*.lock`, `package-lock.json`, `pnpm-lock.yaml`, `go.sum`). The match is on whole directory names, so `src/binary.py` is not affected. Source you keep in a directory with one of these names is not sent either; copy it elsewhere or rename the directory. Also never sent: a file named `credentials*` or `secrets*` unless its suffix is a source or doc suffix. So `credentials.json`, `secrets.toml`, `secrets.enc` and a bare `credentials` stay out; `credentials.rs` and `secrets.py` go on to the content step. The ledger lists name denials as `not-allowed`.
  * **Content.** A file that holds a private key block, or is mostly secret patterns (at least 5 hits and at least one per 10 non-blank lines: a credentials data file, a pasted dump), is **withheld whole**. It is never partly redacted. The ledger lists it as `secret-content`, apart from `not-allowed`. The numbers are `SECRET_MIN_HITS` and `SECRET_LINES_PER_HIT` in `src/riskrated/llm/egress.py`.
  * Who sets it: the maintainers, in code (`DEFAULT_DENY`, `DEFAULT_DENY_UNLESS_CODE`, `CODE_SUFFIXES`, the two numbers). Your config cannot remove an entry or override one. A project can only add, with `deny_paths`.
* In every other file, likely secrets (private keys, cloud keys, tokens, `Bearer` tokens, passwords in connection strings, quoted passwords and keys such as `API_KEY: &str = "..."`) are **scrubbed** in place: the value becomes `[REDACTED:kind]` and the rest of the line, the line numbers and the names stay. Identifiers such as `password: String`, `load_credentials` or `CredentialStore` are code and are not touched. Scrubbing is a best-effort pattern filter, not a guarantee. `--dry-run` shows the redaction count per file. A quote the model gives is checked against the scrubbed text, so a quote of a redacted line still resolves and a quote of the secret does not.
* **Personal-data-looking values are scrubbed too, in the same place and the same way.** Before any excerpt of your code or data goes to a model, these shapes become `[REDACTED:kind]`: email addresses (`email`), phone numbers with a leading `+` or in common national forms with separators and 9 or more digits (`phone`), payment card numbers of 13 to 19 digits that pass the Luhn check and start with 2 to 6 (`card`), IBANs of the right length for their country that pass the mod 97 check (`iban`), US social security numbers written `NNN-NN-NNNN` (`ssn`) and public IPv4 addresses (`ip`; not private, loopback, link-local or documentation ranges). Three more kinds are replaced only when a label word names them: a date after `dob`, `date of birth`, `birth date` or `born` (`dob`); an identifier of 5 to 14 digits after `mrn`, `medical record number`, `patient id` or `chart number` (`mrn`); and an identifier after `nhs number`, `health card`, `health id` or `insurance id` (`health-id`). The label stays and only the value is replaced; a label with no such value (`mrn_count = 3`, `# dob handling`) is left alone. `rr draft plan` and `--dry-run` list the redactions per file by kind (`redacted: dob 1, email 2`); per-kind counts are also in the run record **[UNVERIFIED: not checked in a live run]**. A quote of the scrubbed text resolves while a quote of the original value does not. A number that fails its check (a 16-digit number that is not Luhn valid), a UUID, a hex hash, an import path and a version string (`version = "1.2.3.4"`, `v1.2.3.4`, `pkg==1.2.3.4`, `pkg@1.2.3.4`) are left alone. Redaction never changes the line count. A file is never withheld for holding personal-looking values; only secrets can withhold a file.
* **This scrubber is best-effort pattern matching.** It will miss names, postal addresses, free text (a comment that says "Dana's order") and any personal data in a shape it does not know. A national phone number written with no separators is not found. A four-part number that looks like a public address but is something else (an OID, a table of dotted numbers, a version outside the contexts above) is redacted. A run that scrubbed nothing does not show that no personal data was sent. It is not a guarantee, and it does not replace the rule that you run `rr draft` only on code and data you are allowed to send to the configured model.
* **Not scrubbed, so do not send code that holds any of these:** dates of birth, medical record numbers and health or insurance ids that carry no label word (`19800203` alone, `MRN-00123456` with no label in front, a date built in code such as `date(1980, 2, 3)`), names, postal addresses, diagnoses, free text about a person, national phone numbers written with no separators, and any other identifier shape not listed above. Before the labelled rule, a red-team run with `DOB 1980-02-03`, a name, a street address, `MRN-00123456` and a diagnosis sent all of them unredacted. The labelled rule now replaces the date and the identifier when a label word precedes them **[UNVERIFIED: that run was not repeated; the rule is covered by unit tests only]**. The name, address and diagnosis are still sent. `rr privacy candidates` flags some names (`dob`, `address`) but not `mrn`, and `rr draft` never consults it.
* **`rr draft` never reads the data map** ([data-map.md](data-map.md)). A vendor approved for a data class there is not enforced here: `rr draft` will send a file of a class the map says that vendor may not take. Keep those files out with `deny_paths` or a narrower `--allow`.
* Change in behaviour: earlier versions never sent any file named `credentials*` or `secrets*`, source included. A source file with that name (for example `credentials.rs`) is now read, with its secrets scrubbed. If you do not want that, add it to `deny_paths`.
* Every request and response goes to `.riskrated/llm-log/<run>/`, with file hashes and redaction counts. The log holds your source text: keep it git-ignored (the tool warns if not).
* An API key is read only from the environment variable you name (`api_key_env`, default `ANTHROPIC_API_KEY`). It is never written to a file, log or error message.

## Providers

| `provider` | How | Needs |
|---|---|---|
| `anthropic-api` | HTTPS call to the Anthropic Messages API, forced tool use for JSON | `model`, an API key in the environment |
| `claude-cli` | runs `claude -p` in an empty temp directory, no tools, no session | the `claude` command logged in |
| `file` | replays recorded responses from a directory, matched by request hash | `responses_dir` (tests, offline demos) |

Two more `[llm]` keys change where your code goes and what runs:

* `base_url` (or `--base-url`), default `https://api.anthropic.com`, is where `anthropic-api` sends your API key and your code. It must be `https`; plain `http` is accepted only for `127.0.0.1` or `localhost` (`src/riskrated/llm/settings.py`). Any other value is a configuration error. An `https` host that is not Anthropic still receives the key and the code, so review a committed config like any other code.
* `claude_command`, default `claude`, is the executable `claude-cli` runs. A committed `riskrated.toml` can name any executable here, and `rr draft run` will run it with your code on its input. Review that key in a pull request.

This https-or-loopback rule is for the Claude path. `--domain-check` and `rr review` accept loopback only.

```toml
[llm]
provider = "claude-cli"
allow_paths = ["src/**"]
deny_paths = ["src/vendored/**"]
max_input_chars = 60000
```

Unknown keys are errors, as everywhere in `riskrated.toml`.

## Before you run it on regulated code

By default this tool sends source code to a model vendor. If your code touches health, payment or personal data, settle these first. Vendor-term specifics below are not checked and are marked.

* **Vendor terms.** Read the vendor's retention and training terms for the account `rr draft` will use. Find out whether your code can be kept, logged or used to train a model, and for how long. **[UNVERIFIED]** for any specific vendor: this repo does not record them.
* **Consumer subscription versus commercial terms.** `claude-cli` uses whatever account the `claude` command is logged in with, which may be a personal subscription. **[INFERENCE]** consumer and commercial terms differ on retention and training; whether a subscription's terms allow scripted use of `claude -p` for company code is for you to check **[UNVERIFIED]**. Use `anthropic-api` or a company account under commercial terms if your policy needs them.
* **HIPAA and a BAA.** riskrated has no HIPAA handling. If code or data can contain protected health information, a business associate agreement with the vendor is a legal matter outside this tool **[INFERENCE]**; ask counsel before any send.
* **No PHI-bearing code.** The scrubber removes only labelled dates of birth, medical record numbers and health ids, and does not remove names, addresses or diagnoses (list above). Do not point `--allow` at code or fixtures that hold them.
* **The log holds your source.** `.riskrated/llm-log/<run>/` keeps every request and response, including your source text. Keep it git-ignored, restrict access to it, and decide how long to keep it.
* **Who may widen `--allow`.** Anyone who can edit `[llm].allow_paths` or pass `--allow` decides what leaves. Use explicit globs (not `'**'`), put `deny_paths` in `riskrated.toml`, and require review on that file. Run `rr draft run --dry-run` and read the paths, then read the text with the facts and prompt route above.
* **Prefer a trial that sends nothing.** `--provider file` replays recorded answers and uses no model.

## How it works

1. **Languages are discovered**, not configured. Python, Rust, TypeScript, C and C++ get decision analysis (guards that deny or assert) when their analyzer can run. Rust, TypeScript, C and C++ need an optional grammar install (`riskrated[rust]`, `[typescript]`, `[c]`, `[cpp]`); without it they are read as text with an outline, and `rr draft languages` says so. Every other language is read as plain text. Routes and authorization analysis are not available outside Python, and the output says so.
2. **A fact pack** is built without a model: files with hashes, components, guards, tests, your existing register rows, and clauses from any standard you name (`--standard nist-ssdf`).
3. **An outcome catalogue** (what harm matters) frames the question. A shipped profile (`generic-software`, `web-service`) is a **best estimate by the maintainer, not reviewed by a practitioner, not audited**. Both include two personal-data outcomes: `personal-data-exposure` (personal data seen by someone who should not) and `data-subject-rights-failure` (a person's request to access, erase, correct or restrict their data is not honoured). Your context brief (`riskrated.context.yaml`) adds what you know. An empty or unconfirmed brief makes drafts say their confidence is low.
4. **The model works from an outcome back to code** and answers in a fixed JSON shape: the outcome, the register domain and a one-line reason, a secondary domain with its own reason only when a second boundary rule also applies, how the code can lead to the outcome, the damage, verbatim quotes, assumptions, open questions and a suggested rating.
5. **The tool checks the answer against the source**, with no model. A draft is rejected, with the reason shown, when: a path, function, test or clause id does not exist; a quote is not in the file; the outcome is not in the catalogue; the domain (or secondary domain) is not in the domain list, or the secondary equals the primary or has no reason; a rating is out of range; the text claims compliance. Nothing is silently repaired or dropped.
6. **Accepted drafts are written as proposals** to `.riskrated/drafts/<run>/register-proposals.yaml` with `status: proposed` and `evidence_status: not-evidence`. `impact_class` and `likelihood` are left empty on purpose. The model's suggestion is stored but hidden by `rr draft show` until you pass `--reveal`, so you form your own view first.

`rr draft apply` writes the rows into your register as provisional rows (below). You can still copy a row by hand.

### Domains and suggested register ids

A hand-written register files each risk under a **domain** and gives it an id whose prefix is that domain (`SEC-38`). `rr draft` does the same, so a proposal pastes in with little editing. The domain is a **closed set**: the model picks a primary and says why in one line, and sometimes a secondary with its own one-line reason. It never invents a domain and never writes an id. The id follows the primary. Domain labels agree with one rater only about 0.70 of the time, so code adds independent signals and sends disagreements to a person (below). What a domain is and how to define yours: [domains.md](domains.md).

Where the set comes from, first match wins (full table and the config keys: [domains.md](domains.md)):

1. `domains:` in `riskrated.context.yaml`, if you list any (each an `id` of capital letters and digits, 2 to 10 characters, and a one-line `definition`; at most 16). This replaces the rest.
2. `riskrated.toml`: `[domains.CODE] definition = "..."` replaces or adds a domain's text; `[draft] domains = [...]` makes the list exact.
3. The domains your existing register already uses, as written, when `--register` (or the config's register) has rows with a `domain`. **The model can then only use those domains**: a register with only `FIN` rows gives a list of one. Add domains in the brief or the config to widen it.
4. Eight defaults (the one-line summary below; each has a longer definition, shown by `rr draft domains`):

| id | covers |
|---|---|
| `FIN` | money, credits, billing, pricing |
| `SEC` | authentication, authorization, tenancy, secrets, abuse |
| `AUD` | audit trail |
| `OPS` | operability, monitoring, incident handling, config at boot |
| `PROC` | development and process risks |
| `AVAIL` | availability, timeouts, load, outages |
| `COMP` | legal, consent, privacy, regulatory |
| `ENV` | dev and CI environment traps |

**Suggested ids.** The tool reads the register's ids as `<domain>-<number>`, finds the highest number per domain (rows with a prefix but no `domain` count) and the zero padding, and suggests the next free one: highest `SEC-37` gives `SEC-38`, then `SEC-39` in the same run. The tool makes ids when the run is written, not the model, so two proposals never share one. If the register's ids do not follow the rule (a prefix that is not its domain, or ids like `R-12`), **no id is suggested** and `rr draft show` says so. Two separate runs both start from the register and can suggest the same id: add a proposal to the register before drafting again.

In `register-proposals.yaml`:

* each proposal has `domain`, `domain_reason` and `suggested_id` (null when none);
* `secondary_domain` (null, or another code from the same set, never the primary) and `secondary_reason` (required when the secondary is set). A file without them still loads;
* `domain_status`, set by code, never by a model: `agreed` (extra signals agree with the primary or the secondary), `needs-human` (an extra signal names neither), `model-only` (nothing but the model has spoken) or `resolved` (a person decided);
* `domain_signals`: the model's pick, the outcome-table hint (labelled "a hint from a fixed outcome table, not a verdict"; it speaks only for a one-domain outcome whose code is in the run's list; four outcomes that sit between two domains, and outcomes not in the table, give no hint, see [domains.md](domains.md#why-some-outcomes-give-no-hint)), the check result (`matches`: `primary`, `secondary` or `neither`), the machine status and a one-line reason;
* `domain_resolution` (`domain`, `secondary_domain`, `resolved_by`, `at`, `note`) once a person has run `rr draft resolve`. It sits next to the model's `domain`, which is not changed; `suggested_id`, `draft_row.id` and `draft_row.domain` follow it. Read the domain a register row should use with `signals.effective_domains`;
* its `draft_row` has `id` (the suggested id) and `domain`;
* the file has a top-level `domains` block: `source` (`default`, `register`, `config` or `brief`), `id_scheme`, `id_width`, and each domain with its `definition`, its own `source` and `highest`; each proposal also has `domain_source`.
* with the optional TypedAsk check, a proposal has `domain_check` (what a second, bounded question answered, and `matches`: whether it named the primary or the secondary; it never changes `domain`). See [domains.md](domains.md).

`rr draft show` prints the domain and id under each proposal title, and lists drafts that need a person first, with their signals. `rr draft list DIR --needs-human` prints just those ids. `rr draft resolve DRAFT_ID --domain CODE [--secondary CODE | --no-secondary] [--note TEXT]` settles one or more drafts (or `--decisions FILE`); it refuses codes outside the file's list, never gives two proposals the same id, and does nothing the second time you run it. `rr plan apply` does not read this file and does not write these keys: its `UNRATED` rows keep their five keys, and `rr draft run --enrich` reads only the description and implementation of those rows. Files written before domains existed still show, without the domain lines (and are marked stale, because the prompts changed).

### Large code: slices, requests, limits and a list of what was not read

Short answer: with `--all`, `rr draft run` reads every allowed non-test file, in as many requests as it takes. Without `--all` it reads what fits a small budget and lists everything else as not read. Either way the proposals file says which.

**Slices.** A model request does not hold whole files. It holds slices. A slice is one top-level item (a function, a class, an `impl`, a struct) with the comments, attributes and decorators above it, or several small neighbours grouped up to 8000 characters. Real line numbers are kept, so a quote and its line still resolve against the file. An item too big for one request is cut at statement or blank-line boundaries and marked `PARTIAL` in the slice header. Every line of a non-test file is in exactly one slice (a test proves it). A slice records `path`, `start`, `end`, `symbols`, `chars`, `decisions` and the file `sha256`.

* Python is cut with the standard parser. Rust, TypeScript, C and C++ use the optional grammars. A language with no parser, a missing grammar or a file that does not parse is cut at blank lines instead. The ledger says which (`segmentation`).
* Rust code compiled only for tests (any item with `#[cfg(test)]`, or a file that starts with `#![cfg(test)]`) is left out and marked in the file tag, with line numbers kept. Files in `tests/` folders and `*_test.*` files are not part of any component.
* The model is told it sees slices, not necessarily the whole file, and that a risk it does not report in code it did not see means nothing.

**Packing.** A request is a set of slices from one component, up to `max_input_chars` of text. Slices of one file stay together, in file order, when they fit. Files come in this order: files with the most decisions first, then files whose name has security words (auth, token, policy, engine, sandbox and similar), then path order. The word list is a heuristic, not a finding. Each request after the first in a component is told the titles already accepted, so it does not repeat them.

**Limits.** Each is a flag and a `[draft]` key (flag wins; then `[draft]`; then the default).

| Flag | `[draft]` key | Default | Why |
|---|---|---|---|
| `--max-input-chars N` | `max_input_chars` | 60000 (else `[llm]`) | The size of one request. Unchanged. |
| `--max-total-chars N` | `max_total_chars` | 1,200,000 without `--all`; none with `--all` | The real budget for a run. 1,200,000 is the old 20 requests of 60,000. |
| `--max-chunks N` | `max_chunks` | 3 without `--all`; none with `--all` | Most requests for one component. |
| `--max-requests N` | `max_requests` | 1000 | A safety cap, not a budget. `run` stops before the first call when the plan is bigger, and says so. `plan` and `--dry-run` warn and still print. |
| `--all` | none | off | No total limit and no per-component limit. A limit you give on purpose still applies. |
| `--component NAME` | none | all | Narrows the run to these components (repeatable). |
| `--jobs N` | none | 1 | Components drafted at once. |
| none | `usd_per_mtok_in`, `usd_per_mtok_out` | none | Prices per million tokens. There is no built-in price: prices change. |

Over budget, the plan keeps requests in priority order (decision slices first, then security-named files, then path) and skips any request that no longer fits. Everything it cut goes in the ledger with the reason `budget` or `max-chunks`. A run never stops silently and never drops a component without saying so. If no price is set, the plan prints characters and an estimated token count and says cost needs the prices. With both prices set it prints an estimated input cost plus an upper bound for output (`max_output_tokens` per request).

**The plan.** `rr draft plan` takes the same flags as `run`. For each component it prints files, lines, slices, planned requests, characters and an estimated token count, and what is read and what is not, and why. Then totals, the largest and smallest slice, the time the plan took and the command to run it. `--json FILE` (or `-`) writes the same as JSON; it is the only file `plan` writes. `rr draft run --dry-run` prints the same plan, then each request with the files and line ranges it would send. `rr draft prompt --request N` prints the exact text of request N of a component.

**The coverage ledger.** The proposals file has a top-level `coverage` block, and `rr draft show` prints a summary of it first, with the components not read.

* Per component and per file: `read`, `partial` or `not-read`, with a reason: `budget`, `max-chunks`, `not-allowed` (your `[llm]` lists, or the built-in name rules), `secret-content` (the file's content was withheld whole: a private key block or mostly secrets), `request-failed`, `pending` (the run stopped first), `too-large` (a slice or file bigger than a request, or a file over 1 MB), `binary`, `not-utf8`, `not-selected` (`--component` named others), or `test-code`.
* Slice counts and the line ranges read, and per file how it was cut.
* Totals: `lines_read`, `lines_total` (non-test lines), `components_read`, `components_total`, and the request counts.
* A request that failed marks its slices `request-failed`. A short list of proposals is not a complete list of risks: check the coverage summary. A risk missing from a slice, or from code never read, is not a finding of safety.
* There is no "generated code" class. riskrated has no reliable way to tell, and does not guess. Generated files are read like any other allowed file.

**Long runs.** The run writes `register-proposals.yaml` and `run-state.jsonl` into `.riskrated/drafts/<run>/` as it goes. Each write is to a temporary file, then a rename, so the file is whole at every moment, and it is refreshed at most every 5 seconds. The header has a run status (`in-progress`, `complete` or `interrupted`) and metrics: requests, input characters, characters per request, wall time, tokens if the provider reports them, cost if you set prices, and the settings used. If a run stops, `rr draft run --resume RUN_ID` re-checks the answers it stored (no model call) and asks only for requests that failed or were never made. It warns if the prompts changed since. Ctrl-C leaves an `interrupted` file and exit code 130. The tool warns on stderr when the output or the request log is under `/tmp`, `/var/folders` or `/private/tmp`: those folders can be emptied. `--jobs N` runs N components at once; the requests of one component still run in order, so one very large component limits the speedup. Providers keep no state, and the request log and the validation are guarded for threads.

* A symbol written as `Type::method` or `Class.method` is accepted when each part appears in the cited file. An invented part is rejected.

**Measured on a real tree.** `rr draft plan --all` on a 40-crate Rust workspace of 823 files and 355,436 non-test lines: 2,688 slices, 339 requests, 18,759,805 characters (about 4.69 million input tokens by the characters/4 estimate), 60 components, 99% of lines read (when measured, the 1,139 lines not read were in one source file the built-in denylist excluded by its name, `credentials.rs`; that file is now read with its secrets scrubbed, and the tree was not re-measured **[UNVERIFIED]**). The largest slice was 56,241 characters, the smallest 57. Planning took 8 to 17 seconds and about 143 MB of memory; `run --all --dry-run` gave the same totals. Without `--all` the same tree plans 23 requests and reads 6% of the lines, and lists the rest as `budget` or `max-chunks`. No model was called. [UNVERIFIED]: how many of those 339 requests a real model completes, what a full run costs, and how good the proposals are.

## Applying a draft to your project

`rr draft apply` writes the drafted risks into your register as **provisional** rows, so nobody copies them by hand. It also writes a file that explains each risk in plain language. One command, no model call, no network:

```
rr draft apply [DRAFTS] [--only ID[,ID...]] [--dry-run] [--register-path PATH] [--config FILE] [--root DIR]
```

A provisional row is a row with `status: provisional`. It has no score unless a person adds one. riskrated loads it into a separate list, so **no gate, report or check counts it**: a model-written row cannot satisfy "every new route has a security row", cannot appear in coverage, and cannot be scored. Whenever `rr` runs against the project it prints one line on stderr naming the provisional rows. `rr register render` lists them in their own table. The line never changes an exit code. A gate that passes with no reviewed rows says so.

**Where it writes.** The register named by `[register].path` in `riskrated.toml`. With no `riskrated.toml` the recommended path is `risk-register.yaml` at the project root, and `apply` prints the two-line `[register]` block to add (it never writes `riskrated.toml`). `--register-path` overrides it; the path must be inside the project (no `..`, no absolute path, no symlink out). If the register exists, the new rows are appended as text and every existing byte stays. If it does not, it is created with a header comment. The result is parsed again before it replaces the file, and the write is a temporary file then a rename, so a failure leaves the original alone.

**Two layouts apply refuses, with nothing changed (exit 2).**

* *A symbolic link.* If the register, or `<register name>.explained.md`, is a symbolic link, `apply` stops. It replaces a file by writing a temporary file and renaming it over the old one. That would swap your link for a regular file and leave the file it points to unchanged. Point `[register].path` or `--register-path` at the real file, or replace the link with the file. `apply` never follows the link.
* *A flow-style register.* A register written as one list in brackets, `[{...}, {...}]` (JSON is written this way), cannot take new rows. `apply` adds rows as text after the last row and keeps every existing byte. A list that ends with `]` has no place after its last row for that text, and `apply` does not rewrite your file. The message prints the one manual step: convert the register once to a block list (one `- id:` per row) with the `python3 -c "... yaml.safe_dump ..."` command it shows, check the result, move it over the register, run `apply` again. Or add the new rows by hand inside the list, before the `]`. The dry run stops the same way. Converting drops comments, which JSON-style files do not have.

**What a row holds.** `id` (the suggested id), `status: provisional`, `domain` (the domain a person settled with `rr draft resolve`, else the model's), `description`, `implementation`, an empty `covering_tests` (a model never cites tests as evidence) and `provisional_source` (`<run id>/<DR id>`). The model's suggested rating is not copied.

**Running it again.** It adds nothing the second time and leaves the bytes unchanged. An id already in the register is skipped, and the output says why. `--only` takes proposal ids (`DR-...`) or suggested ids. Later drafts count provisional ids as taken, so they do not reuse one. Two separate draft runs each number their ids from 1, so applying the second run into a register that holds the first skips every colliding row: add `--renumber` and a colliding proposal takes the next free number under its prefix instead (the output says which id it asked for). A draft whose domain still needs a person is applied with its effective domain, and `apply` prints how many there are.

**The explained file.** `<register name>.explained.md` sits beside the register (for example `risk-register.explained.md`). It is headed "Model written. Not evidence. Provisional until a person promotes the row." and has one section per row: what the risk is, outcome, domain and secondary domain with reasons, how it happens, the damage, where (each quote as `path:line` with the text, checked against the source), assumptions, open questions, the model's confidence (not calibrated), its suggested rating (a suggestion, not a score), warnings and the source run and draft. When the outcome gives no domain hint (a tie between two domains, or an outcome outside the table), the section adds one line, `No domain hint: ...`, saying why and that a person should check the domain; see [domains.md](domains.md#why-some-outcomes-give-no-hint). Model text is escaped or fenced, so it cannot add headings or close a code block. A section is not added twice.

**Promoting a row.** Read its section and the code. Then edit the register: set `score` and remove `status: provisional` (or set `status: open`). From then on it is a normal row and every gate counts it. Add `covering_tests` when real tests exist. riskrated does not promote rows for you.

**Trying the gates before you promote: `rr --provisional`.** To see what the gates would say once the drafted rows count, put `--provisional` before the command. You do not edit the register.

```
rr --provisional check coverage            # which tests would be missing for the drafted rows
rr --provisional [--provisional-score N] run | check <gate> | report | matrix | register render
rr --provisional --provisional-override-scored check coverage     # what-if only (below)
rr register provisional-report [--format text|json]                 # every provisional row, both scores
```

* *Scope.* It is an option of `rr`, so it goes first. It works with `run`, `check` (every gate), `report`, `matrix` and `register render`. Any other command refuses it (exit 2), because baselines, ratchets, scores and plans would save a result built on rows nobody reviewed. It is also refused when CI is detected.
* *Score.* A row `rr draft apply` wrote has no score. Under the flag a row with no score takes the **trial score**: `--provisional-score N`, else the project's `[gate].min_score`. A row a person has scored keeps that score and is counted at it (provisional rows count only under the flag). "No score" means `score` is absent or 0. The banner says how many rows got the trial score, how many kept their own, and where the trial score came from.
* *What the trial score is.* One flat number, the same for every unscored row. It is not an informed rating of the row. Nothing about the row's code, impact or likelihood goes into it. It exists so that unreviewed rows show up at the gate (a flat score at the threshold gates them, and `check coverage` names the tests they lack) instead of vanishing because they have no score. A passing trial says nothing about how risky a row is.
* *What-if: `--provisional-override-scored`.* Gives the trial score to every provisional row, including rows a person scored. This is how the flag behaved before; use it only to ask "what if every provisional row were gated". It prints one line on stderr, the banner says how many own scores were overridden, and the run record carries `provisional_override_scored: true`.
* *Seeing where the two disagree: `rr register provisional-report`.* Read-only. Prints one table row per provisional row: `id`, own score (or `none`), trial score applied (`-` when the row keeps its own), the score used, and a `discrepancy`. A row is flagged `own_score_below_gate` when a person scored it below the gate (the gate does not count it at that score, but a flat trial score would) and `own_score_uncovered` when its own score is at or above the gate and it lacks a covering test in some layer. Worst first: uncovered high scores, then unscored rows the trial gate would fail, then low own scores, then the rest; ties by higher score, then register order. `--format json` gives the same rows (`riskrated-provisional-report/1`: `gate_threshold`, `trial_score`, `trial_score_source`, `override_scored`, and per row `id`, `own_score`, `trial_score_applied`, `score_used`, `covering_tests`, `missing_layers`, `discrepancy`). It is a separate `register` command, not a flag of `check coverage`, because the other `check` commands print a verdict and the `register` commands print tables of rows. It reads the trial flags if given (`rr --provisional --provisional-score 5 register provisional-report`) and otherwise assumes `[gate].min_score`.
* *Marked, never final.* Every command prints `PROVISIONAL RUN: N model-drafted rows counted as rows with score S ... Not a verdict.` (with some rows scored: `counted as rows: 2 with score S (from ...), 3 at their own scores`) on stderr and again at the end of stdout, so a pass cannot be read as final. `rr register render` and `rr report` / `rr matrix` start the document with that line, and their default file names end in `-provisional` so a real report is not overwritten. The exit code stays truthful: a drafted row with no test fails `check coverage` (exit 1).
* *Run record.* A record written under the flag carries `provisional: true`, `provisional_score` and `provisional_ids` (every counted row), and, when they apply, `provisional_own_score_ids` (rows that kept their own score) and `provisional_override_scored`. The register file, and so its hash, is the same as without the flag, so the marker is what keeps the record apart: any check without the flag (`rr check ...`, including `check all`) refuses it with "written under --provisional". Run `rr run` without the flag to get a record that counts.
* *Why you type it each time.* There is no environment variable and no config key for it. A setting that stays on would let a pipeline or a later session count unreviewed model text as rows without anyone choosing it that day. A trial must be a deliberate act, once.
* *No provisional rows.* The flag then changes nothing; `rr` says so on stderr and the result is an ordinary one.

Under the flag the gates see the drafted row as covered or not by the tests it cites. A drafted row that names an implementation can satisfy a gate that looks at implementations, such as `check routes`. That is the point of the trial, and it is why the result is marked.

Not checked: that a risk is real, that its domain is right, that its rating suggestion is sound. The checks are internal consistency with the source (paths, quoted lines).

## Triaging a batch of drafts: `rr draft groom`

Drafts are model output and a large batch costs a person many hours. `rr draft groom` ranks a batch for review. It reads the drafts and your source tree and labels each draft `keep`, `needs-human` or a demotion (`likely-by-design`, `likely-mitigated`, `likely-dead-code`, `duplicate-of:ID`). Plain code finds the evidence; a local TypedAsk server (loopback only) answers closed questions about it; a fixed rule combines the answers. It is advisory: it never edits the register, never deletes a draft, and no gate reads it. Details, outputs and measured results: [groom.md](groom.md).

## No API key? Use an agent

`skills/draft-risk-register/SKILL.md` lets a coding agent be the model. `rr draft prompt` gives it the exact request; `rr draft validate` and `rr draft import` run the same checks and record the answer. The model name is recorded as **claimed by the agent**, not verified.

## Filling in existing UNRATED rows

`rr plan apply` writes rows marked `UNRATED` for guards nobody described. `rr draft run --enrich register-proposals.yaml` asks the model what risk each protects, for that code only.

## Staleness

Each drafts file records the prompt-set hash and the model id. `rr draft show --model ID` marks drafts STALE when either changed, because an old draft says nothing about today's prompt or model.

## Measuring it

```
rr draft eval --gold REGISTER --drafts RUN... --thresholds FILE [--labels FILE]
```

It reports recall against a register a person wrote, precision from your labels, the invented-quote rate and run-to-run agreement. It refuses to run without a thresholds file, so thresholds are fixed before the first run. **No accuracy figure exists yet**: this repo has not run it on a gold set, and labels from one rater are one person's judgment. A second rater is needed before any accuracy claim.

**Domain agreement (optional).** The report gives the fraction of drafts whose domain is the domain of at least one gold row sharing an implementation file with them, plus counts of multi-domain matches, drafts with no domained gold match, drafts with no domain (older files), and each disagreement. **File overlap is not risk equivalence**: a draft can sit on a gold row's file and describe another risk. This shows how the label lines up on shared code, not whether the draft found that gold risk. It is a `domain_agreement` object in `--json` output (existing keys and the four `metrics` unchanged) and a line in the text output. The thresholds file may set `domain_agreement_min` (0 to 1); without it the line has no verdict.

**Domain labels (optional).** When drafts carry a `domain_status`, the report adds a short table: drafts, matched, `primary` agreement (the model's primary is the owner's domain), `either` agreement (the owner's domain is the primary or the secondary), for all drafts and for `agreed`, `needs-human` and `model-only` separately. Below it: the share of drafts that were `agreed` (labelled with no person) and the accuracy on that share, and the `needs-human` share. It is a `domain_labels` object in `--json` output. It never affects `failed`; only `domain_agreement_min` does, and that checks the primary. One rater, file overlap and the model's own pick (not a person's resolution) are all in the caveat line. No such numbers have been measured on a real register yet [UNVERIFIED]. Details: [domains.md](domains.md).

## What this does not do

* Does not certify, rate or approve anything.
* Does not make model output evidence. Evidence is still tests, scans and decisions.
* `rr scans propose` writes the same proposal file from scan findings, with no model (`origin: scan-findings`); `rr draft show` and `rr draft apply` take it the same way. See [how-it-handles-scans.md](how-it-handles-scans.md#from-findings-to-register-rows).
* Does not edit the config or any gate input. `rr draft apply` adds provisional rows to the register, and every gate ignores them until a person promotes them.
* Does not run a model unless you grant it, and does not catch every secret.
* Does not trace which calls produce outputs or outcomes, or say what they represent. That is a planned follow-up (plan 11).

## Status

Schema `rr-draft-proposals` v1 and the profile files are provisional. The outcome profiles and their `typical_impact_class` values are an unaudited estimate. The standards used are open ones (NIST SSDF; OWASP API Top 10 from the separate `riskrated-owasp` package), paraphrased; no paid or licensed standard text is shipped.
