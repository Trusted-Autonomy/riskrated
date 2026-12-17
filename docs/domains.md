# Domains: what they are and how to define yours

A domain is a tag on a risk, like `FIN` (money) or `SEC` (who may do what). `rr draft` files each
drafted risk under one primary domain, and sometimes a secondary one. The primary is the prefix of
the register id (`SEC-38`). This page is for whoever sets up `rr draft` for a project.

Run `rr draft domains` to see which domains and definitions are in effect. It makes no model call.
To use your own, add `[domains.CODE] definition = "..."` to `riskrated.toml` (below).

Short answer on trust: the drafting model's domain agrees with one human rater about 0.70 of the
time (see the measurement below). So `rr draft` gets a second and third look from code and, when
they disagree, sends the draft to a person. A person still decides. Nothing here makes the domain
right.
riskrated reports evidence against checks you state. It is not a compliance or certification tool.
Status: the definitions, secondary domain, signals, status and `rr draft resolve` work and are
tested. The optional TypedAsk check is tested against a fake server written in the tests. One
choice question and one yes/no question were also answered by a real local Decider server (one
model, one run). The earlier client did not match that server's reply format; it was fixed.
How accurate the check is on real drafts was not measured.

Technical detail below.

## Who decides the set (first match wins)

| Order | Source | What it does |
|---|---|---|
| 1 | Context brief, `domains:` in `riskrated.context.yaml` | Replaces everything below. Config definitions are ignored for that run (a note says so). |
| 2 | `riskrated.toml`: `[domains.CODE] definition`, `[draft] domains` | Replaces the text of a code. Adds the code if it is new. `[draft] domains` makes the list exact. |
| 3 | Your register's own domains | The domains its rows already use, kept as written. Text: your `[domains]` label plus the shipped text if the code is one of the eight. |
| 4 | The eight shipped defaults | Used when none of the above applies. |

Each domain also records its own `source` (`brief`, `config`, `register` or `default`). The proposals
file stores it under `domains.domains[].source` and as `domain_source` on each proposal.
`rr draft show` prints it.

The set is closed. The model can only pick a listed code, the schema enforces it, and a draft with
any other domain is rejected. The model never writes a register id: the tool suggests the next free
number. A model-written `id` key is refused.

## The eight shipped domains

Each definition says what belongs, what does not, and one boundary rule. The prompt shows the full
text for every domain. `rr draft domains` prints it.

| Code | Is about | Boundary rule (short) |
|---|---|---|
| `FIN` | Money, credits, prices, plans, trials, paid entitlements | A wrong amount, or paid for and not received |
| `SEC` | Sign-in, tokens, roles, ownership, tenants, secrets, abuse | Someone can do, read or impersonate what they should not |
| `AUD` | Audit logs, history, attribution, retention of records | We cannot show who did what and when |
| `OPS` | Monitoring, alerts, health checks, jobs, deploys, incidents | Operators are blind, late or unable to fix it |
| `PROC` | Review, release, migration, dependencies, test gaps | A better process step removes the risk, the code is fine |
| `AVAIL` | Timeouts, retries, rate limits, load, queues, outages | Requests are slow, refused or lost under load |
| `COMP` | Consent, privacy, retention and deletion of personal data, contracts | A fine, complaint or breach of a rule you could name |
| `ENV` | Dev, test and CI environments, fixtures, test vs production | The risk disappears once the dev or CI setup is fixed |

The full text is `DEFAULT_DOMAINS` in `src/riskrated/draft/model.py`. Each is 2 to 4 sentences, one
line, at most 600 characters.

## Define your own in `riskrated.toml`

```toml
[domains.PRIV]                 # a new domain: capital letters and digits, 2 to 10 characters
definition = "Personal data we keep in our own code: what we store, show and delete."

[domains.FIN]                  # replace a shipped definition
definition = "Money, including free-trial and seat limits that stand in for money."

[draft]
domains = ["FIN", "SEC", "PRIV"]   # optional: the exact allowed set, in this order
```

| Key | Meaning |
|---|---|
| `[domains.CODE] definition` | One line, at most 600 characters. Adds the code or replaces its text. |
| `[domains.CODE] label` | Plain label for reports. Same as the old `CODE = "label"`. |
| `[domains] CODE = "label"` | Old form, still works. A label only describes a code. It never adds one. |
| `[draft] domains` | Exact allowed set, 1 to 16 codes. Each needs a definition (config, register or shipped). |
| `[draft] max_input_chars`, `max_requests`, `max_total_chars`, `max_chunks` | Whole numbers, 1 or more. How much one request holds and how much a run may read. See [how-it-drafts.md](how-it-drafts.md#large-code-slices-requests-limits-and-a-list-of-what-was-not-read). |
| `[draft] usd_per_mtok_in`, `usd_per_mtok_out` | Your prices per million tokens, numbers of 0 or more. With both set the plan prints a cost estimate. There is no built-in price. |

Limits and errors (all fail the run before any model call):

- An unknown key in `[domains.CODE]` or `[draft]` is an error.
- A definition for a code that `[draft] domains` leaves out is an error.
- A repeated code, more than 16 domains, or a multi-line or over-long definition is an error.
- A listed code with no definition anywhere is an error.
- A code the config adds must be capital letters and digits. A register's own codes may also
  use lower case and `_`, up to 24 characters.

The facts hash changes when a definition changes, so an old fact pack is stale: rebuild it with
`rr draft facts`.

## See what is in effect

```bash
rr draft domains                  # table: code, source, definition, plus notes. No model call.
rr draft domains --json           # the same, as JSON
rr draft domains --register FILE --brief FILE --config FILE
rr draft prompt --facts facts.json ...   # the exact text the model gets, under "Risk domains"
rr draft show DIR                 # lists each domain with its source
```

## Primary, secondary, and who settles a disagreement

Each draft has a primary `domain` and a one-line `domain_reason`. It may also have a
`secondary_domain` (never the same as the primary, from the same closed set) with a one-line
`secondary_reason`. The model sets a secondary only when a second boundary rule also clearly
applies. Otherwise both are `null`. The reason is required when the secondary is set, and a
secondary with no reason is rejected like any other bad draft. A file written before this existed
has no secondary and still loads.

Three signals look at the pair. None changes it.

| Signal | What it is | When it speaks |
|---|---|---|
| Model | The model's primary and secondary | Always |
| Hint | A fixed table from the outcome class to a domain. A hint, not a verdict | Only for an outcome that maps to exactly one domain, and only when that code is in this run's vocabulary |
| Check | The optional TypedAsk question (below) | Only when you ran it and it answered |

The hint table (`OUTCOME_DOMAIN_HINTS` in `src/riskrated/draft/signals.py`):

| Outcome class | Hint |
|---|---|
| `financial-loss` | `FIN` |
| `unauthorized-access`, `cross-tenant-access`, `account-takeover` | `SEC` |
| `audit-trail-loss` | `AUD` |
| `legal-or-regulatory-breach`, `data-subject-rights-failure` | `COMP` |
| `unavailability` | `AVAIL` |
| `data-exposure` (`SEC` or `COMP`), `personal-data-exposure` (`SEC` or `COMP`), `abuse-of-resources` (`SEC` or `AVAIL`), `third-party-compromise` (`SEC` or `PROC`) | none: a real tie |
| any other outcome, or a project's own domain codes | none |

### Why some outcomes give no hint

Short answer: a hint would be a guess, so the table stays silent. Two kinds of outcome give no hint.

**A tie between two neighbouring domains.** The outcome sits on a real boundary, so any single
hint would pick a side for the model. The model or a person decides. The draft stays `model-only`
when nothing else spoke, and goes to `needs-human` when another signal names a domain that is
neither of the model's picks. In `explained.md` the risk gets one line: `No domain hint: this
outcome sits between SEC and COMP, ... A person should check the domain.`

| Outcome | Candidate domains | Why no hint | What happens next |
|---|---|---|---|
| `data-exposure` | `SEC` or `COMP` | A leak can be an access-control failure or a breach of a privacy rule, and the outcome name does not say which. | The model picks. A person checks it, or `rr draft resolve` settles it. |
| `personal-data-exposure` | `SEC` or `COMP` | Personal data seen by the wrong person can be an access-control failure or a breach of a privacy rule, and the outcome name does not say which. | The model picks. A person checks it, or `rr draft resolve` settles it. |
| `abuse-of-resources` | `SEC` or `AVAIL` | Abuse can be someone misusing access or plain exhaustion of capacity, and the outcome name does not say which. | The model picks. A person checks it, or `rr draft resolve` settles it. |
| `third-party-compromise` | `SEC` or `PROC` | A compromised supplier can be a security failure or a gap in how suppliers and dependencies are chosen and reviewed, and the outcome name does not say which. | The model picks. A person checks it, or `rr draft resolve` settles it. |

**An outcome that is not in the table at all.** `wrong-result`, `data-loss-or-corruption` and
`safety-harm` have no fixed owner domain: harm of that kind can land in any domain. Outcomes a
project adds are in the same position. The model decides, and the explained file says "No domain
hint: this outcome has no fixed owner domain, so no table decides it. A person should check the
domain."

The reasons live in `TIE_REASONS` next to the table in `src/riskrated/draft/signals.py`. The
explained file and this table both come from there, and a test fails if this page drifts from it.

Code then sets `domain_status` on every draft with a domain. A signal agrees when it names the
primary or the secondary.

| `domain_status` | Meaning |
|---|---|
| `agreed` | At least one extra signal spoke and every one agrees |
| `needs-human` | An extra signal names a domain that is neither pick |
| `model-only` | No extra signal spoke, only the model has an opinion |
| `resolved` | A person decided with `rr draft resolve` |

Each draft also carries a `domain_signals` block: the model's pick, the hint (outcome, domain,
`matches`, and the note "a hint from a fixed outcome table, not a verdict"), the check (form, answer,
`matches`), the machine status and a one-line reason. `matches` is `primary`, `secondary` or
`neither`.

`agreed` means the signals do not disagree. It does not mean the domain is right. `model-only` is
not a warning: it only says nothing checked the model.

### Settling a draft: `rr draft resolve`

```bash
rr draft show DIR                  # drafts that need a person come first, with their signals
rr draft list DIR --needs-human    # just those ids, one per line
rr draft resolve DRAFT_ID --domain SEC                       # keep the model's secondary
rr draft resolve DRAFT_ID --domain SEC --secondary FIN       # set a secondary
rr draft resolve DRAFT_ID --domain SEC --no-secondary --note "access bug, not money"
rr draft resolve ID1 ID2 --id ID3 --domain SEC               # several drafts, one decision
rr draft resolve --decisions decisions.yaml                  # many decisions at once
```

`--drafts DIR|FILE` picks the run (default: the latest under `.riskrated/drafts`). `--by NAME` says
who decided (default: `git config user.name`, else `unknown`). The decisions file is
`decisions: [{id, domain, secondary_domain, note}]`: a missing `secondary_domain` keeps the model's
and `null` clears it. Unknown keys are an error.

What it writes, next to the model's pick, never over it:

```yaml
domain: FIN                       # the model's, unchanged
secondary_domain: null
domain_status: resolved
domain_resolution: {domain: SEC, secondary_domain: null, resolved_by: <name>,
                    at: "2026-01-01T00:00:00Z", note: "access bug, not money"}
suggested_id: SEC-38              # recomputed from the resolved primary
```

- A domain or secondary outside the file's vocabulary, or a secondary equal to the primary, is
  refused. A bad id, or a mix of good and bad decisions, changes nothing.
- The suggested id (and `draft_row.id` and `draft_row.domain`) follow the resolved primary: the next
  free number after the register and after every other proposal in the file. No two proposals share
  one. A draft that already holds an id with the right prefix keeps it.
- Running the same decision again changes nothing, and the time of the first one is kept. A
  different decision replaces the earlier one.
- Anything that writes a register row from a proposal must read the domain with
  `signals.effective_domains(proposal)`: the resolution when there is one, else the model's pick.
  `rr plan apply` does not read this file.

## Optional check: ask a local TypedAsk Decider

What it is: after drafting, riskrated asks a Decider server on this machine one closed question
per draft and records whether it agrees with the drafting model's domain.

| Form | Question | Answers allowed |
|---|---|---|
| `choice` (default) | `Which domain does this risk belong to?` | The domain codes |
| `yesno` | `Is <DOMAIN> the correct domain for this risk?` | yes or no |

```bash
rr draft run --domain-check               # choice form, after drafting
rr draft run --domain-check yesno
rr draft domain-check DIR [--form yesno] [--redo] [--dry-run]   # on a run you already have
rr draft eval ...                         # now also reports the agreement rate
```

| Flag | Default |
|---|---|
| `--domain-check [choice\|yesno]` | off |
| `--typedask-url URL` | `[review].url` if set, else `http://127.0.0.1:8700` |
| `--typedask-timeout SECONDS` | `[review].timeout_seconds`, else 30 |
| `--typedask-label TEXT` | `[review].model_label`, else empty |

With `[review] backend = "typedask"` the check goes through the typed-ask library, and a `serve_script` is started when the first question is asked (never for `--dry-run`) and stopped when rr exits ([review.md](review.md)).

What it does and does not do:

- Off unless you pass `--domain-check`. Egress stays default deny.
- Loopback only: plain `http` to `127.0.0.1`, `::1` or `localhost`. Anything else is refused before
  any request, including before the drafting model is called.
- It sends the draft's title, harm, mechanism, outcome and the domain definitions, after the usual
  secret scrub. It sends no source file.
- It reuses the client `rr review` uses (`docs/review.md`): no proxy, no redirect, no retry, a 64 KiB
  reply cap, and a reply that does not match the schema is rejected, not coerced.
- It never changes the model's `domain` or `secondary_domain`, or the suggested id. A disagreement
  is recorded as `domain_check.agrees: false`, shown by `rr draft show` (`DISAGREES`) and counted
  by `rr draft eval`. It also makes the draft `needs-human` (above).
- With a secondary set, the check agrees when its answer is the primary or the secondary.
  `domain_check.matches` records which (`primary`, `secondary`, `neither`). For `yesno`, a no to
  the primary with a secondary set triggers a second question, `Is <SECONDARY> the correct domain
  for this risk?`, stored as `secondary_answer`. Without a secondary there is one question.
- If the server is unreachable, the drafts are still written, each draft records `status:
  unavailable`, the rest are not asked, and `rr draft run` exits 1. Disagreement alone does not
  change that exit code. `rr draft domain-check` exits 1 on unavailable, invalid answers or any
  disagreement.
- Agreement means two models gave the same domain. It does not mean the domain is right.

Recorded on each proposal, next to `domain`:

```yaml
domain: FIN
secondary_domain: SEC
domain_check: {via: typedask, form: choice, status: answered, answer: SEC, agrees: true,
               matches: secondary, model_domain: FIN, model_secondary_domain: SEC,
               confidence: 0.7, backend_model: "decider:<label>", error: null}
```

`confidence` is the backend's own number and is uncalibrated. `status` is `answered`,
`unavailable` or `protocol_error`. For `yesno`, `answer` is `true` or `false`.

Tested against: a fake Decider in `tests/draft/test_domain_check.py`, on loopback, speaking the wire
format of the real server (choice and bool). Checked by hand against one real local Decider
server, one model, one run. Its yes/no answers come back almost always as 0 or 1, so the
confidence on a yes/no question says little (see `docs/groom.md`).

## Do the definitions help? A small measurement

Short answer: a little, and not enough to be sure. 60 of 86 labelled risks matched the register
owner's domain with the new definitions, against 55 of 86 with the old one-line ones.

What I ran: one real register with an owner-labelled domain on each row (87 rows, one has no label).
Rows sorted by id; even positions are DEV (44), odd are TEST (43, scored out of 42). I read DEV only to
write the new definitions, then froze them. I classified every row with the real provider (`claude-cli`,
model answered as `claude-sonnet-5-5`), one request per condition, over the risk description and
mechanism only (no source code, no register). Cost about 0.51 USD in total, three requests.

| Condition | DEV (44) | TEST (42) | All (86) |
|---|---|---|---|
| a. Old one-line definitions and old rule | 23 (0.52) | 32 (0.76) | 55 |
| c. Old definitions, new rule sentence | 24 (0.55) | 33 (0.79) | 57 |
| b. New definitions, new rule (what ships) | 26 (0.59) | 34 (0.81) | 60 |

On TEST, b is right and a wrong on 3 rows; a is right and b wrong on 1. Over all 86, 9 against 4. 16
of 86 predictions differ between a and b. FIN gets better (TEST, 17 of 19 against 14 of 19). SEC gets a
little worse (12 of 16 against 13 of 16): the new text sends more rows to FIN.

Read it with these limits:

- One rater, one model, one run per condition, 42 test rows. The TEST gain is two rows. That is
  within noise.
- The rater's own labels are inconsistent at the edges (seat and device limits labelled SEC, trial
  limits labelled FIN). The shipped FIN text follows that one project's convention.
- Few rows outside `FIN` and `SEC`: `OPS` 6, `AVAIL` 4, `AUD` 2, `COMP` 2, `PROC` 1, `ENV` 0 (all 86).
  The definitions for those domains are barely measured.
- Text was the description plus mechanism, not the full `rr draft` prompt.
- The definitions were written once after reading DEV and not tuned again. The DEV scores are not a
  fair estimate, as the text was written with those rows in view.

The experiment scripts and data are not in this repo (they ran from a scratch directory). The numbers
cannot be reproduced from the repo alone [UNVERIFIED].

## Reading the `rr draft eval` domain numbers

`rr draft eval` adds a short table beside the existing domain agreement. It compares drafts with
the owner's labels on a gold register, matching a draft to gold rows by shared implementation file.

```
  group        drafts  matched      primary       either
  all               5        4     2 (0.50)     3 (0.75)
  agreed            2        2     2 (1.00)     2 (1.00)
  needs-human       1        1     0 (0.00)     1 (1.00)
  model-only        2        1     0 (0.00)     0 (0.00)
  auto-labelled (agreed): 2 of 5 (0.40), primary right on 1.00 of those matched; needs-human: 1 of 5 (0.20)
```

These numbers come from the hand-made file in `tests/draft/test_secondary_domain.py`. They are a
test fixture, not a result on a real register.

- `primary`: the model's primary equals the owner's domain. This is the old number.
- `either`: the owner's domain equals the primary or the secondary.
- `agreed` share: how many drafts could be labelled with no person. Accuracy on that share is the
  `primary` figure of the `agreed` row.
- `needs-human` share: how many drafts need a person.
- The groups use the status code computed, and the model's own domain. A person's resolution is
  not counted, so the table measures the model and the signals.
- None of it affects `failed`. Only the existing `domain_agreement_min` threshold applies, and only
  to the primary.

Caveats, also printed under the table:

- One rater's labels. The rater's own labels are inconsistent at the edges (see the measurement
  above), so a mismatch is not always a model error.
- File overlap is not risk equivalence: a draft can sit on a gold row's file and describe another
  risk.
- `agreed` means no signal disagreed. A high accuracy on that share would still be one rater, one
  model and a small file, so treat it as a lead, not a result. No accuracy figure for this has been
  measured on a real register yet [UNVERIFIED].
- Files written before this change have no status, so the table is left out for them.

## Where else domains appear

- `docs/how-it-drafts.md`: how `rr draft` uses them.
- `docs/usage-guide.md`: the `[domains]` config table.
- `docs/review.md`: the Decider server and its wire format.
