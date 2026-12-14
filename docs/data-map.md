# Data map, vendor register and `rr check data-map`

`rr check data-map` is for an auditor or engineer whose project holds sensitive data and uses outside AI services. You declare data classes, systems, and which AI vendors may process which class (MNPI: material non-public information). The check confirms the declaration is consistent and that Python source uses no known AI service you did not declare.

Run `rr check data-map` once a `[data]` table and a data map file exist (below).

It does not decide a field's class, whether an NDA allows outside processing, or whether a vendor's terms are good enough. Those are human decisions (compliance officer, counsel), recorded in the map with a reference.

Not a compliance or certification tool. Schema and checks are **provisional v1**, reviewed by AI only. The rules are a conservative default to tune, not what any regulation requires.

Technical detail below.

## Files

`riskrated.toml`:

```toml
[data]
map = "riskrated.data.yaml"      # required, relative to the project root
vendor_review_max_days = 365     # default; an older vendor approval fails
[data.floors]                    # optional: class -> minimum register score
restricted = 12                  # default: top class needs [gate].min_score
```

`riskrated.data.yaml` holds these keys:

| Key | Holds |
|---|---|
| `classes` | your ladder, lowest to highest, two or more. No class names ship; e.g. `public, internal, confidential, restricted` |
| `systems` | each with `class`, `owner` (a role, never a personal email), source `paths`, optional `mnpi` overlay and `external_processing: {permitted, ref}`. `permitted: true` needs the `ref` of the determination (counsel memo, compliance decision) |
| `vendors` | each with `max_class`, `mnpi_allowed`, Python `modules` and `hosts` that identify it, all four `terms` (none may be omitted) and `approval` `{ref, approved_by, date}` |
| `flows` | declared `system -> vendor` flows, each with a `purpose` |
| `exclude_paths` | optional globs the egress scan skips; each is counted in the output |
| `privacy` | optional personal-data labels and the regime they are checked against; see [privacy.md](privacy.md). A file without it behaves exactly as before |

Register rows may add `data_systems: [system-id, ...]`.

## Using it

```
rr check data-map [--config riskrated.toml] [--root DIR] [--as-of YYYY-MM-DD]
```

| Exit | Meaning |
|---|---|
| 0 | pass |
| 1 | findings |
| 2 | configuration or input error (including a missing `[data]` table) |

* `--as-of` fixes the date approvals are aged against. Default: today (UTC). Use it when CI checks a past commit.
* `[mode] stage = "report-only"`: prints findings, exits 0.
* Not part of `rr check all`; add it to CI as its own step. Reads no run record, runs no tests.

## What it fails on

Declaration (exit 1 on any failure; each line names the object):

| Rule | Why |
|---|---|
| Flow names an unknown system or vendor | Typos must not hide a flow |
| System class above the vendor's `max_class` | Data may not reach a vendor approved for less |
| MNPI system to a vendor without `mnpi_allowed`; MNPI system not at the top class | Overlay cannot sit below the strictest class |
| Above lowest class: no `external_processing.permitted`, vendor `training_use: true`, or sub-processors not reviewed | Conservative default |
| Vendor with flows has no approval, one dated after the check date, or older than `vendor_review_max_days` | Approvals expire |
| Row with `data_systems` scores below the floor of the highest class named, or names an unknown system | Restricted-data rows must not escape the coverage gate |

Egress (static scan of `*.py`, `ast` only, nothing executed):

| Finding | Meaning |
|---|---|
| Use in a file in no system | Classify it |
| Known AI signature with no registered vendor | Register vendor, declare flow |
| Vendor used from system S, no flow S -> V | Declare it or remove the use |
| File unparseable or over 2 MiB | Fails closed |

A "use" is an import (`import x`, `from x import y`), a literal `importlib.import_module("x")` or `__import__("x")`, or a string literal containing a known or registered host. The built-in list (`KNOWN_AI_MODULES`, `KNOWN_AI_HOSTS` in `egress.py`) is a heuristic, not a complete list of AI services.

## What a green result does not mean

* **`rr draft` does not read the data map.** The map says which vendor may receive which class, but the drafting command (`rr draft`, which sends your files to a model) never consults it, and neither does the `rr draft` egress filter. Its own limits are the allow and deny lists in [how-it-drafts.md](how-it-drafts.md). Declaring a model vendor here does not stop a file of a higher class from being sent: keep those files out with `deny_paths`. Read [Before you run it on regulated code](how-it-drafts.md#before-you-run-it-on-regulated-code) first.
* Declared facts only. It cannot know a class is right or a flow is complete.
* Python only. Rust, TypeScript and other languages are not read.
* No completeness claim: an AI processor absent from the built-in list and every vendor's `modules`/`hosts` is invisible, as is a wrapper in another repository, a host built at runtime, and a non-literal dynamic import (warning, not failure).
* A docstring naming a host is flagged (known false positive).
* Runtime flows, database contents and vendor behaviour are not examined.

## What is not built yet (toward the SEC adviser standard)

* Rules for *how code handles* classified data (logging of classified fields, missing authorization on routes, retention and deletion paths): not built.
* An `rr report` section and attestation for this check. `rr check data-map` is not yet in the report.
* The `sec-ria` standard pack (clause ledger, judgment items for the compliance officer).
* Evidence-over-period for access reviews and vendor re-approvals beyond the single date.
* Rust and TypeScript analyzers.
