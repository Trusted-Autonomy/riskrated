# Personal-data checks (GDPR first, other laws as data)

> **Proof of concept, untested.** The personal-data checks, the GDPR profile, the `gdpr` standards pack, the finder and the test packs were built and tried only on invented examples. They have never been run on a real system, and no data protection officer, lawyer or other practitioner has reviewed them. Treat every result as a prompt for a person to look, not as a finding about the law.

**Short answer.** Add a `privacy:` section to `riskrated.data.yaml`. Say which systems hold personal data and what you have decided about each (purposes, retention, region, where the legal basis was recorded, which register row tests each data subject right). `rr check data-map` then fails, naming the system and the rule, when a stated rule is broken. The rules come from a *regime profile*, a YAML file. GDPR ships as the first profile. Another privacy law is another file, not new code.

**How to read a pass.** "The declared personal-data facts satisfy the rules of the chosen regime profile." That is all. riskrated does not know whether a declaration is true, whether a legal basis is the right one, whether a processor agreement is adequate, or whether a project complies with any law. The shipped GDPR profile is an `unreviewed-draft`: no data protection officer or counsel has reviewed it. A model's output is never evidence here.

## What you declare

```yaml
privacy:
  regimes: [gdpr]               # built-in profiles (see `rr privacy regimes`)
  regime_files: [law.yaml]      # optional: your own profiles, relative to the project root
  allowed_regions: [eu, eea]    # compared exactly with vendor terms.region and system region
  systems:
    - system: crm               # a system id from this data map
      personal_data: "yes"      # yes | no | unknown (YAML true/false are read as yes/no)
      subjects: [customers]
      special_categories: [health]       # must be in the regime's list
      purposes: ["order fulfilment"]
      legal_basis_ref: "DPO-2026-03"     # a pointer to where the decision was made
      retention_days: 730
      region: eu
      transfer_ref: "TIA-2026-01"        # why a flow outside allowed_regions is acceptable
      assessment_ref: "DPIA-2026-02"     # for special categories, if the regime asks for it
      rights:                            # right -> register row id, or {not_applicable: ref}
        erasure: RR-CRM-ERASURE
        objection: {not_applicable: "DPO-2026-04"}
  vendors:
    - {vendor: example-llm, processor_agreement_ref: "DPA-2026-02"}
```

`ref` fields point at a human decision (memo, ticket). They are never read or judged. The section is strict: an unknown key, a duplicate key, a wrong type, an id that is not in the data map, or an unknown regime is an error (exit 2), not a finding. A file without `privacy:` loads and prints exactly as before.

## Where the data goes (`locations`)

Under each system, `locations` records the places the personal data lands inside it, so an audit can see more than "the system holds it". A location is one table, log stream, cache, backup or similar:

```yaml
      locations:
        - id: request-log             # a slug, unique inside the system
          kind: log                   # database | log | cache | file | queue | backup | search-index | analytics | email | other
          ref: "app log, event magic_link_request"   # where, in your own words (table.column, stream, bucket)
          fields: [email]             # which personal data lands there
          paths: [src/crm/auth.py]    # optional: code that writes it; must exist
          retention_days: 30          # required for log, cache, queue, backup, search-index, analytics; else the system's applies
          region: eu                  # optional; the system's applies when omitted
          erasure: {not_applicable: "DPO-2026-07"}   # a register row id, or a reason; required when the system's erasure right names a row
```

A register row can name the locations it covers with `data_locations: ["crm/accounts-table"]` (system id, a slash, location id), next to `data_systems`. An erasure row for a location must name it there, so the register shows which row handles erasure at which place. Data sent to an outside processor is not a location: it is the data-map flow to a vendor.

`rr privacy where [--format text|md|json] [--output FILE]` prints the record: per system, its locations (kind, where, fields, retention, region, erasure row) and its vendor flows. It reads declared facts only. A place missing from the declaration does not appear, and the code is not scanned for it; `rr privacy candidates` is the nearest check on that. Pair it with the `data-subject-rights` test pattern ([how-it-tests-data-subject-rights.md](how-it-tests-data-subject-rights.md)): a location's erasure row is the row that pattern proposes (`RR-ERASURE-<SYSTEM>`) once its probe covers that place.

## What is checked (exit 1 on a problem)

Every problem is one line naming the object and the rule, tagged `[regime: id]`. With several regimes the problems are the union; an identical problem is printed once with all regimes that raise it.

| Rule | Fails when |
|---|---|
| Label | a data-map system has no entry in `privacy.systems` |
| Unknown | `personal_data: unknown` (a gap is not a pass) |
| Contradiction | `personal_data: no` but purposes or special categories are set |
| Purposes, region | a `yes` system has none declared |
| `legal_basis` | a `yes` system has no `legal_basis_ref` (regime has the concept) |
| `retention_limit` | a `yes` system has no `retention_days` |
| `special_categories` | a category is not in the regime's list |
| `impact_assessment` | special categories are set, the regime requires an assessment for them, and there is no `assessment_ref` |
| `processor_agreement` | a flow from a `yes` system goes to a vendor with no `processor_agreement_ref` |
| `purpose_limitation` | the flow's `purpose` is not exactly one of the system's `purposes` |
| `cross_border_transfer` | the vendor's `terms.region` (or the system's `region`) is not in `allowed_regions` and the system has no `transfer_ref`; or there is no `allowed_regions` list at all |
| `rights` | for each right the regime lists, a `yes` system has no `rights[right]`; or the row is not in the register, does not name the system in `data_systems`, or has no covering test |
| `records_of_processing` | a `yes` system has no `locations` |
| Location retention (`retention_limit`) | a log, cache, queue, backup, search index or analytics location has no `retention_days` of its own; or a location's `retention_days` is longer than the system's |
| Location region (`cross_border_transfer`) | a location's own `region` is not in `allowed_regions` and the system has no `transfer_ref` |
| Location erasure (`rights`) | the system's `erasure` right names a row, and a location has no `erasure` entry; or its row is not in the register, does not name the system in `data_systems`, does not name `<system>/<location id>` in `data_locations`, or has no covering test |
| Location paths, row references | a location `paths` entry does not exist under the project root; a register row's `data_locations` entry names no declared location; or `personal_data: no` but locations are set |

A concept the regime profile does not contain is not applicable and its rule is skipped. Each failing rule is followed by a note listing the regime's clause refs it relates to, so a reviewer sees which clause a failure maps to. Notes never fail the check.

## What is not checked

* Whether any declaration is true, or the code and data match it. The Python egress scan covers one language only.
* Whether personal data was found everywhere: finding candidates is `rr privacy candidates`, a separate command. One link between them: `rr check data-map` runs the finder over the `paths` of every system you labelled `personal_data: no`, and a system with candidates there is a problem ("classify them, or change the label"). The finder reads names only, so a system with no candidates is not thereby shown to hold no personal data.
* Where `rr draft` sends code. The data map and these privacy labels do not restrict `rr draft`: it never reads them, and its scrubber does not remove dates of birth, medical record numbers, health ids, names or addresses. Do not run it on code that holds personal or health data: [Before you run it on regulated code](how-it-drafts.md#before-you-run-it-on-regulated-code).
* The concepts with no machine check are listed as `judgment, not machine-checked` notes: `consent_withdrawal`, `breach_notification` (the profile's deadline is shown for reference), `security_measures`. `records_of_processing` is checked only for presence: a `yes` system with no `locations` fails; whether the list of locations is complete is judgment.
* Adequacy of any reference, assessment, agreement or retention period.

## Worked example (run)

The data map below was run with `rr check data-map --as-of 2026-10-23` against a register with six rows (`RR-CRM-ACCESS` to `RR-CRM-RESTRICTION`), each naming `crm` in `data_systems` and each with a covering test; `RR-CRM-ERASURE` also names `crm/accounts-table` in `data_locations`. The source file `src/crm/models.py` exists. Passing declaration (the `privacy:` part):

```yaml
privacy:
  regimes: [gdpr]
  allowed_regions: [eu, eea]
  systems:
    - system: crm
      personal_data: "yes"
      subjects: [customers]
      purposes: ["order fulfilment", "summarise tickets"]
      legal_basis_ref: "DPO-2026-03"
      retention_days: 730
      region: eu
      rights:
        access: RR-CRM-ACCESS
        erasure: RR-CRM-ERASURE
        portability: RR-CRM-PORTABILITY
        rectification: RR-CRM-RECTIFICATION
        objection: RR-CRM-OBJECTION
        restriction: RR-CRM-RESTRICTION
      locations:
        - id: accounts-table
          kind: database
          ref: "accounts.email, accounts.name"
          fields: [email, name]
          paths: [src/crm/models.py]
          erasure: RR-CRM-ERASURE
        - id: request-log
          kind: log
          ref: "app log, event magic_link_request"
          fields: [email]
          retention_days: 30
          erasure: {not_applicable: "DPO-2026-07"}
        - id: nightly-backup
          kind: backup
          ref: "database snapshot, region eu"
          fields: [email, name]
          retention_days: 35
          erasure: {not_applicable: "DPO-2026-08"}
    - {system: site, personal_data: "no"}
  vendors:
    - {vendor: example-llm, processor_agreement_ref: "DPA-2026-02"}
```

with flow `crm -> example-llm` (purpose "summarise tickets") and the vendor's `terms.region: eu`. Output (shortened):

```
  privacy: regime(s) gdpr (unreviewed-draft); 1 system(s) hold personal data, 1 do not, 0 unknown; 0 problem(s). Evidence against declared rules, not a compliance determination.
  note: judgment, not machine-checked: gdpr consent_withdrawal (clause(s) Art. 7, Art. 7(3))
rr check data-map: PASS
```

`rr privacy where` on the same files prints the record of where the data goes:

```
crm (personal_data yes, region eu, retention 730 d)
  accounts-table: database, accounts.email, accounts.name
      fields email, name; retention 730 d (system's); region eu; erasure row RR-CRM-ERASURE
      written by src/crm/models.py
  request-log: log, app log, event magic_link_request
      fields email; retention 30 d; region eu; erasure not applicable (DPO-2026-07)
  nightly-backup: backup, database snapshot, region eu
      fields email, name; retention 35 d; region eu; erasure not applicable (DPO-2026-08)
  sent to vendor example-llm for 'summarise tickets'; region eu; agreement DPA-2026-02
```

Failing declaration: delete `legal_basis_ref`, `retention_days`, the `erasure` right and the log location's `retention_days`, delete the vendor's `processor_agreement_ref`, and set the vendor region to `us`. Output (shortened), exit 1:

```
  privacy: regime(s) gdpr (unreviewed-draft); 1 system(s) hold personal data, 1 do not, 0 unknown; 6 problem(s). ...
  FAIL: flow crm -> example-llm: carries personal data but vendor example-llm has no processor_agreement_ref [regime: gdpr]
  FAIL: flow crm -> example-llm: vendor region 'us' is not in allowed_regions (eu, eea) and crm has no transfer_ref [regime: gdpr]
  FAIL: system crm location request-log: a log keeps data on its own schedule but declares no retention_days [regime: gdpr]
  FAIL: system crm: personal data but no legal_basis_ref [regime: gdpr]
  FAIL: system crm: personal data but no retention_days [regime: gdpr]
  FAIL: system crm: right erasure: not declared (a register row id, or {not_applicable: <ref>}) [regime: gdpr]
rr check data-map: FAIL (6 problem(s))
```

## Regimes

`rr privacy regimes` lists the profiles; `rr privacy regimes show gdpr` prints the concepts, clause refs, parameters, status and non-claims. `--file PATH` adds a project profile to either command. Adding a law is adding one YAML profile file; no engine code changes.

## Technical notes

* Code: `src/riskrated/privacy/model.py` (parser, called from `datamap/model.py`), `regimes.py` (strict loader), `check.py` (rules over concepts and parameters, never a law's name), `where_cli.py` (`rr privacy where`), `regimes/gdpr.yaml`, `concepts.py` (the shared vocabulary, including the location kinds). `rr check data-map` calls `check_privacy` from `datamap/check.py`.
* The GDPR profile: article numbers and titles were checked against the public text at gdpr-info.eu on 2026-11-30; paragraph-level numbers and every concept-to-check mapping are `[UNVERIFIED]` until reviewed. The profile's `standard_pack: gdpr` names the shipped `gdpr` standards pack (`rr standard show gdpr`); that pack is an unreviewed draft too.
* `allowed_regions` is the project's own list. riskrated holds no list of adequate countries.
* A system's own `region` is also compared with `allowed_regions` (this is a design choice of this check, not a statement of what the law requires [UNVERIFIED]).
* Exit codes: 0 pass, 1 problems, 2 input or configuration error; `[mode] stage = "report-only"` reports and exits 0 as for the other gates.
