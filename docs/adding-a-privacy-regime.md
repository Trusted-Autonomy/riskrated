# Adding a privacy regime

**Short answer.** One new YAML file. No check code changes. Put it in your project, list it under `privacy.regime_files`, name its id under `privacy.regimes`, and run `rr check data-map`. To ship it with riskrated, add it as `src/riskrated/privacy/regimes/<id>.yaml` (the file name must equal the `id`); the wheel includes everything under `src/riskrated`.

This page describes the file format. It does not give the content of any law other than the shipped GDPR draft. Whoever writes a profile reads the primary text, paraphrases it in their own words (the loader rejects paraphrases over 300 characters) and marks anything not verified as `[UNVERIFIED]`. riskrated makes no claim that a profile is correct.

## The file

```yaml
schema: rr-privacy-regime
schema_version: 1
id: example-law                  # lowercase slug
title: A made-up law
jurisdiction: Nowhere
status: unreviewed-draft         # leave it so until a practitioner has reviewed it
standard_pack: example-law       # optional id of a standards pack
non_claims:
  - Unreviewed draft; not legal advice.
concepts:
  legal_basis: {refs: ["S. 4"], paraphrase: "A basis for processing is recorded."}
  rights:
    refs: ["S. 9"]
    paraphrase: "People can ask to see their data or to stop its sale."
    rights: [access, opt-out]
```

Strict: unknown keys, duplicate keys, anchors, an unknown concept, a missing `refs`, a wrong type are all errors (exit 2). A concept you leave out is not applicable under this law and its checks are skipped.

## Concepts and what each one switches on

| Concept | Parameters | Machine check it enables |
|---|---|---|
| `legal_basis` | none | `legal_basis_ref` on every `yes` system |
| `purpose_limitation` | none | a flow's purpose is one of the system's purposes |
| `retention_limit` | none | `retention_days` on every `yes` system |
| `processor_agreement` | none | `processor_agreement_ref` on every vendor receiving a personal-data flow |
| `cross_border_transfer` | none | vendor and system region inside `allowed_regions`, or `transfer_ref` |
| `impact_assessment` | `required_for: [special_categories]` | `assessment_ref` when special categories are set |
| `special_categories` | `categories: [slug, ...]` | each category a system sets is in the list |
| `rights` | `rights: [slug, ...]` (known test patterns: access, erasure, portability, rectification, objection, restriction, opt-out) | each right needs a register row with tests, or `not_applicable` |
| `consent_withdrawal`, `security_measures` | none | none: listed as judgment notes |
| `records_of_processing` | none | a personal-data system must record `locations` (where the data is stored or written); per-location retention, region and erasure rules follow `retention_limit`, `cross_border_transfer` and `rights`; completeness stays judgment |
| `breach_notification` | `hours: N` | none: the deadline is shown in a judgment note |

`refs` are clause ids, shown next to a failing rule so a reviewer sees which clause a failure maps to. A right slug riskrated has no test pattern for is allowed; a note says its row and tests are written by hand.

## Testing a new profile

1. `rr privacy regimes show <id> --file path/to/profile.yaml` loads and prints it; a schema error is reported with the profile's name and exits 2.
2. Write a data map with a deliberate gap for each concept you enabled and one for each you left out, and run `rr check data-map`. The enabled ones must fail and name the clause; the omitted ones must stay silent.
3. The same pattern is in `tests/privacy/test_regimes.py::test_a_made_up_regime_changes_the_rules_without_changing_the_code`: one data map, two profiles, different verdicts, identical code.
4. If the law has a standards pack, set `standard_pack`. The pack itself follows [adding-a-standard.md](adding-a-standard.md).

Before a profile leaves `unreviewed-draft`, a practitioner reviews every concept mapping; recording that review is a human step riskrated does not perform.
