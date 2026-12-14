# What GDPR and PII support needs (first version built; reasoning kept here)

Short answer: about half of it is already here under other names. What is missing is a way to say "this data is personal data" and checks that follow that label. riskrated would give evidence against checks you state. It would not say you comply with GDPR. Compliance is an organisation's duty, and a lawyer or data protection officer decides it. The ordered plan, with the test setup and exit tests per step, is [../plans/12-gdpr-and-privacy-testing.md](../plans/12-gdpr-and-privacy-testing.md).

The statements about GDPR articles below are from memory and **[UNVERIFIED]**. The regulation is public law, so, unlike ISO 26262 ([iso-26262-support.md](iso-26262-support.md)), paraphrasing it needs no licence. A data protection officer or counsel must still check any mapping.

## What exists today

| Piece | What it does now |
|---|---|
| `rr check data-map` ([../data-map.md](../data-map.md)) | You declare data classes, systems, vendors and flows. It checks the declaration is consistent and that Python code does not call an undeclared AI vendor. Classes are yours (`public` to `restricted`); no class names ship. |
| `COMP` risk domain | Legal, consent, privacy and regulatory risks are filed under it. `rr draft` can propose such rows. |
| Compound decisions | Consent, purpose and role checks are `and`/`or` decisions. `rr scan` and `rr trace` can require tests that show each condition matters (MC/DC). |
| Register rows and `data_systems:` | A row can name the systems it concerns. |
| Standard pack loop | `rr plan` and `rr report --standard` work for `nist-ssdf` and `owasp-api-top10`. A `gdpr` pack would use the same loop. |

## What would be built

| # | Work | What it means |
|---|---|---|
| 1 | **Personal-data labels in the data map** | Add to each system: holds personal data (yes or no), special categories, purposes, lawful-basis reference, retention period, storage region, and a data protection impact assessment reference. Add to each vendor a processor agreement reference; vendor `terms` already hold `region` and `retention_days`. These are declarations by people, like the existing `ref` fields. The tool checks them for consistency; it does not decide them. |
| 2 | **Flow checks on those labels** | A flow of personal data fails when the vendor has no processor-agreement reference, when the vendor region is not allowed for that system, or when a retention period is missing. Same shape as the existing class-versus-`max_class` rule. |
| 3 | **A PII candidate finder** | A deterministic scan that lists code that looks like personal data (fields named email, name, address, phone, national id, birth date; columns in migrations and schemas) and logging calls near them. It lists candidates for a person to classify. It cannot know what a field holds. Python only today for the egress scan; other languages need their analyzers. |
| 4 | **A `gdpr` standard pack** | Clause ids and paraphrases for the principles, lawful basis, consent, data subject rights (access, erasure, portability), records of processing, security, breach notification and impact assessment, mapped to checks that exist. Judgment clauses stay human. |
| 5 | **Test patterns for data-subject rights** | Like the `cross-tenant-object-auth` pack: scaffolds for "erasure removes the subject from every declared system", "export returns only the subject's data", "consent withdrawn stops processing", "retention job deletes after the period". A scaffold never satisfies a gate until a person reviews and retags it. |
| 6 | **Risk scoring for harm to people** | The impact classes today are about business loss. GDPR risk is risk to the rights of individuals. Needs an outcome class and a scoring ladder agreed with the data protection officer. |
| 7 | **Drafting support** | Add outcomes for personal-data harm to the catalogue so `rr draft` proposes privacy rows. `data-exposure` is a SEC or COMP tie today and has no domain hint ([../domains.md](../domains.md)). |

## What only people can supply

A data protection officer or counsel to classify data, set lawful bases and retention, judge vendors and sign off any mapping. Records of processing and impact assessments are documents the organisation writes; the tool can check that they are referenced and current, not that they are right.

## What to do first

[INFERENCE] Items 1 and 2 first, because they reuse the data-map code and give an immediate result: a personal-data flow without an agreement reference fails. Then 3 (candidates), 5 (one erasure pattern), then 4, 6 and 7. No sizes were measured.

## Not run

Update 2026-12-01: the first version of this is built for evaluation use (see [../privacy.md](../privacy.md) and section 9 of the plan). The requirements text above is the original reasoning and was not rewritten; where it differs from the built behaviour, the built docs are right. The article mappings are still **[UNVERIFIED]**, and the harm-to-people scoring is not built.
