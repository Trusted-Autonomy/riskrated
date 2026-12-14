# How RiskRated tests data-subject rights and privacy controls

Two pattern packs write pytest files that check, on made-up people, that your service does what its own privacy rules say: erase a person from every system, export only that person's data, correct a value everywhere, stop processing when asked, honour a withdrawal of consent, keep to a retention period, and keep personal data out of logs.

```bash
rr pattern show data-subject-rights --example > rights.yaml     # edit it
rr pattern apply data-subject-rights --spec rights.yaml --out server/tests/privacy
rr pattern show privacy-controls --example > controls.yaml      # edit it
rr pattern apply privacy-controls --spec controls.yaml --out server/tests/privacy
```

- **Reads:** a spec YAML you write (your systems, fields, entry points, purposes, retention periods).
- **Writes:** per pack, a generated test file, a fixture stub you wire, and PROPOSED register rows.
- **Does not prove** that you comply with any privacy law, or that the rights are honoured. A passing run shows only that the checks you listed pass for the made-up people the tests create. A clean result never means "compliant".

Status: both packs are `unreviewed-draft`. No practitioner has reviewed what they assert. Statements about article content are from memory and marked `UNVERIFIED`. The tests name rights by slug (access, erasure, portability, rectification, objection, restriction, opt-out) and never name a law, so another regime reuses them unchanged: a regime profile lists which rights apply, and these packs scaffold the ones it names.

Technical detail below. General pack mechanics (wiring, `--check`, header hashes) are in [how-it-generates-patterns.md](how-it-generates-patterns.md).

## 1. The row id scheme (how a data map points at a test)

Every proposed register row has a stable id, upper-cased, so a data map can name it before the row is reviewed:

| Pack | Id | One row per |
|---|---|---|
| data-subject-rights | `RR-<RIGHT>-<SYSTEM>`, e.g. `RR-ERASURE-CRM`, `RR-OPT-OUT-MAILING` | listed right and listed system |
| privacy-controls | `RR-CONSENT-WITHDRAWAL-<SYSTEM>`, `RR-PURPOSE-LIMITATION-<SYSTEM>`, `RR-LOG-HYGIENE-<SYSTEM>` | listed system (when the section is present) |
| privacy-controls | `RR-RETENTION-<SYSTEM>` | retention entry |

`<RIGHT>` and `<SYSTEM>` are the slug and the data-map system id, upper-cased (`opt-out` becomes `OPT-OUT`). A data map entry then reads:

```yaml
privacy:
  systems:
    - system: crm
      rights:
        erasure: RR-ERASURE-CRM
        access: RR-ACCESS-CRM
```

Rows carry `domain: COMP` (change with `register_domain`), `data_systems` set to the systems in the spec, `likelihood`, `impact` and `score` left `null` for a person to rate, `status: proposed`, and `covering_tests` as `pytest:<out>/<file>::<test>` citations. riskrated never edits the register. Copy a row over, rate it, and cite a test only after the fixtures are wired and the test passes.

## 2. The `data-subject-rights` pack

The spec lists `fields` (what a subject holds), `systems` (each with a `probe` fixture that reads what that system holds for a subject), and `rights` (each with an `entry_point` fixture). Protocol, all wired in the generated `conftest.py`:

- `subject_factory`: `make(values) -> subject_id`. Creates a fresh subject that holds exactly those values in every system that holds the field.
- one probe per system: `read(subject_id)`, returning what that system holds (a dict, rows, or `None`/empty).
- erasure `erase(subject_id)`; access and portability `export(subject_id) -> str | bytes`; rectification `correct(subject_id, field, new_value)`; restriction, objection, opt-out `act(subject_id)`.
- `processing_probe`: `probe(subject_id, right) -> bool`, true while the subject is still processed.

Every test makes two subjects, A and a control B, with unique values (example.com addresses, 555 phone numbers, random tokens, none a substring of another), calls the entry point for A only, and checks a control first (the data really is there before the request), so a probe wired to the wrong place fails loudly.

| Test | Asserts |
|---|---|
| `test_erasure_removes_subject_from_every_system` | after erase, no value of A in the system; a `delete` system returns nothing, an `anonymise` system may keep a row without A's values |
| `test_erasure_leaves_other_subject_untouched` | B still holds all its values |
| `test_erasure_is_idempotent` | a second erase of A raises nothing and brings nothing back |
| `test_export_is_machine_readable` | the export parses as JSON, or as CSV with a header and a data row |
| `test_export_contains_every_held_field` | every field value listed for A is in the export |
| `test_export_contains_none_of_the_other_subjects_values` | none of B's values is in A's export |
| `test_rectification_shows_the_new_value_and_no_stale_copy` | each system that holds the field shows the new value and not the old one |
| `test_rectification_leaves_the_other_subject_untouched` | B keeps its own value |
| `test_processing_stops_for_the_subject_only` | after the request, A is not processed and B still is |

## 3. The `privacy-controls` pack

Each section is optional.

- `purposes`: `guard(subject_id, purpose) -> truthy if allowed`, `grant(subject_id, purpose)`, `withdraw(subject_id, purpose)`, a list of `withdrawal_purposes` and a list of `limitation_pairs` (`granted`, `refused`).
  - `test_withdrawal_stops_that_purpose_for_that_subject`: after A withdraws P, the guard refuses P for A.
  - `test_withdrawal_leaves_other_subjects_and_purposes_alone`: B still gets P and A still gets every other purpose A was granted.
  - `test_guard_refuses_a_purpose_the_subject_was_not_given`: for each pair, a subject granted one purpose is refused the other.
- `retention` (per system, with `retention_days`, `job`, `create_record`, `record_exists`, plus a `clock` fixture `set_now(moment)` that sets the time the service and job see). The clock is fixed at a known moment. A record `retention_days + 1` days old must be removed (`test_retention_job_removes_records_older_than_the_limit`); a record `retention_days - 1` days old (limit minus one day) and a fresh one must be kept (`test_retention_job_keeps_records_inside_the_limit`). The boundary day itself is not tested because systems differ on it.
- `log_operations` (each an `operation` fixture `run(subject_id)`): `test_operation_logs_no_personal_data` runs the operation for a synthetic subject under log capture (all levels) and capture of standard output and error, and fails if any of the subject's values appear. For an e-mail it also looks for the part before the `@`; for a phone number, the digits alone.
- **Breach clock: a judgment note, no test.** Whether an incident is notifiable, who decides, who notifies whom and by when cannot be shown by a unit test. The proposals file carries a `judgment_notes` entry `breach-clock` so a person records it. A regime profile may state the deadline (`breach_notification: {hours: N}`); any deadline quoted from memory is `UNVERIFIED`.

## 4. What passing does NOT prove

- That every system, copy, backup, replica, cache, search index, vendor or file export holding personal data is listed. A system missing from the spec is not tested.
- That erasure meets a time limit, an exemption was applied correctly, or the requester was identified.
- That the export is complete beyond the fields you list, or is delivered safely.
- That every processing path calls the guard or the processing probe. The tests trust the fixtures you wired, and riskrated cannot see whether they are honest.
- That consent or a legal basis is valid, or that the retention period is lawful or proportionate; that the retention job is scheduled in production; that backups follow it.
- Anything about logs the capture cannot see: loggers that do not propagate, log files of other processes, third-party sinks, traces, metrics, error trackers. An operation that logs nothing passes.
- That a value transformed by a pipeline (hashed, split, encoded) would still appear as the synthetic text.
- That the generated assertions match your contract, or that the packs are correct beyond what riskrated's own tests check.

An unwired stub makes every test fail with `NotImplementedError` (fixtures are looked up by the names in the spec while the test runs) and carry the `riskrated_scaffold` marker. riskrated's own suite (`tests/patterns/test_privacy_packs.py`) runs the generated files against small in-memory apps: correct ones pass; apps that skip a system on erase, erase everyone, are not idempotent, resurrect data, leak B in an export, omit a field, keep a stale copy, ignore a request, ignore a withdrawal, keep data past retention, remove data early, or log a value each fail exactly the test that covers the flaw.

## 5. Notes for maintainers

- Uses the `|upper` template format (added to the engine for the row ids). Nothing else in the engine changed.
- Adding a right the regime names but no pattern covers is a pack change; adding a regime that uses the existing rights is not.
