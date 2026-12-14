# Validation: `rr plan recommend --standard nist-ssdf`

Two real runs of the recommend, edit, check, apply loop. Run 2 is saved next to this file; Run 1 was made
on a non-public code base and only its summary is kept. The pack is an `unreviewed-draft`: all 50
mappings are UNVERIFIED, so none of this is a statement about the projects' security practice.

Pack: nist-ssdf 0.1.0, sha256 `4421fcd580c6991fbcbd5f0cffc590b8f7f4320e39554f1cabf0f83fdf32f1ab`.
Clauses: 42 = **7 compiled, 30 judgment, 5 out_of_scope, 0 undisposed**. 50 of 50 mappings
UNVERIFIED. 5 out_of_scope approvers PENDING (PO.1.3, PO.2.1, PO.2.2, PO.2.3, PO.5.2).

## Source check

`nist-ssdf-source-check/`: `extract_passages.py` pulls the 42 task statements from the NIST PDF
text; `rr check standard nist-ssdf --passages` then checks every id and statement fingerprint
against the pack's ledger (42 of 42; transcript in `check-transcript.txt`). The extracted text is
not committed. The PDF was matched by an AI agent, not a practitioner.

## Run 1: a non-public backend service code base (summary only)

The saved inputs, plans, apply outputs and report for this run were derived from a non-public code base and
are not in this repository [raw record withheld: derived from a non-public codebase]. Only the figures below are kept. Scoring model: legacy likelihood x impact
(that project stays on it). The run used a dynamic `rr map` result, a decisions root and the same commands
as Run 2 below.

* Clause states: gap 6, input-missing 1, needs-human-judgment 30, out-of-scope 5. Actions: P1 38,
  P2 6, P3 1, P4 1. 2595 lines. Two runs were byte-identical (`cmp`).
* **Hand edit** of the plan: one action rejected with a reason (31 suspect citations, "being reviewed by
  the row owners in a separate pass") and one constraint added (`exclude_rows`, one row).
* `rr plan check`: PASS, 1 rejected action.
* `rr plan apply` of the unedited plan: 6 scaffold stubs, **140** proposals, 0 skipped.
  Of the edited plan: 6 scaffold stubs, **108** proposals, **8 skipped**. The edit changed what was
  generated; it did not change the scaffold count because the excluded row had no scaffold target.
* The report contained the plan baseline hash and never the word "compliant".

## Run 2: riskrated itself (dogfood)

`standards-plan-nist-ssdf-riskrated-dogfood/`. riskrated has no register of its own yet, so this
run uses a **validation-only** register (`risk_register.yaml`, five hand-written rows over real
modules, illustrative scores) and config (`riskrated.dogfood.toml`) with `--root .`. The map is
**static** (no `--dynamic`), run with `rr map ... --source-root src`; no decisions lock was
supplied, so the plan notes that the map's decision ids do not match the scan's and decision-test
links are unused. `--decisions-root src`: 676 decisions scanned, 0 parse failures.

* Clause states: evidence-found 1, gap 5, input-missing 1, needs-human-judgment 30, out-of-scope 5.
  Actions: P1 34, P2 4. Two runs byte-identical.
* Findings worth reading: `PLAN-02` has a cited test but zero discovered tests, because a static
  map cannot follow a call made through the CLI dispatch; `SCAF-01` has no cited test but
  `promote_tests` found tests that reach it.
* **Hand edit:** rejected `PW.8.2:fix_citations:P2:47c343` with a reason (verified by hand) and
  set `exclude_rows: [PLAN-02]`.
* `rr plan check`: PASS. `rr plan apply`: unedited gave 1 scaffold stub (`PLAN-02`) and 16
  proposals; edited gave **0 scaffold stubs, 15 proposals, 2 skipped**. The edit visibly removed the
  stub and one proposal.

## Re-check after the review fixes

`rr plan check` now re-derives the evidence from the project (`--config`, `--map`,
`--decisions-root`). Re-running it on the saved, hand-edited plans:

* Non-public backend service code base (immutable checkout; record withheld): PASS with no stale warning,
  so the saved plan equalled a fresh recommendation apart from the hand edits.
* riskrated dogfood: PASS with a stale warning ("the decision scan ... changed"), because riskrated
  itself has changed since that run; this is the expected, non-fatal outcome for a moving project
  (`--strict` and `apply` would refuse it until the plan is regenerated).

The committed `apply-*` outputs and reports of Run 2 (and the withheld ones of Run 1) were produced before the review fixes. They
lack the `pack_status` / UNVERIFIED notices that `proposals` and the manifest now carry, and were
not regenerated.

## What this validation does not show

* That any mapping is *right*. A practitioner has not reviewed one.
* That the plans are useful to an auditor; no auditor has used them.
* Anything about the projects' actual secure-development practice; the 30 judgment clauses are
  unanswered by design.
* The `rr check trace` gate: dead and suspect citations come from the saved/static map.
