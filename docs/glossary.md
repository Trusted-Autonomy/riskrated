# Glossary

Words used across the riskrated docs. Plain definitions; the guides give the detail.

## decision

A place in code where several conditions are joined with `and`/`or`. Example: `if age >= 18 and has_id:` is one decision with two conditions. `rr scan` finds every one.

## condition

One true/false part of a decision. In `age >= 18 and has_id`, the conditions are `age >= 18` and `has_id`.

## vector

One combination of true/false values for a decision's conditions. Example: for `A and B`, the vector `A=T B=F` gives the decision the value false. Your tests must show enough vectors that each condition is seen to change the outcome on its own.

## MC/DC

Modified condition/decision coverage. For every condition there must be a pair of test cases that differ only in that condition and give different outcomes for the decision. riskrated lists the vectors a test set needs for this, and a traced run records which ones your tests showed.

## lock

The file `riskrated.decisions.lock.json`. It records the decisions found in your code and who reviewed them, so a later `rr scan --check` can tell you a decision was added or changed.

## register

Your list of risks, in a YAML file (the `[register]` table in `riskrated.toml`). Each row names a risk, a score and the tests that back it. riskrated re-checks the register against your tests on every change.

## layer

A named group of tests that counts as one kind of evidence, such as unit tests (`kind = "pytest"`) or a list of end-to-end scenarios (`kind = "manifest"`). A register row cites tests by a layer's prefix, for example `pytest:`.

## run record

The file `.riskrated/run-record.json`, written by `rr run`. It stores which layers ran, their results (with the names of the failed tests when the runner's output allows it), the commit and the tool version. The checks read it. Keep `.riskrated/` out of git.

## ratchet

A saved list of findings you accept today. A ratchet gate fails only on a finding that is not on the list, so existing gaps do not block you while new ones do. Start one with `rr ratchet init`.

## provisional row

A register row proposed by a model (`rr draft`). It has no score and no gate counts it until a person promotes it. `--provisional` is a deliberate per-run trial that counts drafted rows and marks the output NOT a verdict.

## TypedAsk

TypedAsk: a small local service that answers one closed question with a typed answer and a confidence; riskrated does not ship one. The optional `rr draft --domain-check` asks one on your own machine (loopback only). See [domains.md](domains.md).

## groom

`rr draft groom`: advisory triage of model-drafted risks. Plain code collects evidence (the cited code, who calls it, nearby documentation, near-duplicates). A local TypedAsk server answers closed questions from a bank. A fixed rule turns the answers into `keep`, `needs-human` or a named demotion such as `likely-by-design`. It never edits a register or deletes a draft, and no gate reads it. See [groom.md](groom.md).

## question bank

A YAML file of closed questions for `rr draft groom`, each with its answer type, the evidence it is shown, the risk categories it applies to and the signal each answer means. The shipped bank is `src/riskrated/draft/groom_bank.yaml`; `--bank FILE` replaces it. See [groom.md](groom.md).
