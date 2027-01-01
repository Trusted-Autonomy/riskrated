# Review checklist: what a person has to check before RiskRated goes public

Everything in this repository so far was written and checked by AI agents and the owner's direction;
no independent human practitioner has reviewed it. The status line says so. This page lists what a
person has to do, in order, with a "done when" for each. Tick as you go. Times are guesses
**[UNVERIFIED]**.

## A. Owner actions (about half a day)

| # | Task | Done when |
|---|---|---|
| A1 | Walk the quickstart on a repository you know: [start-here.md](start-here.md), then `rr scan`, `rr plan check`, `rr report`. Write down every place you got stuck. | You finished it, and the stuck points are filed as issues. (45 min) |
| A2 | Read the [what-is-riskrated.md](what-is-riskrated.md) status block and the "does not claim" lists. Do they say only what is true? | You agree or have edited them. (20 min) |
| A3 | **Decided: DCO** (done 2026-12-18, [PLAN.md](../PLAN.md) v0.0.0.12). Confirm the contribution rule: DCO ([CONTRIBUTING.md](../CONTRIBUTING.md)). If you ever want a closed or dual-licensed edition that includes outside code, switch to a CLA **before** the first outside pull request is merged. | Decision recorded in PLAN.md phase v0.0.0.12. (10 min) |
| A4 | **Done 2026-12-19** (state read back in [repository-settings.md](repository-settings.md)). Repository settings (GitHub): enable "private vulnerability reporting" (SECURITY.md promises it); make the `dco` workflow a required status check on `main`; require pull-request review; enable secret scanning and push protection; set description and topics. Optional: install the DCO GitHub App as well. | Settings screen matches. (15 min) |
| A5 | Counsel: read [NOTICE](../NOTICE) and the standards-pack paraphrase statements; confirm you own what you are releasing (employer or contract claims); the third-party licences of the tree-sitter grammars and other dependencies (the list is generated in [third-party-licences.md](third-party-licences.md) by `scripts/third_party_licences.py`: it needs a human read, and Linux and Windows were not run; no GPL or unknown declaration on macOS); and the copyright-in-AI-written-code statement in [NOTICE](../NOTICE) (drafted by the maintainers, not reviewed by counsel). There is no counsel yet; until there is, the owner keeps a private list of legal concerns to settle one by one, and this item stays open. | Written OK from counsel, or changes made. |
| A6 | **Done 2026-12-28** ([PLAN.md](../PLAN.md) v0.0.0.5). All development happens in this repository, on branches or git worktrees, and every change to `main` is a pull request with the required checks (`signoff`, `test`, `public-only`) and the maintainer's approval (ruleset `main`, bypass *pull request only*). `public-only` (`scripts/check_public_only.py`) fails on a link to a non-public organisation repository, a home-directory path, or a match of a private pattern list held as a repository secret. A decisions lock records which analyzer version wrote it, so re-record locks after a change of version. | Nothing is developed or released from anywhere but this repository. |
| A7 | **Done 2026-12-19/20**: public, `riskrated` and `riskrated-owasp` 0.1.0a1 are on PyPI. Go public and publish, in the order in [RELEASING.md](../RELEASING.md) (flip, repository settings, PyPI publishers and environments, tag, then merge the install-text branch). | `pip install --pre riskrated` works in a fresh venv. |
| A8 | **Evidence on working code (owner).** Run riskrated end to end on one real project that has working tests and a real register, and read the evidence yourself: `rr scan`, `rr run`, `rr check all`, a traced run (`rr trace run` then `rr trace check`), and a read of at least ten reported decisions against the source (right condition, right line, right vectors). Write down every wrong or surprising line. The 2026-12-19 trial on four real projects (decisions read: 9 or 10 of 10 right on three, 8 of 10 on one) is a start, not this: those runs used trial registers, and the traced run finished on only one project. | A short written note (project, commands, exit codes, decisions read, what was wrong) kept with the evidence, and wrong lines filed as issues. |

The repository went public with the status line "Reviewed by AI only" (the owner's decision for an alpha, 2026-12-19). Section B is what removes that line.

## B. Practitioner review (a person who builds or audits assurance for a living; 1 to 2 days)

Give this person the repository and these questions. Each finding goes in an issue; "I could not tell"
is a valid answer and a finding.

| # | Read | Question |
|---|---|---|
| B1 | [how-it-checks-coverage.md](how-it-checks-coverage.md), `rr check coverage` | Does "covered (cited, not executed)" mislead anyone? Is `--require-executed` the right default for a gate? |
| B2 | [ci/](ci/) and `src/riskrated/pipeline/` (`rr ci pr`, base-versus-head config) | Can a pull request still loosen its own gate? Try: change `riskrated.toml`, the workflow file, the register path, the base ref. |
| B3 | [how-it-scans.md](how-it-scans.md), [how-it-traces.md](how-it-traces.md) | Is the structural-coverage claim (condition vectors, independence pairs) stated the way your standard would state it? |
| B4 | [scoring-and-baseline.md](scoring-and-baseline.md), [domains.md](domains.md) | Are the likelihood and impact scales and the domain table sensible? |
| B5 | [how-it-drafts.md](how-it-drafts.md), [groom.md](groom.md) | Is "provisional, no gate counts it" honest in every command that reads a register? Does groom ever lose a real risk? |
| B6 | Each pack in `src/riskrated/standards/packs/` (NIST SSDF, SOC 2 TSC, GDPR) and in `packages/riskrated-owasp/` (OWASP ASVS 5.0.0 and API Top 10; check its CC BY-SA attribution too) and [adding-a-standard.md](adding-a-standard.md) | Does each clause mapping say something true? Paraphrases only, no copied text, no invented ids. A practitioner of that standard must sign off per pack. Until a practitioner is found, the owner can self-review with [standards-review-plain-english.md](standards-review-plain-english.md) (what a clause, a mapping and a monitor are, how to judge each, with worked examples) and the clause-by-clause table in [standards-review-appendix.md](standards-review-appendix.md). That is a self-review aid: it does not replace the practitioner sign-off in section D. |
| B7 | [how-it-finds-personal-data.md](how-it-finds-personal-data.md), `rr scan` scrubber (`src/riskrated/privacy/`) | A privacy officer: the scrubber redacts labelled DOB, MRN and health-id values only. Names, addresses, diagnoses and unlabelled ids still go to a model. Is that acceptable as documented? |
| B8 | [languages.md](languages.md) | Pick one language you know. Are the listed limits complete? The corpora are labelled by their author; label ten new cases yourself and compare. The Java corpus and 57 of 58 Kotlin files compile (JDK 21, `kotlinc` 2.1.21): compile them on your own toolchain too. Go has no tracer; the Java and Kotlin tracers were run on small invented projects only. |
| B9 | [folders.md](folders.md) | Does the skip table (`target`, `build`, `dist`, `vendor` skipped only with a build file beside them) lose a real source folder in a repository you know? Run `rr scan` and read the "skipped by default" line. |
| B10 | [groom.md](groom.md), "Latent" rule | The rule "a public function nobody calls is `needs-human`, not dead" is **not re-measured** on real drafts. Re-run `rr draft groom eval` on a labelled set if you have one. |

## C. A newcomer test (1 hour)

A developer who has never seen the project, on a clean machine: clone, `uv sync --extra dev`, run the
README commands. Record the time to the first report and every confusing sentence.

## D. After the review

Remove "Reviewed by AI only" from the status line only when all of these hold: B1 to B7 each have a named human reviewer and their findings are closed or filed; A8 is done and its note is filed; the owner has recorded the decisions on the open design questions in [PLAN.md](../PLAN.md); and the Linux and Windows `[UNVERIFIED]` marks are either checked or stated as the supported-platform limit. Say who reviewed what and when in the README. The change is one status line plus the README sentence; do it in the same pull request that records the reviewers.
