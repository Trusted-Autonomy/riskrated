# Case study: a backend service adopts riskrated, then puts it in CI

**Plain version.** A team ran a Python and PostgreSQL web service that handles money-adjacent
logic: who may do what, how much, and what is recorded. Its quality gates were scripts the team
had written inside the service repository. They moved those gates to `rr`, checked that the old
and new gates agreed, and then added `rr ci`, which runs the same checks on every pull request and
as a publish gate for the whole repository. The first full run found five real gaps in the
evidence the team had claimed, one genuine test failure caused by the new CI job itself, and no
dead citations.

This is one team, one service, one machine for the local runs. It says what happened. It does not
say the service is secure or compliant, and riskrated makes no such claim about anything.

Everything about the service is described generically. Names, paths and identifiers are removed on
purpose.

## Where the team started

| Fact | Value | Status |
|---|---|---|
| Register rows (risks) | 90, in 8 domains (money 33, security 33, availability 8, operations 7, process 3, audit 2, legal 2, environment 1) | VERIFIED by counting the register file on the day |
| Row status written by the team | 67 covered, 21 partial, 1 open | VERIFIED, same count |
| Tests | 3,345 collected by pytest; 3,344 passed, 1 failed, 4 skipped on the first run | VERIFIED, one run, about 6.5 minutes against a local PostgreSQL |
| Two evidence layers per row | `pytest:` (unit and integration) and `functional:` (scenarios run against a running stack) | from the team's `riskrated.toml` |
| Gate rule | a row scored 12 or more needs both layers to count as covered | from the team's config |

The gates were small Python programs kept in the service repository: a coverage check, a citation
check, a register renderer and two report generators.

## What the team did, in order

1. **Replaced the gate scripts with `rr`.** The register stayed in its existing format. Report
   wording stayed byte-identical through templates the team owns.
2. **Proved the old and new gates agreed** with a parity harness that ran both on the same
   commit. Result copied from the team's records: 10 of 10 comparisons identical, 0 mismatches
   against an independent oracle. Re-run once for the records. `[UNVERIFIED]` here, because this
   page was written from those records, not from a new parity run.
3. **Ran the heavier checks once as trials.** Decision scan (how many branching conditions
   exist), condition tracing against the service's own tests, test-to-row mapping, a standards
   plan against two public lists. All `[UNVERIFIED]` as current evidence: the records predate
   later tool fixes, a second rater in one of them was synthetic, and the standards packs are
   unreviewed drafts.
4. **Added `rr ci`** to the pull request workflow and to pushes to the release branch.

## What `rr ci` did on the real service

Two modes, one configuration table in `riskrated.toml`:

* `rr ci pr` runs on a pull request. It reports every finding and marks which ones the change
  touches. It fails only on findings the change touches, or on any it cannot place.
* `rr ci gate` runs on a push to the release branch. It fails on every finding in the whole
  repository that the team has not formally accepted.

Neither mode uses a model. The same input gives the same result.

### First full run (VERIFIED, local, one machine)

| Observation | Detail |
|---|---|
| Gate result | FAIL, exit 1 |
| Coverage findings | 5 rows. Four were already marked as fixed by the team. Two of those carry a written reason for having no `functional:` scenario (for example: the failure cannot be forced without a broken mail backend the test stack does not have); the other two were not read for this. The fifth concerns a defect in a third-party tool, so no code in the repository can fix it and it can never have a test in the repository |
| Run record, first run | the gate refused the run, because the `verification` layer had one failed test |
| Dead citations | none |
| Why the test failed | a repository test requires every CI job to declare a timeout. The new job had none. The gate found a defect in the change that added the gate |
| Pull request mode, after the timeout fix | the full `rr ci pr` run (suite included, about 7 minutes) exited 1 with 1 blocking finding (the register row the diff touched) and 4 older gaps listed as "existing, not touched" without blocking. The run record was accepted |

### What each finding means

* **The five coverage gaps are decisions, not bugs.** The team had written down why each row has
  only one evidence layer. `rr` has one honest way to carry that: the ratchet, where a named person
  accepts a finding for a stated reason and the gate then lets it pass while still listing it. The
  alternative is to build the missing scenario. Neither is done yet, and the tool does not choose.
* **A row about something outside the repository** cannot meet a per-repository coverage rule. This
  is a design gap worth deciding on in any adoption: either exclude such rows by policy or accept
  them once, by name.
* **The failed test** shows why the run record is bound to a passing test layer. The coverage
  check alone would have said nothing about it.

## What worked

* Fail-closed behaviour surfaced real problems on day one instead of a green badge.
* Pull request mode gave reviewers a short list: what this change touched, and what was already
  there.
* One configuration table made the same gate usable with different failure rules for pull
  requests and for publishing.

## What did not, or is not proven

* The workflow that runs `rr ci` in GitHub Actions has **not been run** (`[UNVERIFIED]`). The
  organisation's hosted runners were billing-blocked, so the local run above is the evidence.
  The step that installs `rr` also needs a read token for the private repository, which was not
  set.
* The decision-drift check needs a committed lockfile and the analyzer cannot yet analyze every
  construct, so it stays off.
* The ratings in the trials were mechanical or synthetic. Nothing here shows rater agreement.
* A gate that is red on day one cannot be a required check. The team has to fix or accept the five
  findings first; the tool reports them but does not close them.

## Lessons for a team adopting `rr ci`

1. Run the gate once with no enforcement and read every finding before deciding the rule.
2. Decide per finding: fix, build the missing evidence, or accept by name with a reason. Do not
   weaken the rule to make a first run green.
3. Pin the tool to a commit and move the pin on purpose.
4. Let a pull request fail only on what it touches, and let the publish gate fail on everything.
5. Do not let a model write evidence. In this setup a model, if used at all, drafts register
   rows a person reviews. The gates are code.

## Reproduce on your own project

```
rr ci template github-actions --out .github/workflows/riskrated.yml
rr ci gate            # whole repository
rr ci pr --base main  # a pull request against main
```

See [rr-ci.md](../ci/rr-ci.md) for configuration and the other platforms' templates.
