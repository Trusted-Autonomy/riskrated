# How to find gaps three ways: tests, scanners, standards

riskrated looks for gaps in three kinds of evidence, and each one sees things the other two cannot. This page says what each answers, what it does not prove, and which to require for the kind of project you have. It is for developers and for the people who ask them for evidence.

1. **Tests and trace**: which risks, decisions and tests ran.
2. **Scanners you choose**: riskrated reads their SARIF (or bandit, pip-audit) reports. It never runs a scanner.
3. **Standards and the register**: what a standard asks for, and what your register says.

riskrated reports evidence against checks you state. It is not a compliance or certification tool. No run on this page was made against a real project `[UNVERIFIED]`; commands are checked against `--help` only.

Technical detail below.

## The short version

Think of three different questions about the same project:

| Path | The question it answers | What it brings that the others cannot | What it cannot do |
|---|---|---|---|
| **1. Tests and trace** | "Did a test actually run this risk, and this decision, every way that matters?" | Proof a test exists, passed and reached the code. The only path that sees your own business logic. | Does not know about bugs nobody wrote a test for, or about known bug patterns. |
| **2. Scanners you choose** | "Did a tool that knows common bug patterns look at this code, recently, and find nothing new?" | Independent knowledge you did not have to write: injection, unsafe functions, vulnerable libraries, leaked secrets. | Cannot see what is missing (no limit, no login check, no test). Only knows the rules it ships. riskrated never runs the scanner and ships no rules. |
| **3. Standards and the register** | "What would an auditor expect to see, and where is it?" | A checklist of things people forget: process, config, documentation. It also turns findings into risks a person owns. | A pack is an unreviewed draft. It reports evidence against a clause. It does not say you comply. |

There is also an optional fourth helper, **draft mode** (`rr draft`, [how-it-drafts.md](how-it-drafts.md)). It answers "what could go wrong in this code that my register does not list?" A model reads the files you allow and proposes draft risk rows with a recommended test. It is the way to start when you have no register, or a thin one. It is not evidence and no gate reads what the model wrote.

The **register** (your list of risks) is the notebook all three paths write into and read from. A person is the only one who accepts a row. Nothing riskrated or a model generates is evidence until then.

### How they work with each other

| From | To | What happens | Command |
|---|---|---|---|
| Code | Register | Draft mode: a model proposes provisional risk rows, with a recommended test each, for risks the register does not list. Run it with `--dry-run` first to see what would be sent. | `rr draft run --provider claude-cli --allow 'src/**' --dry-run` |
| Scanner | Register | Findings no row covers become proposed rows. You read, edit, accept or drop them. | `rr scans propose` |
| Scanner | Standards | A current, clean scan record can satisfy a clause that asks "is a scan run?" (a few `nist-ssdf` clauses and `owasp-asvs` V15.2.1). It says a scan ran, not that the code is safe. | `rr plan recommend` |
| Standards | Register | The plan proposes rows (marked `UNRATED`) and failing test stubs for clauses with a gap. It does not use the draft file that `rr draft` and `rr scans propose` write. | `rr plan apply` |
| Register | Tests | A gated risk with no test fails the check. This is what makes a risk a test to write. | `rr check coverage`, `rr gaps` |
| Register | Scanner | A row that cites `scan:NAME` makes the gate expect a current record of that scan. | `rr check scans` |
| Tests | Standards | Coverage and "is this decision reached by a test" feed clause checks such as test-your-code. | `rr plan recommend` |

A made-up example. A small web shop has a refund endpoint.
1. A scanner reports a SQL string built from user input. `rr scans propose` drafts a row "SQL injection in refunds". You accept it. The row now needs a test, so `rr check coverage` is red until someone writes one.
2. `rr plan recommend` shows a clause "dependencies are scanned" as a gap. You record a dependency scan. The clause moves to evidence found. The same plan also shows a clause nobody can automate (who may change the code), and says so.
3. `rr trace run` shows the refund rule `if amount > limit and not approved:` was only tested one way. You add the missing test case.
4. Nothing flagged that the refund endpoint has no rate limit. No scanner rule, no test and no clause saw it, because it is an absence. Only a person reading the register finds it. This is the gap all three paths share, so ask the "what is not here?" question out loud when you review.

### A first baseline, in order

Do these once for a project that has none of this. Add each step to CI only after it runs cleanly by hand.

```bash
rr init
rr run
rr check coverage
rr gaps
rr scans record --name semgrep --kind sast --report scan-reports/semgrep.sarif --tool-version 1.190.0 --db-version "rules at commit abc1234"
rr scans propose
rr plan recommend --standard nist-ssdf
rr draft show
rr draft apply --dry-run
```

1. **Tests first** (`rr init`, `rr run`, `rr check coverage`, `rr gaps`). This tells you what the register already claims and what has no test. Accept today's gaps in a ratchet so only new ones fail. If the register is empty or thin, run draft mode first (`rr draft run ... --dry-run`, then without it) and review each proposed row: that is how the risks that need tests get listed.
2. **Scanners next.** Run the tools you chose ([ci/scanners.md](ci/scanners.md)), record each report, and baseline results a person has judged accepted or false, with a reason and an expiry.
3. **Standards last.** The plan now has your tests and scans to read, so fewer clauses show as gaps for the wrong reason.
4. **Join them in the register.** `rr draft run` and `rr scans propose` write proposal files; a person reviews them with `rr draft show`, then applies with `rr draft apply`, which adds provisional rows. `rr plan apply` writes its own rows marked `UNRATED` and failing test stubs, reviewed the same way. Nothing counts until a person promotes it.
5. **Keep the cheap checks in CI**, and run the slow ones on a schedule ([What to do with a gap](#what-to-do-with-a-gap)).

## 1. Tests and trace

Answers: which register risks cite a test in each layer you require, which decisions in your code (`if (a && b)`) have a test that reached them, and which risks have no test.

```bash
rr scan decisions src --languages python
rr run
rr check trace
rr check coverage
rr gaps
```

- `rr scan decisions DIR` finds decisions in the code. Python is the reference; see [languages.md](languages.md) for the others.
- `rr run` runs the test layers you list in `riskrated.toml` and writes a run record. `rr trace run` instruments a run and records which decisions the tests exercised (`--language rust` and so on, one language per run).
- `rr check trace` fails when a citation in the register names a test or scenario that does not exist. `rr check coverage` fails when a gated risk lacks evidence in a layer (`--require-executed` also fails a layer that did not run). `rr gaps` lists what is open: findings without a row or a test, and, only when a run record exists, rows that fail the coverage gate. Without a run record it prints a note on stderr with the number of rows `rr check coverage` fails, so a "No gaps." is not a passing coverage gate.

Does **not** prove that the tests assert the right thing, that the register lists every risk, or that code no test reaches is safe. A traced decision shows a test ran through it, not that the outcome was checked. Detail: [how-it-checks-coverage.md](how-it-checks-coverage.md), [how-it-traces.md](how-it-traces.md).

## 2. Scanners you choose

Answers: whether a scanner you named, at a version you recorded, ran recently on this commit and left no finding at or above your threshold outside an accepted baseline.

```bash
rr scans record --name semgrep --kind sast --report scan-reports/semgrep.sarif --tool-version 1.190.0 --db-version "rules at commit abc1234"
rr scans check
rr scans baseline --name semgrep --reason "reviewed, not reachable from outside" --accepted-by NAME
rr check scans
```

- `rr scans record` reads SARIF 2.1.0 from any tool (and bandit or pip-audit JSON). Recipes per tool: [ci/scanners.md](ci/scanners.md).
- A register row cites a scan as `scan:<name>` in `covering_tests`. The gate then expects a current record: `scan-missing`, `scan-expired`, `scan-stale-subject`, `scan-findings-above-baseline` and the others in [how-it-handles-scans.md](how-it-handles-scans.md).
- `rr scans baseline` accepts findings with a reason, a name and an optional expiry. riskrated checks that the entry exists, not that the reason is sound.

Does **not** prove that the scanner has rules for your language or framework, that it scanned the right directories, or that a finding is real or fixed. An empty report means the tool found nothing it knows how to find. riskrated never runs a scanner and bundles no rule set.

## 3. Standards and the register

Answers: which clauses of a standard have a check riskrated can run on your register, tests and decisions, what that check found, and which clauses only a person can judge.

```bash
rr plan recommend --standard nist-ssdf
rr check standard nist-ssdf
rr scans propose
rr draft show
rr draft apply --dry-run
```

- `rr plan recommend --standard ID` scans the project and writes an editable plan, clause by clause. `rr plan check` and `rr plan apply` then follow ([how-it-applies-a-standard.md](how-it-applies-a-standard.md)). `rr check standard ID` validates the pack itself: every clause has exactly one disposition.
- `rr scans propose` goes from findings to the register: it proposes new rows for unbaselined findings no row covers, and lists rows that state a mitigation but cite no test and no scan. The proposal is a file you read with `rr draft show` and preview with `rr draft apply --dry-run`. Nothing it writes is evidence, and the register is not changed until you apply it ([how-it-handles-scans.md](how-it-handles-scans.md#from-findings-to-register-rows)).

Does **not** prove that you comply with the standard. Every shipped pack is an unreviewed draft. The plan's collectors read the register, tests, decisions and project files, and (the `scan_evidence` collector) recorded scans: in `nist-ssdf` `PO.3.1`, `PO.3.3`, `PW.4.4`, `PW.5.1` and in `owasp-asvs` `V15.2.1`, a current clean scan record is an alternative to a CI-config check, so a recorded scan can move those clauses ([how-it-handles-scans.md](how-it-handles-scans.md#recorded-scans-as-standards-evidence)). A scan record says a scan ran, not that the code is secure. Other clauses ignore scan records, or show them as supporting facts that decide nothing.

## What can see what

Each cell is what that source can show for one clause of NIST SSDF (`nist-ssdf`, whose mappings are all UNVERIFIED). "None here" means no tool in this setup sees it: a person, or another tool, has to.

| Clause | Tests and trace | Scanners (SARIF) | Standards monitors and register |
|---|---|---|---|
| PW.7.2 review and analyse code | None here (tests do not review code) | A SAST scan, recorded as a `scan:` row citation (also shown beside the plan's checks, deciding nothing); what it covers is yours to state | The pack's checks: a clean decision scan, guards inside the register's scope, a current decision lock. They show code was analysed for branching logic, not that a person reviewed it |
| PW.8.2 test executable code | `rr run`, `rr trace run`, `rr check coverage` | None here (a scanner does not test your behaviour) | The pack reads the same coverage gate and whether guard-shaped decisions have a test reaching them |
| RV.1.2 review and confirm vulnerabilities | A test reaching each guard (`guards_tested`) | A dependency or SAST record that is unexpired with no finding above baseline | The pack checks guards tested and guards in register scope. Triage of a finding is a person's |
| PW.4.1 reuse well-secured software | None here | A dependency audit shows known advisories, not whether a library is well secured | The pack checks that manifests pin versions, that an update bot is configured, and that lock files exist |
| PS.1.1 least-privilege access to code | None here | None here (a secret scan finds committed credentials, not who can reach the code) | Judgment clause: it reports whether a code-owners file exists and asks a person; no verdict |
| Anything about people, process or running systems | None here | None here | `needs-human-judgment` or `out_of_scope`; riskrated says so per clause |

The clauses and their checks are in `src/riskrated/standards/packs/nist-ssdf/constitution.yaml`, read for this table, not run; run `rr plan recommend --standard nist-ssdf` for the current evidence state on your project.

### By language

| Language | Tests and trace | Scanner reports |
|---|---|---|
| Python | Reference: decisions, pytest tracer, mutation check | Semgrep, Bandit, pip-audit, osv-scanner, gitleaks, Trivy |
| TypeScript | Scanned on real projects; tracer run on an invented project only | Semgrep, osv-scanner, gitleaks, Trivy |
| Rust | Scanned on real projects; one real traced run did not pass the gate | Semgrep (fewer Rust security rules), osv-scanner or Trivy on `Cargo.lock`, gitleaks. No SAST tool here is confirmed to cover `unsafe` misuse |
| Go | Invented examples only | gosec, Semgrep, osv-scanner, Trivy, gitleaks |
| Java, Kotlin | Invented examples only | Semgrep, osv-scanner, Trivy, gitleaks |
| C, C++ | Invented examples only | Semgrep (thin rules), osv-scanner for vendored packages. Memory-safety defects: none here beyond what you record from your own tools |
| Shell, C#, Swift, SQL files | Not read | Semgrep or Trivy may cover some `[UNVERIFIED]`; riskrated reads only the report |

States come from [languages.md](languages.md) and [ci/scanners.md](ci/scanners.md). The scanner column is what each tool documents, not what was run `[UNVERIFIED]`.

## Pick a goal

Start from what you need to hand over, then require the checks that produce it. Each added check is another way for CI to fail; add them one at a time.

| Goal | Require | Leave for later |
|---|---|---|
| **Audit evidence** (a person must read it) | `rr check coverage`, `rr check trace`, `rr check scans` for every cited scan, a committed scan directory, `rr report` | `--require-executed` until your layers run in CI |
| **High-risk software** (money, safety, personal data) | All of the above, plus `rr trace run` for the decisions behind high-rated rows, scans with `stale_subject = "gap"`, short `max_age_days`, a baseline with expiries | Standards plans: use them to find gaps, not as a gate |
| **API service** | `rr check coverage`, a SAST scan, a dependency audit and a secret scan as `scan:` records; `rr scans propose` after each new SAST run | Tracing, until the service's language tracer is proven on your code |
| **Open-source library** | A dependency audit and a SAST scan recorded on release branches; `rr gaps` in the pull request | `rr trace`; scans on every commit |
| **Fast pull-request gate** | `rr check coverage`, `rr check scans` against the record committed on the base branch | Everything slow: tracing, `rr plan recommend`, scanners run on a schedule |

A scan record is evidence for the commit it was taken at. A pull request that changes code after the record is `scan-stale-subject`: either run the scanner in the PR job, or accept that the gate says stale.

## What to do with a gap

1. A gap from (1) is a missing or unreached test: write the test, or rate the risk down with a reason.
2. A gap from (2) is a finding or a missing, expired or stale record: fix it, record a new scan, or baseline it with a reason and an expiry.
3. A gap from (3) is a clause with no evidence or no row: `rr scans propose` or `rr plan recommend`, edit, then a person promotes the rows. Where the table above says "none here", say so in your own records; do not let a green run stand for it.
