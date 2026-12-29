# Reviewing the standards packs without being an expert

This guide lets a person who is not a security, audit or privacy practitioner judge whether each standards pack's clause mappings say something true. It is for review item B6 in [review-checklist.md](review-checklist.md), until a practitioner is found.

It does not replace that practitioner. What it buys, and what it cannot, is in [section 6](#6-signing-off-as-a-non-practitioner-and-the-limit).

Status of every pack: **reviewed by AI only**. Nobody independent has reviewed any of them.

The full list of clauses, one table per pack, is in [standards-review-appendix.md](standards-review-appendix.md). It is generated from the pack files, so it cannot drift from them.

## How this guide was checked

- The counts below were read from `rr standard list` on 2026-12-28 and from the pack files. They match.
- Quotes of what a pack says a check shows are taken from the pack's own `automated_scope` and `human_review` text.
- That a monitor's code really does what its pack text says was read from the source and the docs. No monitor was run for this guide. Where a claim rests on that, it is marked `[UNVERIFIED]`.
- Nothing here is legal advice. Licence readings are the maintainers' own.

## 1. The words

**Standard.** A published document that lists things an organisation should do or a system should have. Examples: NIST SSDF, SOC 2, GDPR, OWASP ASVS.

**Clause.** One numbered item of a standard. NIST SSDF calls them tasks (`PW.5.1`), OWASP ASVS requirements (`V8.2.1`), GDPR articles and paragraphs (`Art.17(1)`), SOC 2 criteria (`CC8.1`).

**Pack.** riskrated's data file for one standard. It lists every clause, a short paraphrase in riskrated's own words, and what riskrated does about it. A pack is two YAML files and contains no program code. riskrated never copies a standard's text into a pack. It keeps a letters-only fingerprint of each clause instead.

**Nature.** Why a clause can or cannot be checked automatically. A clause that riskrated checks is called *encoded*. Every other clause has one nature:

| Nature | Plain meaning |
|---|---|
| code-checkable | A program reading the repository could in principle decide it, but riskrated has no check for it yet. |
| system-behaviour | Only the running system settles it (how it behaves, how it is hosted, what users do). A repository cannot show it. |
| process | Depends on how the organisation works: reviews, approvals, incident handling, contracts, legal duties. |
| people | Depends on who is responsible, trained or accountable. |
| not-a-requirement | A definition or scope statement. Nothing to test. (No shipped pack has one.) |

**An everyday analogy.** A standard is like the rules for a safe kitchen. A clause is one rule: "Keep raw meat below ready-to-eat food." A pack is riskrated's notes on each rule. The nature says what an inspector could see by looking at a photo of the kitchen. A rule like "the knives are stored safely" can be checked from a photo (code-checkable). "Food is cooked to the right temperature on a busy night" cannot (system-behaviour). "Staff are trained" is about people. "The manager reviews the cleaning log every week" is a process.

Now suppose riskrated's check is "there is a fridge in the photo." A fridge in the photo does not prove the raw meat is on the bottom shelf. That is the whole review problem in one line: a check is a stand-in for a rule, and you are judging whether the stand-in is honest about being one.

## 2. What riskrated does for a clause

For each clause the pack says which of these applies. Several can apply to one clause.

| Kind | What it does | Names in the pack |
|---|---|---|
| **Monitor** | A small fixed program that reads the project's own files and looks for one thing. | `source_rule` (code), `config_rule` (CI and configuration files), `test_rule` (test files) |
| **Collector** | Reads riskrated's own records and settings (the risk register, the run record, the decisions lock, the coverage gate) or notes that a file exists. | `register_rows`, `gate_configured`, `coverage_gate`, `run_record`, `files_present`, and others |
| **Scan evidence** | Counts a scan the owner ran with their own scanner and recorded with riskrated. | `scan_evidence` |
| **A test the owner writes** | riskrated generates a test file from a template. The owner fills in the project's own details. The check then sees that the file is present, untouched and filled in. | `pattern_applied` (used by the GDPR pack) |
| **Needs a person** | Nothing automatic decides it. riskrated shows facts and asks a review question. | clauses marked `judgment` or `out_of_scope` |

The pack also gives each mapping a **role**: `required` (counts towards the clause) or `supporting` (shown to the reader, changes nothing). A clause can say *any one of these required routes is enough* (`any_of_group`). A recorded scan is only ever an alternative to a CI check, never the single route.

### 2.1 Monitors in full

A monitor does not know which standard uses it. A pack points a clause at a monitor by name, for example `asvsainject.sql-built-by-string`.

**What it looks at.** Only files of languages it declares. Today the code monitors read Python (as a syntax tree) and JavaScript and TypeScript. The configuration monitors read CI files and common config files. Go, Java, Kotlin, Rust, C and C++ are recognised but not read, except where a monitor says otherwise. Each monitor lists its own blind spots. [UNVERIFIED: read from `docs/adding-a-standard.md` and the monitor kit, not run.]

**What it never does.** It runs none of the project's code, uses no network, and never decides on its own. It follows fixed rules.

**The three answers.** [UNVERIFIED: read from the source, not run.]

| Plain answer | What the monitor says | Meaning |
|---|---|---|
| **Pass** | `evidence` (the plan shows `ok`) | The thing it looks for is present, or the bad pattern it looks for was not found, in at least one file it can read. |
| **Fail** | `finding` (the plan shows `gap`) | It found the bad pattern (with file and line), or a file it needs is missing. |
| **Cannot tell** | `unavailable` | No file of a kind it reads exists, or none could be read. It makes no claim either way. |

**A monitor is only a stand-in.** A clause is written in the language of people: "queries are protected against injection." A monitor can only look for one narrow, countable sign of it: "no database call in Python or Node receives SQL built by string formatting." The sign and the clause are not the same thing.

**Two ways a stand-in goes wrong.**

- **False pass.** The monitor says pass and the clause is not met. For example, the code builds unsafe SQL in a place the monitor cannot see (another function, a language it does not read, a stored procedure). Most monitors here look for the *absence* of one bad pattern, and absence of a pattern you can see is not absence of the problem.
- **False fail.** The monitor says fail and the clause is met. For example it flags a value that is in fact trusted, or a vendored library that was not written by the project.

A false pass is the worse one for a reader who trusts the tool, so that is the one to look for.

**What "pass" never says.** A pass means "this narrow sign was seen." It never means the clause is met, and it never means the project complies with the standard.

**How the pack stays honest.** Each compiled clause carries two sentences. `automated_scope` says what the check shows and what it does not. `human_review` says what a person must still confirm. Your main job is to read these two sentences next to the clause and ask whether they are fair.

### 2.2 Scan evidence in full

The owner runs a scanner of their own (for code flaws, for vulnerable dependencies, for secrets, or for API fuzzing) and records its report with riskrated. riskrated then checks that the record is current, versioned, complete and has nothing above the agreed baseline.

A recorded scan means **a scan ran**, recently, on this code, with nothing above the baseline. It does not mean the code is secure. It does not say the scanner was set up well, covered the right folders, or that findings were triaged correctly. riskrated says this in its own wording: "a scan was recorded; this is not a verdict on the code."

**"Any of these routes counts."** Some clauses list a CI-file check and a recorded scan together in one group. Either one makes the group count. So a clause can be met by CI files alone, by a scan record alone, or by both. The review question is whether the two routes show the same thing. If they do not, the group is looser than the clause.

## 3. One worked example for each kind

Each example: the clause in one plain sentence; what riskrated looks at; what a pass proves; what it does not prove; the question to ask.

### 3.1 A monitor that reads code: ASVS `V1.2.4` (parameterized database queries)

- **The clause.** Database queries use bound parameters or an ORM, not text glued together from user input.
- **What riskrated looks at.** Python and Node files that import a known database library. Calls such as `execute` and `query` whose SQL is an f-string, a concatenation, a `%` or `.format` result. Monitor: `asvsainject.sql-built-by-string`.
- **What a pass proves.** In the files it read, no such call received glued-together SQL text.
- **What it does not prove.** Nothing about SQL built in another function and passed in, ORM filters, stored procedures, NoSQL or GraphQL queries, other languages, or whether a flagged value is trusted. The pack's `automated_scope` says so.
- **The question.** If this project built unsafe SQL, is there a plausible way it would not be in one of those calls? If yes, is the pack's wording honest that the pass is partial? (It is: it lists those gaps.)

### 3.2 A monitor that reads CI or configuration files: NIST SSDF `PS.3.2` (provenance data for each release)

- **The clause.** For every software release, collect and share data saying what is in it and how it was built.
- **What riskrated looks at.** CI workflow files that build a release, for a step that generates a bill of materials or build provenance. Monitor: `release.provenance-generated`.
- **What a pass proves.** A release workflow contains such a step.
- **What it does not prove.** That the data is complete, protected, kept up to date or shared with the people who receive the software.
- **The question.** Would an auditor accept "a step that makes the data exists" as showing the clause is met? No. Does the pack say it only shows the step? Yes, in `automated_scope` and `human_review`. [UNVERIFIED: how the monitor decides which workflows "build a release" was read, not run.]

### 3.3 A collector that reads riskrated's own records: NIST SSDF `PO.4.1` (criteria for software security checks)

- **The clause.** Define the criteria security checks must meet and keep track of them.
- **What riskrated looks at.** Whether the coverage gate threshold, evidence layers and scoring model are configured (`gate_configured`), and whether a control baseline file exists and matches the live settings (`baseline_current`).
- **What a pass proves.** Criteria are written into riskrated's own configuration and the baseline agrees with them.
- **What it does not prove.** That the criteria are adequate or approved by anyone with authority. The pack says so.
- **The question.** Is "the project's own tool settings are recorded and consistent" a fair stand-in for "criteria are defined and tracked"? It is partial evidence only, and the pack must not suggest more.

### 3.4 Scan evidence: NIST SSDF `PW.4.4` (verify third-party components)

- **The clause.** Check that components taken from outside meet the organisation's requirements.
- **What riskrated looks at.** Group `vulnerability`: either CI runs a dependency vulnerability scanner in a step that can fail the build, or a current recorded `dependency-audit` scan exists with nothing above the baseline. Separately and required: CI runs a licence-checking tool. [UNVERIFIED: the licence-tool list was not checked.]
- **What a pass proves.** A scanner is wired into CI, or a scan was recorded recently with nothing above the baseline; and a licence tool runs in CI.
- **What it does not prove.** That the components meet the organisation's requirements, that the thresholds are sensible, or that the scanner's data was current. A recorded scan says nothing about how the scanner was set up.
- **The question.** Does the either/or group show the same thing in both routes? (A CI step that can fail the build is a standing control. A scan record is a single past run. They are not equal.)

### 3.5 A test the owner writes: GDPR `Art.17(1)` (right to erasure)

- **The clause.** A person can have their data erased without undue delay when one of the listed grounds applies, with exceptions.
- **What riskrated looks at.** Whether the owner has applied the `data-subject-rights` test pattern (a generated erasure test file), left it untouched, and filled in its fixtures. The mapping is `pattern_applied`.
- **What a pass proves.** The generated erasure test file is present, unchanged by hand, and wired up. When that test is run (the check does not run it), it would call the project's erase function for a made-up person and look at the listed systems.
- **What it does not prove.** That the listed systems are all the systems that hold the data, that backups and logs are handled, that exceptions were applied correctly, or that the test passes. The pack says "the generated tests were not run by the collector."
- **The question.** Is "a test file exists and is wired" honest as a stand-in for "erasure works"? Only if the report never reads as "erasure works."

### 3.6 Needs a person: NIST SSDF `RV.1.1` and `PO.2.1`

- **`RV.1.1`** (gather vulnerability reports and investigate). The pack gives it the nature *process* and a review question: "Is there an active channel for vulnerability reports and a routine for watching public sources about the software and its components?" riskrated shows facts beside the question (is there a security policy file, update automation, a recorded dependency-audit scan) and gives no verdict. The question to ask: do the facts shown help the person answering, and do they avoid suggesting an answer?
- **`PO.2.1`** (roles and responsibilities across the life cycle). Nature *people*. riskrated does not look at it at all, and the pack gives the reason: a code-owners file shows who reviews changes, not that roles cover the life cycle. The question to ask: is "not assessed" the honest position? (Yes.) Is the pack's approver still `PENDING`? (Yes: nobody has approved the reason.)

## 4. A checklist for any mapping

Apply these to any compiled clause. Each takes a minute. You need no expertise, only careful reading of three things: the clause's paraphrase, the pack's `automated_scope` and `human_review`, and the monitor or collector name (with its blind spots).

1. **Say the clause in your own words.** If you cannot, you cannot judge the mapping. Ask a model or a colleague for a plainer version, and check it against the paraphrase.
2. **Say what the check literally looks at** in one sentence. Is the check about the same thing as the clause, or about something nearby?
3. **Would an auditor accept this check alone as showing the clause is met?** If not, is the pack's wording honest that it is partial? A "no" to the first and a "yes" to the second is fine. A "no" to both is a problem.
4. **Is it presence or quality?** "A file exists" or "a step exists" is presence. The clause usually asks for quality. Presence is honest only when the clause itself asks that a document exist.
5. **Is it the absence of a bad sign?** Then ask what the monitor cannot see, and whether `automated_scope` lists that.
6. **Does a pass need the thing to work?** A config setting, a test file or a scan record shows it was set, written or run, not that it works.
7. **Any-of groups.** Are the routes equal in strength? Could the weaker one alone make the clause look met?
8. **Does the wording stay inside the data?** Words to watch for in anything that comes from this pack: "complies," "secure," "verified," "satisfied," "audit-ready." The packs carry non-claims that forbid them.
9. **Paraphrase slips.** Does the paraphrase promise more or less than the clause title? Is it free of copied standard text? Is the clause id real? (A script checked ids against the sources. No person did.)
10. **Cannot-tell is honest.** If the monitor reads nothing, does the report say "cannot tell" rather than pass? (The code does this. [UNVERIFIED: not run.])

For each mapping record one of: **fair** (the wording matches the check), **overclaims** (the wording says more than the check shows), **underclaims**, or **cannot judge**. Anything you mark **overclaims** is a fix for the pack, not something to hide.

## 5. The packs, one at a time

Counts come from `rr standard list` and the pack files on 2026-12-28. "Encoded" means riskrated has a check for it (a `compiled` clause). All mappings in every pack are marked unverified; nobody practitioner-reviewed any.

### 5.1 NIST SSDF (`nist-ssdf`, version 0.4.0)

**What it is.** NIST SP 800-218, Secure Software Development Framework version 1.1 (February 2022): practices for developing software securely, in four groups (prepare the organisation, protect the software, produce well-secured software, respond to vulnerabilities). NIST itself says the practices are not prioritised and are not a checklist.

**Publisher.** NIST, US National Institute of Standards and Technology.

**How much riskrated claims.** 42 clauses. 20 encoded (20 of 20 code-verifiable). 17 judgment clauses. 5 out of scope. The 22 not encoded are 3 people, 14 process and 5 system behaviour. Nothing is left that a repository check could in principle decide.

**What it leaves out.** Training, roles, management commitment, supplier requirements, security reviews, threat modelling, incident handling and most testing quality. A person answers these.

**Mappings most worth doubting.**

- **`PW.5.1` (secure coding practices followed).** The clause is about *following* practices. The pack shows a security rule set is configured, and CI runs a linter or analyser in a step that can fail the build. Either can be shown instead by one recorded static-analysis scan. So one clean scan record counts as "rule set configured" *and* as "CI runs the analyser", though a record says nothing about which rules the scanner used. Ask: should one scan record meet both halves? The pack's own `human_review` says whether the code passes the rules is not checked.
- **`PW.1.3` (use standard security features and services).** The clause covers authentication, authorisation, logging and identity services. The only check is that no Python or JavaScript/TypeScript file contains the published constants of a hand-written hash or cipher. Ask: is a narrow cryptography check a fair stand-in for a broad clause? Check the pack says it is not.
- **`PW.7.2` (carry out review or analysis and triage the findings).** The checks are that riskrated's own decision analysis ran without parse failures and where guard-shaped decisions sit relative to the register. That shows riskrated's analysis ran, not that anyone reviewed the code. The pack says so. Ask: should this be `required` at all?
- **`PO.1.1` (security requirements for the development environment).** Counts when a document exists at one of a few path patterns. Content, owner and currency are not checked. The pack says "presence only." Ask: is a path pattern a reliable test of a policy document? (A file at such a path might be empty or about something else.)

**Licence and attribution.** A US government publication, free to read. The pack stores no NIST text, only paraphrases and a fingerprint of each task statement. Ids were matched against the NIST PDF by an AI agent.

### 5.2 SOC 2 Trust Services Criteria (`soc2-tsc`, version 0.1.0)

**What it is.** The 2017 Trust Services Criteria used in SOC 2 reports (with the 2022 revised points of focus): criteria for security, availability, confidentiality, processing integrity and privacy. A SOC 2 report is issued by a licensed CPA firm after an audit of an organisation's controls. It covers controls over a defined system, over a period.

**Publisher.** AICPA.

**How much riskrated claims.** 61 criteria. 3 encoded (3 of 6 code-verifiable). 46 judgment. 12 out of scope. The 3 code-checkable but not encoded are `CC5.2`, `CC6.8`, `CC7.1`. The rest is 2 people, 37 process, 16 system behaviour.

**What it leaves out.** Nearly everything. SOC 2 is mostly about governance, vendors, staffing, physical access and operations, none visible in a repository. A report also covers a *period* (often 3 to 12 months), and riskrated looks at a repository once. All 12 out-of-scope approvers are `PENDING`.

**Mappings most worth doubting.**

- **`CC4.1` (ongoing evaluation of controls).** The check is that a well-formed run record exists and the control baseline matches the live settings. Ask: does one run record show *ongoing* evaluation? It shows riskrated ran, not that anyone evaluated controls over time.
- **`CC8.1` (controlled changes).** The checks are that the coverage gate is configured and every rated risk row cites evidence in each layer. The pack admits no collector sees who authorised or approved a change. Ask: is a test-coverage gate a fair stand-in for "changes are requested, reviewed and approved"?
- **`CC3.2` (finding and analysing risks).** The check is that a risk register is loaded and rows are rated. It covers only the code the register covers, not the whole entity. Ask: should a rated register count as "the organisation identifies risks" at all?
- **Not encoded: the 3 code-checkable ones.** These are the places where the pack could be *underclaiming*. Ask whether a monitor is wanted.

**Licence and attribution.** The criteria are copyrighted by the AICPA and free to download with an account. The pack stores none of its text: each clause is a paraphrase with a fingerprint. Criteria CC1 to CC5 restate COSO principles, also copyrighted and treated the same way. "SOC 2" and "AICPA" are marks of the AICPA. riskrated is not affiliated with or endorsed by it. Ids were extracted from the PDF by script, not by a person.

### 5.3 GDPR (`gdpr`, version 0.1.0)

**What it is.** Regulation (EU) 2016/679, the General Data Protection Regulation: the EU law on handling personal data. This is law, not a certifiable standard. No one is "GDPR certified" by this pack.

**Publisher.** The European Union.

**How much riskrated claims.** The pack covers a chosen subset only: 54 clauses from 26 articles (Art. 5, 6, 7, 9, 12 to 22, 24, 25, 28, 30, 32 to 35, 37, 44, 46). 9 encoded (9 of 15 code-verifiable). 42 judgment. 3 out of scope. 6 code-checkable not encoded. The rest: 1 people, 21 process, 17 system behaviour. The other articles and the recitals are not covered, and the pack says nothing about them.

**What it leaves out.** Lawfulness and consent in practice, notices, contracts with processors, impact assessments, breach handling, transfers. These are legal and organisational.

**Mappings most worth doubting.** All nine encoded clauses use the same check: the owner has applied a generated test pattern and its file is present, untouched and wired up. The tests are not run by the check.

- **`Art.17(1)` (erasure)** and **`Art.15(3)` / `Art.20(1)` (copy and portability).** They depend on the owner's own list of systems being complete. The pack tells the reader to compare with the data map.
- **`Art.5(1)(b)` (purpose limitation)** and **`Art.5(1)(e)` (storage limitation).** Whether the declared purposes and retention periods are right is a legal question the check cannot ask.
- **`Art.21(1)` (right to object).** The pack says the balancing against compelling grounds is for a person.
- **The pattern itself.** Whether a "wired" test is real or a hollow stub that passes is not checked by the collector. [UNVERIFIED: how "wired" is decided was not read in the collector source.]

**Licence and attribution.** The regulation is public law, so paraphrasing it needs no licence. The pack stores no regulation text. The pack's ids were checked against an **unofficial** transcription (gdpr-info.eu) by an AI agent, not against EUR-Lex. Counsel or a data protection officer should check them against the Official Journal. The pack says the owner is the initial reviewer and that this is **not independent**, because the owner designed the pack and the code it maps to.

### 5.4 OWASP ASVS (`owasp-asvs`, version 0.3.0, in the `riskrated-owasp` package)

**What it is.** The Application Security Verification Standard 5.0.0 (released 2025-05-30): a catalogue of technical security requirements for applications. Each requirement has a level (L1 basic, L2 standard, L3 high assurance). The pack covers all 345 requirements (L1 70, L2 183, L3 92). The pack does not choose a level for a project.

**Publisher.** OWASP Foundation.

**How much riskrated claims.** 345 clauses. 164 encoded (164 of 258 code-verifiable). 181 judgment. 94 code-checkable but not encoded. 54 system behaviour, 33 process. So 164 of 345 clauses (about 48%) have a check, and 94 more could.

**What it leaves out.** Anything about a running system (54 clauses), organisational process (33), and languages the monitors cannot read.

**Mappings most worth doubting.** Most encoded clauses use one monitor of the "no bad pattern" kind. Read the table in the appendix for the rest.

- **`V10.x` clauses that use `asvsetests.refusal-test-present`** (for example `V10.1.2`, `V10.4.2`, `V10.5.3`). The check passes when a test *named for* a hostile case (such as a wrong state value) exists and expects a refusal. It reads test files only and never runs them. It says "a missing test is reported even if the behaviour is covered elsewhere." Ask: is "a test with that name exists" an honest stand-in for "the OAuth flow refuses that case"? The pack calls it partial evidence.
- **`V8.2.1` (function-level access checks).** The monitor looks for a *sign* of an access check on each route (a decorator, middleware, an earlier hook). It does not judge whether it is the right check. Ask: could every route carry a sign that checks nothing?
- **`V13.3.1` (secrets management solution).** The clause asks for secrets to be handled through a secrets manager. The check only finds no embedded secrets of known shapes in source and config. The pack says it does not check that a manager is used. Ask: is the pass wording safe against a reader hearing "secrets management satisfied"?
- **`V1.4.1` (memory-safe strings and copies).** The check reads C and C++ build files for stack protector, fortify, RELRO and PIE flags. The clause is about bounded string and copy routines in code. It reports cannot-tell when there is no C or C++ source. Ask: are compiler flags a fair stand-in?
- **`V2.4.1` (anti-automation controls).** Passes when source references a rate-limiting library or setting *somewhere*. It does not check which endpoints are covered.

**Licence and attribution.** CC BY-SA 4.0. The pack is an adaptation (paraphrased, with our own review questions and mappings) and is shipped in a separate package under CC BY-SA 4.0, because riskrated's own code licence is not compatible. Check `ATTRIBUTION.md` and `LICENSE` in `packages/riskrated-owasp/` and the licence line at the top of each pack file: it should say adapted from OWASP ASVS 5.0.0, CC BY-SA 4.0, and what was changed. Ids were compared with the pinned source by script, not by a person. The paraphrases and questions were written by an AI model and checked by script for length and for not copying six words in a row. No person has checked them for meaning.

### 5.5 OWASP API Security Top 10 (`owasp-api-top10`, version 0.1.0, in the `riskrated-owasp` package)

**What it is.** The 2023 edition list of the ten most common API security risks. It is an awareness document, not a compliance standard or a checklist of controls. The ranking is not used for priority.

**Publisher.** OWASP Foundation (API Security Project).

**How much riskrated claims.** 10 clauses. 1 encoded (1 of 6 code-verifiable): `API5:2023`. 9 judgment. 5 code-checkable but not encoded (`API1`, `API2`, `API3`, `API7`, `API10`). The rest: 3 system behaviour, 1 process.

**What it leaves out.** Nine of ten risks have no automatic check. A person answers a question for each.

**Mapping most worth doubting.**

- **`API5:2023` (broken function-level authorization).** It is the only encoded one, and its three checks are general: riskrated's decision scan ran without parse failure, guard-shaped decisions are exercised by a test, and the register has rows for the files holding them. The pack says riskrated does not decide which decisions are authorization decisions, which roles may call which function, or whether a guard is correct. Ask: do these three checks say anything specific to function-level authorization, or would they pass the same way for any code with `if` checks? This is the clearest stretch in the packs.
- The context facts on judgment clauses (a file name that mentions a risk) are listed as facts only. Ask whether any reads as a verdict.

**Licence and attribution.** As for ASVS: CC BY-SA 4.0, a separate package, adapted from the 2023 edition with paraphrase, review questions and mappings added, and the pack header says what changed. Ids were matched by an AI agent against the OWASP page.

## 6. Signing off as a non-practitioner, and the limit

**What to record.** For each pack, in whatever review log the project keeps [UNVERIFIED: no agreed place yet; the parent decides]:

- Date, and who reviewed.
- Pack id, **version** and **sha256** (printed by `rr standard show <id>` and in the appendix). Any pack change alters the sha256, so a sign-off applies to one exact version.
- That you used this guide, and which mappings you read: at least every encoded clause of `nist-ssdf`, `soc2-tsc`, `gdpr` and `owasp-api-top10` (33 clauses together), and for `owasp-asvs` the five above plus at least 25 others spread across chapters [the numbers are a suggestion, not a rule from any standard].
- For each mapping read: fair, overclaims, underclaims or cannot judge, with one sentence for each that is not fair.
- Paraphrase check: how many paraphrases you compared with the source text, and any that look copied or that say something different.
- The status line you still left unchanged: "reviewed by AI only, one non-practitioner self-review."

**What not to change.** Do not set a pack's `status` to `practitioner-reviewed`, and do not change any mapping's `verification` from `unverified`. Those values mean a practitioner reviewed it. The GDPR pack already has a model wording in its `review` note: the owner as initial reviewer, `independent: false`. Using the same shape for the other packs is the suggested way to record this [UNVERIFIED: not tried; check `rr check standard` still passes]. Editing a pack changes its sha256 and older plans are refused until regenerated.

**What this review buys.** It can catch:

- **False claims.** A mapping whose wording says more than its check shows.
- **Overclaims.** A pass that reads as "compliant," "secure" or "met."
- **Paraphrase slips.** A paraphrase that changes the meaning of its clause, or copies text, or an id that does not exist.
- **Dead mappings.** A check that cannot tell the difference between meeting and missing the clause.

**What it cannot do.** It does not replace the practitioner review in section D of the checklist. You cannot judge, without the standard's subject expertise:

- Whether the practitioner's view of a clause matches the paraphrase.
- Whether a monitor has blind spots you did not think of.
- Whether the natures (why a clause is not checkable) are right. They were assigned by AI and checked by script for shape only.
- Whether an auditor would accept a check as evidence. That is a professional judgement, and for SOC 2 only a licensed CPA firm can issue the report.
- Legal questions (GDPR) at all. This guide is not legal advice and neither is your review.

A self-review by a non-practitioner is "reviewed by AI and a careful reader," never "reviewed by a practitioner." The pack status stays `unreviewed-draft`.
