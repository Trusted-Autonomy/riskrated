# Evidence against NIST SP 800-218 Secure Software Development Framework (SSDF) Version 1.1

riskrated is an aid for software auditors and operations auditors. This report lists the evidence riskrated found in the project's risk register, tests and decisions, the gaps, and the questions a person must answer. It does not state, and must not be read as stating, that the project meets, satisfies or is certified against the standard.

## Basis

- Standard pack: `nist-ssdf` 0.1.0, status **unreviewed-draft**, sha256 `4421fcd580c6991fbcbd5f0cffc590b8f7f4320e39554f1cabf0f83fdf32f1ab`
- Standard: SP 800-218 Version 1.1, February 2022 (NIST (US National Institute of Standards and Technology)); 42 clauses
- Plan baseline hash (sha256 of the edited plan file): `7a2bc84d4154fde0c614e88cfef843a7e2be0e46b6cc66997e38f081a70c0927`
- Plan generation hash (tool-owned content): `ef1c38712b40f2f44f5eb33ce4af5da81b50b504b612751de090a93a94290428`
- Inputs: config `e41951ec18f0680b502b556e48a7246ec222e5189562f6e2f65dbed019778ec9`, register `1cc673a6db2efdddab0a014b923008441bd651367e14b89c7439cd6058570b70`, rr map `5dc459520e0f97f048cef7a901d1baf04391c70c6dd7b5ad4aa98b3ae8775579`, decision scan `59c313716a23ab4a4f56801bdf477a7a23f061f0d92386ee31eded9878bf1680`
- Scoring model: legacy-product; decisions root: `src`
- Constraints in the plan: exclude_paths=[], exclude_rows=['PLAN-02'], max_effort=L, min_priority=P4

## What is automated and what needs a person

- **Automated evidence**: results computed by riskrated collectors from the project's own files and from an `rr map` result. They are reproducible and say what a check saw, not that a security practice is carried out.
- **Needs human review**: every judgment clause, the part of each compiled clause the automation cannot reach (stated per clause), and every out-of-scope clause.
- **UNVERIFIED**: no practitioner has reviewed this pack. 50 mapping(s) are UNVERIFIED and 5 out-of-scope clause(s) have a PENDING approver.
- Nothing the plan generates (scaffold stubs, proposed rows or citations) is evidence.

## Summary

- Clauses: 42 (compiled 7, judgment 30, out_of_scope 5)
- Evidence state: evidence-found 1, gap 5, input-missing 1, needs-human-judgment 30, out-of-scope 5
- Plan actions: recommended 37, rejected 1

## Clauses

### PO - Prepare the Organization

PO.1: Define security requirements for software development

#### PO.1.1 Security requirements for development infrastructure and processes

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Write down what security the organisation's development infrastructure and processes must provide, and keep that list current.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Is there a maintained statement of the security requirements that the build, test, release and hosting infrastructure and the development process must meet?
- Reviewer role: security lead or engineering manager
- Look for: a security policy or requirements document for the development environment, with an owner and a review date
- Look for: evidence the document was updated after a change in tooling or threat picture
- Signs of a gap: requirements exist only for the product, none for how it is built and released
- Signs of a gap: the document is older than the last major tooling change
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| security policy or process docs: none found | gap | none | no file matching SECURITY.md, .github/SECURITY.md, docs/SECURITY.md, docs/*security*policy*... | PO.1.1.c1 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PO.1.1 (effort S)

#### PO.1.2 Security requirements for the software being developed

- Disposition: **compiled**; evidence state: **gap**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Write down the security requirements the organisation's own software must meet, and keep them current.

**Evidence found (automated):**

| Check | Result | Strength | What it found (automated) | Mapping |
|---|---|---|---|---|
| a requirements file is configured and loads | gap | none | no requirements file is configured | PO.1.2.m1 (required, UNVERIFIED) |
| a risk register is loaded and its rows are rated with a tier | ok | partial | 5 rated risk row(s), scoring model legacy-product | PO.1.2.m2 (required, UNVERIFIED) |
| locked decisions cite a requirement the requirements file defines | unavailable | none | no decisions lockfile, so no decision has a requirement link to check | PO.1.2.m3 (supporting, UNVERIFIED) |

**Gaps:** requirements_file: no requirements file is configured; requirement_links (supporting): no decisions lockfile, so no decision has a requirement link to check

**What the automation covers:** Shows that a requirements file is configured and loads, that the risk register is rated, and that locked decisions cite requirements the file defines. It does not judge whether the requirements are complete or security-relevant.

**Needs human review:** Whether the documented requirements cover the software's real security needs, and whether they are kept current as the software changes.

**Plan actions:**

- **P1** `provide_input` [recommended] Add a requirements file and set [requirements].path (effort M)

#### PO.1.3 Requirements communicated to commercial component suppliers

- Disposition: **out_of_scope**; evidence state: **out-of-scope**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Tell every third party that supplies commercial components for reuse what security requirements apply to them.

**Not assessed by riskrated.** A procurement and supplier-management activity. Nothing in the code, tests, decisions or risk register shows what was said to a supplier. (approver: PENDING - NOT YET APPROVED).

PO.2: Implement roles and responsibilities

#### PO.2.1 Roles and responsibilities across the life cycle

- Disposition: **out_of_scope**; evidence state: **out-of-scope**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Define roles, or adjust existing ones, so every part of the development life cycle has an owner, and review them periodically.

**Not assessed by riskrated.** An organisational design activity. Ownership files such as CODEOWNERS are a fact about review routing, not evidence that roles cover the life cycle. (approver: PENDING - NOT YET APPROVED).

#### PO.2.2 Role-based security training

- Disposition: **out_of_scope**; evidence state: **out-of-scope**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Give the people in secure-development roles training for those roles, and review their proficiency and the training over time.

**Not assessed by riskrated.** Personnel training records are not in the code, tests, decisions or risk register. (approver: PENDING - NOT YET APPROVED).

#### PO.2.3 Management commitment to secure development

- Disposition: **out_of_scope**; evidence state: **out-of-scope**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Get senior management or an authorising official to commit to secure development and make that commitment known to everyone with a development role.

**Not assessed by riskrated.** A governance act. No repository artefact can show it. (approver: PENDING - NOT YET APPROVED).

PO.3: Implement supporting toolchains

#### PO.3.1 Toolchain composition and integration

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Decide which tools or kinds of tool each toolchain must or should include to reduce identified risks, and how they fit together.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Is it written down which tools (analysis, testing, dependency checks, signing) each toolchain must include, tied to the risks they address?
- Reviewer role: engineering manager or build/release engineer
- Look for: a toolchain specification or CI definition that names the required checks
- Look for: a link from each required tool to a risk it mitigates
- Signs of a gap: tools were added ad hoc with no statement of what risk each addresses
- Signs of a gap: CI runs checks that are not the ones the organisation said it needs
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| CI/CD configuration: present | ok | partial | 1 file(s) found Links: `.github/workflows/ci.yml`. | PO.3.1.c1 (supporting, UNVERIFIED) |
| dependency lock files: present | ok | partial | 1 file(s) found Links: `uv.lock`. | PO.3.1.c2 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PO.3.1 (effort S)

#### PO.3.2 Secure deployment and operation of tools

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Follow recommended security practice when installing, running and maintaining the development tools and toolchains.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Are the tools and CI runners themselves deployed and maintained securely (least privilege, updated, access controlled)?
- Reviewer role: build/release engineer or platform engineer
- Look for: CI jobs run with scoped credentials and without long-lived secrets in the repository
- Look for: a process for updating the build tools and runners
- Signs of a gap: CI uses broad shared credentials
- Signs of a gap: tool versions are unpinned or never updated
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| CI/CD configuration: present | ok | partial | 1 file(s) found Links: `.github/workflows/ci.yml`. | PO.3.2.c1 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PO.3.2 (effort S)

#### PO.3.3 Tools produce artefacts of their security activity

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Configure the tools so they leave artefacts showing they took part in the secure development practices the organisation defined.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Do the tools leave retained, attributable records (run results, logs, reports) of the secure-development checks they performed?
- Reviewer role: build/release engineer
- Look for: run records or build logs kept for each release or merge
- Look for: the records identify the source revision and the check that produced them
- Signs of a gap: results exist only as transient CI console output
- Signs of a gap: records cannot be tied to a specific revision
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| a run record exists, is well formed and names the current register and config | gap | none | no run record exists | PO.3.3.c1 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PO.3.3 (effort S)

PO.4: Define and use criteria for software security checks

#### PO.4.1 Criteria for software security checks

- Disposition: **compiled**; evidence state: **gap**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Define the criteria that software security checks must meet, and track them through the life cycle.

**Evidence found (automated):**

| Check | Result | Strength | What it found (automated) | Mapping |
|---|---|---|---|---|
| the coverage gate threshold, evidence layers and scoring model are configured | ok | partial | threshold 12 gates 4 row(s) across 1 layer(s) Links: `PLAN-01`, `PLAN-02`, `SCAF-01`, `STD-01`. | PO.4.1.m1 (required, UNVERIFIED) |
| a control baseline file exists and matches the live gate settings | gap | none | no control baseline file exists | PO.4.1.m2 (required, UNVERIFIED) |

**Gaps:** baseline_current: no control baseline file exists

**What the automation covers:** Shows the coverage gate threshold, evidence layers and scoring model are configured, and that a control baseline records them and matches the live settings. It does not judge whether the chosen criteria are adequate.

**Needs human review:** Whether the criteria (threshold, layers, scoring) are the right ones for the organisation's risk appetite, and who approved them.

**Plan actions:**

- **P1** `provide_input` [recommended] Record a control baseline (`rr baseline update`) (effort M)

#### PO.4.2 Gathering and protecting information for the criteria

- Disposition: **compiled**; evidence state: **gap**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Put processes and mechanisms in place to collect and safeguard the information needed to show the criteria were met.

**Evidence found (automated):**

| Check | Result | Strength | What it found (automated) | Mapping |
|---|---|---|---|---|
| a run record exists, is well formed and names the current register and config | gap | none | no run record exists | PO.4.2.m1 (required, UNVERIFIED) |
| a control baseline file exists and matches the live gate settings | gap | none | no control baseline file exists | PO.4.2.m2 (supporting, UNVERIFIED) |

**Gaps:** run_record: no run record exists; baseline_current (supporting): no control baseline file exists

**What the automation covers:** Shows a run record exists, is well formed, and names the current config and register hashes. It does not show the record is stored somewhere tamper-resistant.

**Needs human review:** Where run records and baselines are retained, who can alter them, and for how long.

**Plan actions:**

- **P1** `provide_input` [recommended] Run the layers and write a run record (`rr run`) (effort M)

PO.5: Implement and maintain secure environments for software development

#### PO.5.1 Separate and protect development environments

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Keep each environment used in development separate from the others and protect it.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Are development, build, test and production environments separated and each protected (network, identity, secrets)?
- Reviewer role: platform engineer or operations auditor
- Look for: distinct configuration and credentials per environment
- Look for: no production data or credentials reachable from development or test
- Signs of a gap: one set of secrets or one database shared across environments
- Signs of a gap: build runners that also hold production access
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| environment and container definitions: none found | gap | none | no file matching Dockerfile, docker-compose*.yml, docker-compose*.yaml, .env.example... | PO.5.1.c1 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PO.5.1 (effort S)

#### PO.5.2 Harden development endpoints

- Disposition: **out_of_scope**; evidence state: **out-of-scope**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Secure and harden the machines developers, testers and builders use, with the effort based on risk.

**Not assessed by riskrated.** The state of people's workstations is not visible in the repository, tests, decisions or register. (approver: PENDING - NOT YET APPROVED).

### PS - Protect the Software

PS.1: Protect all forms of code from unauthorized access and tampering

#### PS.1.1 Least-privilege access to all code

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Store all code (source, executables and configuration-as-code) so only authorised people, tools and services can reach it, on a least-privilege basis.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Who and what can read and change the code repositories and build outputs, and is that limited to what each needs?
- Reviewer role: security lead or operations auditor (needs hosting-platform access)
- Look for: repository permissions reviewed, with branch protection and required review on the default branch
- Look for: service accounts and CI tokens scoped to the repositories they need
- Signs of a gap: broad write access, shared accounts or unreviewed direct pushes to the release branch
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| code ownership: none found | gap | none | no file matching CODEOWNERS, .github/CODEOWNERS, docs/CODEOWNERS | PS.1.1.c1 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PS.1.1 (effort S)

PS.2: Provide a mechanism for verifying software release integrity

#### PS.2.1 Release integrity information for acquirers

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Give anyone who acquires the software the information they need to verify it has not been altered (for example hashes or signatures).

**Judgment item (human review; riskrated gives no verdict):**

- Question: Can a recipient verify a release artefact is the one the organisation built (signature, published hash, signed provenance)?
- Reviewer role: release engineer
- Look for: published checksums or signatures for each release, and a documented way to verify them
- Look for: signing keys held under the organisation's control, with a rotation process
- Signs of a gap: releases carry no integrity information
- Signs of a gap: signing key stored where any developer or CI job can read it
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| checksum or signature files: present | ok | partial | 2 file(s) found Links: `oracle/corpus/MANIFEST.sha256`, `oracle/corpus_v2/MANIFEST.sha256`. | PS.2.1.c1 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PS.2.1 (effort S)

PS.3: Archive and protect each software release

#### PS.3.1 Archive each release and its supporting data

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Securely archive the files and supporting data (integrity information, provenance) that must be kept for every release.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Is each release, with its integrity and provenance data, archived somewhere access-controlled and retained for a defined period?
- Reviewer role: release engineer or operations auditor
- Look for: a retention rule for release artefacts and their build records
- Look for: the archive is access controlled and write-once or otherwise protected from alteration
- Signs of a gap: releases can be rebuilt only from a moving branch
- Signs of a gap: no defined retention
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PS.3.1 (effort S)

#### PS.3.2 Provenance data for release components

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Collect, protect, keep up to date and share provenance data for every component in each release, for example as a software bill of materials.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Is there a component inventory (such as an SBOM) for each release, generated by tooling and shared where appropriate?
- Reviewer role: release engineer
- Look for: a machine-readable component list produced in the release pipeline
- Look for: the list matches what was actually shipped
- Signs of a gap: no inventory, or one maintained by hand and out of date
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| SBOM files: none found | gap | none | no file matching sbom*.json, *.cdx.json, *.spdx.json, bom.json... | PS.3.2.c1 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PS.3.2 (effort S)

### PW - Produce Well-Secured Software

PW.1: Design software to meet security requirements and mitigate security risks

#### PW.1.1 Risk modelling of the software

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Use some form of risk modelling (threat modelling, attack modelling, attack-surface mapping) to assess the software's security risk.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Was the software's security risk modelled, and does the risk register reflect the result?
- Reviewer role: security architect
- Look for: a threat model or attack-surface document that predates or accompanies the design
- Look for: register rows that trace to threats the model found, with impact ratings and a named rater
- Signs of a gap: register rows were written from memory with no modelling input
- Signs of a gap: the model was never revisited after a major design change
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| threat model documents: present | ok | partial | 1 file(s) found Links: `docs/plans/08-library-threat-model.md`. | PW.1.1.c1 (supporting, UNVERIFIED) |
| a risk register is loaded and its rows are rated with a tier | ok | partial | 5 rated risk row(s), scoring model legacy-product | PW.1.1.c2 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PW.1.1 (effort S)

#### PW.1.2 Track security requirements, risks and design decisions

- Disposition: **compiled**; evidence state: **input-missing**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Keep track of, and keep current, the software's security requirements, its risks and its design decisions.

**Evidence found (automated):**

| Check | Result | Strength | What it found (automated) | Mapping |
|---|---|---|---|---|
| a risk register is loaded and its rows are rated with a tier | ok | partial | 5 rated risk row(s), scoring model legacy-product | PW.1.2.m1 (required, UNVERIFIED) |
| locked decisions cite a requirement the requirements file defines | unavailable | none | no decisions lockfile, so no decision has a requirement link to check | PW.1.2.m2 (required, UNVERIFIED) |
| a decisions lock exists and matches the scanned decisions | gap | none | no decisions lockfile exists | PW.1.2.m3 (supporting, UNVERIFIED) |

**Gaps:** requirement_links: no decisions lockfile, so no decision has a requirement link to check; decision_lock_current (supporting): no decisions lockfile exists

**What the automation covers:** Shows a rated risk register exists, that locked decisions are tracked in a lock that matches the scanned code, and that locked decisions cite requirements. It does not judge whether the risks, requirements or decisions are the right ones.

**Needs human review:** Whether the register covers the real risks, whether the decisions that matter are in the lock, and whether entries are maintained as the design changes.

**Plan actions:**

- **P1** `provide_input` [recommended] Create the decisions lock (`rr scan <root> --update`) (effort M)

#### PW.1.3 Use standard security features and services

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Where it makes sense, build in support for standard security features and services (logging, identity, access control, vulnerability management) rather than inventing proprietary ones.

**Judgment item (human review; riskrated gives no verdict):**

- Question: For security functions such as authentication, authorisation, logging and cryptography, does the software use established libraries and services rather than custom implementations?
- Reviewer role: security architect
- Look for: named, maintained libraries or platform services for each security function
- Look for: a recorded reason where a custom implementation was chosen
- Signs of a gap: custom cryptography, custom session handling or hand-rolled authentication with no recorded reason
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PW.1.3 (effort S)

PW.2: Review the software design to verify compliance with security requirements and risk information

#### PW.2.1 Design review against requirements and risks

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Have someone qualified who was not involved in the design, and/or automated checks in the toolchain, review the design against the security requirements and known risks.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Was the design reviewed by a qualified person who was not part of it, or by automated checks, against the security requirements and risk information?
- Reviewer role: security architect (independent of the design team)
- Look for: a recorded design review naming a reviewer other than the designer
- Look for: review findings and their resolution
- Signs of a gap: only the designers reviewed the design
- Signs of a gap: review happened once, before major design changes
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| design or decision records: none found | gap | none | no file matching docs/adr/*, docs/decisions/*, docs/design*, docs/*architecture* | PW.2.1.c1 (supporting, UNVERIFIED) |
| code ownership: none found | gap | none | no file matching CODEOWNERS, .github/CODEOWNERS, docs/CODEOWNERS | PW.2.1.c2 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PW.2.1 (effort S)

PW.4: Reuse existing, well-secured software when feasible

#### PW.4.1 Acquire and maintain well-secured components

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Acquire, and keep up to date, well-secured third-party components (libraries, modules, frameworks) for the software to reuse.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Are third-party components chosen with security in mind and kept patched, with a way to know what is in use?
- Reviewer role: engineering lead
- Look for: pinned dependency versions with a lock file
- Look for: an automated or scheduled process that proposes dependency updates
- Look for: a way to find all uses of a vulnerable component
- Signs of a gap: unpinned dependencies
- Signs of a gap: components abandoned upstream and still used
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| dependency lock files: present | ok | partial | 1 file(s) found Links: `uv.lock`. | PW.4.1.c1 (supporting, UNVERIFIED) |
| dependency update automation: none found | gap | none | no file matching .github/dependabot.yml, .github/dependabot.yaml, renovate.json, .renovaterc* | PW.4.1.c2 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PW.4.1 (effort S)

#### PW.4.2 In-house reusable components built securely

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Where third-party components do not meet an internal need, build and maintain well-secured reusable components in-house following the normal life-cycle process.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Are shared in-house components developed and maintained under the same secure-development process as products?
- Reviewer role: engineering lead
- Look for: shared libraries have owners, tests and a release process
- Signs of a gap: copy-pasted helper code with no owner
- Signs of a gap: shared components exempt from review and testing
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PW.4.2 (effort S)

#### PW.4.4 Verify third-party components against requirements

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Check that acquired commercial, open-source and other third-party components meet the organisation's requirements throughout their life.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Are third-party components checked against the organisation's requirements when adopted and again over their life?
- Reviewer role: security lead
- Look for: a record of the check made when a component is added
- Look for: recurring checks for vulnerabilities, licence and maintenance status
- Signs of a gap: components added with no review
- Signs of a gap: no recurring check
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| dependency lock files: present | ok | partial | 1 file(s) found Links: `uv.lock`. | PW.4.4.c1 (supporting, UNVERIFIED) |
| SBOM files: none found | gap | none | no file matching sbom*.json, *.cdx.json, *.spdx.json, bom.json... | PW.4.4.c2 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PW.4.4 (effort S)

PW.5: Create source code by adhering to secure coding practices

#### PW.5.1 Secure coding practices followed

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Follow the secure coding practices that fit the languages and environment used, so the organisation's requirements are met.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Is there a written secure-coding standard for the languages in use, and is it enforced by review or tooling?
- Reviewer role: engineering lead or security champion
- Look for: a coding standard that names the language-specific risks (injection, unsafe deserialisation, memory safety, secrets handling)
- Look for: linters or analysers configured to enforce parts of it
- Signs of a gap: no written standard
- Signs of a gap: a standard exists but no check enforces any part of it
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| linter or hook configuration: none found | gap | none | no file matching .pre-commit-config.yaml, ruff.toml, .ruff.toml, .flake8... | PW.5.1.c1 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PW.5.1 (effort S)

PW.6: Configure the compilation, interpreter and build processes to improve executable security

#### PW.6.1 Build tools with security-improving features

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Use compilers, interpreters and build tools that offer features which improve the security of what they produce.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Do the chosen compilers, interpreters and build tools provide security-relevant features (hardening flags, reproducible builds, type and bounds checking)?
- Reviewer role: build/release engineer
- Look for: a record of the toolchain choice and why it was chosen
- Signs of a gap: end-of-life compiler or interpreter versions in use
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| CI/CD configuration: present | ok | partial | 1 file(s) found Links: `.github/workflows/ci.yml`. | PW.6.1.c1 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PW.6.1 (effort S)

#### PW.6.2 Approved configurations of build tool features

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Decide which build-tool security features to use and how to configure each, then implement and keep using the approved configuration.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Is there an approved configuration for the build tools' security features, and do builds actually use it?
- Reviewer role: build/release engineer
- Look for: the configuration is in version control and used by the release build
- Look for: a change to it needs review
- Signs of a gap: release builds use locally chosen flags that differ from the approved set
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| CI/CD configuration: present | ok | partial | 1 file(s) found Links: `.github/workflows/ci.yml`. | PW.6.2.c1 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PW.6.2 (effort S)

PW.7: Review and/or analyze human-readable code

#### PW.7.1 Decide whether to use code review and/or code analysis

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Decide, per the organisation's definitions, whether code review (a person reads the code) and/or code analysis (tools find issues) will be used.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Has the organisation decided, in writing, which code must be reviewed by a person and which analysed by tools?
- Reviewer role: engineering lead or security lead
- Look for: a review policy naming which changes need human review
- Look for: the analysis tools in use and the code they cover
- Signs of a gap: review and analysis happen only by habit
- Signs of a gap: high-risk code is not distinguished from low-risk code
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| the decision scan ran over the source with no parse failure | ok | strong | 743 decision(s) in 96 file(s), none unparsed | PW.7.1.c1 (supporting, UNVERIFIED) |
| static analysis or hook configuration: none found | gap | none | no file matching .pre-commit-config.yaml, .github/workflows/codeql*.yml, .bandit, bandit.yaml... | PW.7.1.c2 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PW.7.1 (effort S)

#### PW.7.2 Perform review/analysis and triage the findings

- Disposition: **compiled**; evidence state: **gap**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Carry out the code review and/or analysis against the organisation's secure coding standards, and record and triage each finding and recommended fix in the team's tracker.

**Evidence found (automated):**

| Check | Result | Strength | What it found (automated) | Mapping |
|---|---|---|---|---|
| the decision scan ran over the source with no parse failure | ok | strong | 743 decision(s) in 96 file(s), none unparsed | PW.7.2.m1 (required, UNVERIFIED) |
| guard-shaped decisions sit inside a register row's implementation | gap | none | 83 of 83 guard-shaped decision(s) sit outside every row Links: `riskrated/assurance/baseline.py::parse_baseline::1`, `riskrated/assurance/baseline.py::parse_baseline::2`, `riskrated/assurance/baseline.py::parse_baseline::3`, `riskrated/assurance/baseline.py::parse_baseline::4`, `riskrated/assurance/baseline.py::parse_baseline::5`, `riskrated/assurance/calibration.py::load_ratings_file::1`, `riskrated/assurance/calibration.py::load_ratings_file::2`, `riskrated/assurance/calibration.py::load_ratings_file::3` (+75 more in the plan). | PW.7.2.m2 (required, UNVERIFIED) |
| a decisions lock exists and matches the scanned decisions | gap | none | no decisions lockfile exists | PW.7.2.m3 (supporting, UNVERIFIED) |

**Gaps:** guards_in_register_scope: 83 of 83 guard-shaped decision(s) sit outside every row; decision_lock_current (supporting): no decisions lockfile exists

**What the automation covers:** Shows riskrated's decision analysis ran over the source without parse failures, and which guard-shaped decisions (deny, early-return, assert) sit outside every register row. It does not show the code was reviewed against a coding standard, or that findings were triaged.

**Needs human review:** That reviews or analysis really took place against the organisation's standard, and that issues were recorded and triaged in the tracker.

**Plan actions:**

- **P2** `propose_rows` [recommended] Review guards no register row covers and add or extend rows (83 target(s), effort L)

PW.8: Test executable code

#### PW.8.1 Decide whether and how to test executable code

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Decide whether executable-code testing is needed to find vulnerabilities earlier checks missed, and if so which kinds of testing to use.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Has the organisation decided which kinds of executable testing (unit, integration, fuzzing, penetration, dynamic scanning) are required and for which risks?
- Reviewer role: test lead or security lead
- Look for: a test strategy that names the test types and the risk each addresses
- Look for: the strategy matches the evidence layers configured in the gate
- Signs of a gap: only one test type is used for every risk
- Signs of a gap: no test type exists for the highest-rated risks
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| the coverage gate threshold, evidence layers and scoring model are configured | ok | partial | threshold 12 gates 4 row(s) across 1 layer(s) Links: `PLAN-01`, `PLAN-02`, `SCAF-01`, `STD-01`. | PW.8.1.c1 (supporting, UNVERIFIED) |
| CI/CD configuration: present | ok | partial | 1 file(s) found Links: `.github/workflows/ci.yml`. | PW.8.1.c2 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PW.8.1 (effort S)

#### PW.8.2 Scope, design, perform and document testing

- Disposition: **compiled**; evidence state: **gap**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Scope the testing, design the tests, run them and document the results, recording and triaging each issue found and recommended fix in the team's tracker.

**Evidence found (automated):**

| Check | Result | Strength | What it found (automated) | Mapping |
|---|---|---|---|---|
| every register row at or above the gate threshold cites evidence in every layer | gap | partial | 1 of 4 gated row(s) lack evidence in a layer Links: `SCAF-01`. | PW.8.2.m1 (required, UNVERIFIED) |
| cited tests exist and execute the row's code (needs an `rr map` result) | gap | partial | 0 dead and 1 suspect citation(s) of 6 Links: `PLAN-02`. | PW.8.2.m2 (required, UNVERIFIED) |
| gated rows have discovered tests, not only cited ones (needs an `rr map` result) | gap | partial | 1 of 4 gated row(s) have no discovered test Links: `PLAN-02`. | PW.8.2.m3 (required, UNVERIFIED) |
| guard-shaped decisions are reached by at least one test (needs `rr map` with a lock) | ok | partial | all 0 mapped guard(s) are reached by a test; 83 not in the map's decision set | PW.8.2.m4 (supporting, UNVERIFIED) |

**Gaps:** coverage_gate: 1 of 4 gated row(s) lack evidence in a layer; citations_resolve: 0 dead and 1 suspect citation(s) of 6; rows_have_tests: 1 of 4 gated row(s) have no discovered test

**What the automation covers:** Shows which risk rows at or above the gate threshold cite tests in each layer, whether the citations point at tests that exist and execute the row's code, which gated rows have no discovered tests, and which guard-shaped decisions no test reaches. It does not show the tests are good, or that failures were triaged.

**Needs human review:** Whether the tests would actually catch a defect in the code they cover, and that issues found were recorded and triaged.

**Plan actions:**

- **P2** `fix_citations` [rejected] Review citations whose test never reaches the row's code (1 target(s), effort S); REJECTED: the cited test drives apply_plan through the CLI dispatch, which the static map cannot follow; verified by hand
- **P2** `promote_tests` [recommended] Review and promote discovered tests into these rows' audit suite (1 target(s), effort S)
- **P2** `scaffold_row_tests` [recommended] Write tests for rows with no discoverable test (1 target(s), effort S)

**Not generated at apply:**

- `fix_citations` PW.8.2:fix_citations:P2:47c343: rejected: the cited test drives apply_plan through the CLI dispatch, which the static map cannot follow; verified by hand
- `scaffold_row_tests` PLAN-02: constraint exclude_rows lists PLAN-02

PW.9: Configure software to have secure settings by default

#### PW.9.1 Define a secure default-settings baseline

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Work out how every security-relevant setting should be configured so the defaults are secure and do not weaken what the platform provides.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Is there a list of the security-relevant settings and the secure default chosen for each?
- Reviewer role: security architect
- Look for: a settings reference that marks security-relevant settings
- Look for: defaults that fail closed (deny, off, strongest option)
- Signs of a gap: defaults chosen for convenience and never reviewed for security
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| configuration reference: none found | gap | none | no file matching .env.example, config/*.example, docs/*configuration*, docs/*settings* | PW.9.1.c1 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PW.9.1 (effort S)

#### PW.9.2 Implement and document the default settings

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Ship the secure default settings and document each one for the people who administer the software.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Does the shipped software use the secure defaults, and is each setting documented for administrators?
- Reviewer role: security architect or technical writer with security review
- Look for: a test or check that the shipped defaults match the baseline
- Look for: administrator documentation listing each security setting and its effect
- Signs of a gap: shipped defaults differ from the documented baseline
- Signs of a gap: settings undocumented
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| configuration or administrator docs: none found | gap | none | no file matching .env.example, config/*.example, docs/*configuration*, docs/*settings*... | PW.9.2.c1 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for PW.9.2 (effort S)

### RV - Respond to Vulnerabilities

RV.1: Identify and confirm vulnerabilities on an ongoing basis

#### RV.1.1 Gather vulnerability reports and investigate

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Collect information on possible vulnerabilities in the software and its third-party components from acquirers, users and public sources, and investigate every credible report.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Is there an active channel for vulnerability reports and a routine for watching public sources about the software and its components?
- Reviewer role: product security contact or operations auditor
- Look for: a published way to report a vulnerability
- Look for: someone assigned to watch advisories for the components in use
- Look for: records of reports investigated
- Signs of a gap: no contact route
- Signs of a gap: reports go to a shared inbox nobody owns
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| security policy: none found | gap | none | no file matching SECURITY.md, .github/SECURITY.md, docs/SECURITY.md | RV.1.1.c1 (supporting, UNVERIFIED) |
| dependency update automation: none found | gap | none | no file matching .github/dependabot.yml, .github/dependabot.yaml, renovate.json, .renovaterc* | RV.1.1.c2 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for RV.1.1 (effort S)

#### RV.1.2 Review, analyse and test code for undiscovered vulnerabilities

- Disposition: **compiled**; evidence state: **evidence-found**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Review, analyse and/or test the software's code to find, or confirm, vulnerabilities no one has found yet.

**Evidence found (automated):**

| Check | Result | Strength | What it found (automated) | Mapping |
|---|---|---|---|---|
| guard-shaped decisions are reached by at least one test (needs `rr map` with a lock) | ok | partial | all 0 mapped guard(s) are reached by a test; 83 not in the map's decision set | RV.1.2.m1 (required, UNVERIFIED) |
| guard-shaped decisions sit inside a register row's implementation | gap | none | 83 of 83 guard-shaped decision(s) sit outside every row Links: `riskrated/assurance/baseline.py::parse_baseline::1`, `riskrated/assurance/baseline.py::parse_baseline::2`, `riskrated/assurance/baseline.py::parse_baseline::3`, `riskrated/assurance/baseline.py::parse_baseline::4`, `riskrated/assurance/baseline.py::parse_baseline::5`, `riskrated/assurance/calibration.py::load_ratings_file::1`, `riskrated/assurance/calibration.py::load_ratings_file::2`, `riskrated/assurance/calibration.py::load_ratings_file::3` (+75 more in the plan). | RV.1.2.m2 (supporting, UNVERIFIED) |
| the decision scan ran over the source with no parse failure | ok | strong | 743 decision(s) in 96 file(s), none unparsed | RV.1.2.m3 (supporting, UNVERIFIED) |

**Gaps:** guards_in_register_scope (supporting): 83 of 83 guard-shaped decision(s) sit outside every row

**What the automation covers:** Shows which guard-shaped decisions (deny, early-return, assert) have at least one test that reaches them, which sit outside the register, and whether the scan covered the source. It shows reach, not that a test would catch a vulnerability.

**Needs human review:** Whether the review, analysis and testing actually looked for vulnerabilities, and whether the tests would fail if a guard were removed.

#### RV.1.3 Vulnerability disclosure and remediation policy

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Have a policy covering how vulnerabilities are disclosed and fixed, and put in place the roles, responsibilities and processes it needs.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Is there a published vulnerability disclosure and remediation policy with named owners and target timelines?
- Reviewer role: product security contact or operations auditor
- Look for: a policy stating how to report, what happens next and expected response times
- Look for: named roles responsible for triage and fixes
- Signs of a gap: a policy exists with no owner
- Signs of a gap: response times promised but never measured
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| security policy: none found | gap | none | no file matching SECURITY.md, .github/SECURITY.md, docs/SECURITY.md | RV.1.3.c1 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for RV.1.3 (effort S)

RV.2: Assess, prioritize and remediate vulnerabilities

#### RV.2.1 Analyse each vulnerability to plan the response

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Analyse every vulnerability enough to understand its risk and plan how to remediate it or otherwise respond.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Is each known vulnerability assessed for risk (reach, exploitability, impact) before a response is chosen, and is the assessment recorded?
- Reviewer role: product security contact
- Look for: a record per vulnerability with a risk assessment and a chosen response
- Look for: the assessment links to the affected risk-register rows
- Signs of a gap: vulnerabilities are fixed or deferred with no recorded reasoning
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Facts shown to the reviewer:**

| Check | Result | Strength | What it found (fact shown to the reviewer, not a finding) | Mapping |
|---|---|---|---|---|
| a risk register is loaded and its rows are rated with a tier | ok | partial | 5 rated risk row(s), scoring model legacy-product | RV.2.1.c1 (supporting, UNVERIFIED) |

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for RV.2.1 (effort S)

#### RV.2.2 Plan and implement vulnerability responses

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Plan and carry out a response (fix, mitigation, accepted risk) for each vulnerability.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Does each vulnerability end in a recorded response, with an owner and a date, and is a deferred response an explicit accepted-risk decision?
- Reviewer role: product security contact or engineering manager
- Look for: open vulnerabilities with owners and due dates
- Look for: accepted risks signed by someone with authority
- Look for: regression tests added for fixed vulnerabilities
- Signs of a gap: old open items with no owner
- Signs of a gap: fixes shipped without a regression test
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for RV.2.2 (effort S)

RV.3: Analyze vulnerabilities to identify their root causes

#### RV.3.1 Root-cause analysis of vulnerabilities

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Analyse each vulnerability found to determine its root cause.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Is a root cause recorded for each vulnerability fixed?
- Reviewer role: engineering lead
- Look for: post-fix notes or an incident record naming the root cause
- Signs of a gap: only the symptom is recorded
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for RV.3.1 (effort S)

#### RV.3.2 Look for patterns across root causes

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Look at root causes over time for patterns, for example a secure coding practice that is not followed consistently.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Are root causes reviewed periodically for recurring patterns?
- Reviewer role: security lead
- Look for: a periodic review of root causes with recorded conclusions
- Signs of a gap: each vulnerability is handled in isolation
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for RV.3.2 (effort S)

#### RV.3.3 Eradicate similar vulnerabilities proactively

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Review the software for other vulnerabilities of the same kind and fix them, instead of waiting for external reports.

**Judgment item (human review; riskrated gives no verdict):**

- Question: After a vulnerability is fixed, is the codebase searched for the same class of defect and are the others fixed?
- Reviewer role: engineering lead or security champion
- Look for: a record of a class-wide search and its result
- Look for: a test or analyser rule that would catch the class again
- Signs of a gap: the single instance is fixed and nothing else is checked
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for RV.3.3 (effort S)

#### RV.3.4 Improve the life-cycle process after a root cause

- Disposition: **judgment**; evidence state: **needs-human-judgment**; plan status: recommended
- Paraphrase (own words, UNVERIFIED against practitioner review): Review the development process and change it where needed so the same root cause does not recur in updates or new software.

**Judgment item (human review; riskrated gives no verdict):**

- Question: Has the development process been changed in response to root causes, and is the change recorded?
- Reviewer role: engineering manager
- Look for: process or checklist changes traceable to a root cause
- Signs of a gap: the same root cause recurs in later releases
- Reviewer outcome: ____ (evidenced / partial / not evidenced / n.a.), by ____

**Plan actions:**

- **P1** `judgment_question` [recommended] Answer the judgment question for RV.3.4 (effort S)

## Not generated at apply

- PW.8.2 `fix_citations` PW.8.2:fix_citations:P2:47c343: rejected: the cited test drives apply_plan through the CLI dispatch, which the static map cannot follow; verified by hand
- PW.8.2 `scaffold_row_tests` PLAN-02: constraint exclude_rows lists PLAN-02

## Generated files (none of them is evidence)

- `apply-manifest.yaml`
- `proposals/register-proposals.yaml`
- `standards-report.md`

## Limits

- riskrated is an aid for software auditors and operations auditors. It reports coverage data and gaps. It does not certify, attest or claim that anyone complies with NIST SSDF.
- NIST states the SSDF practices are not prioritised and are not a checklist. Priorities in a riskrated plan come from the project's own impact-led risk ratings, never from the standard.
- Evidence found by an automated collector is evidence about the project's tests, register and decisions. It is not evidence that the underlying security practice is carried out.
- Dead and suspect citations come from the `rr map` result, not from the `rr check trace` gate (which runs the test collector out of process).
- Guard-shaped decisions are a code shape (a decision that raises or asserts), not a security classification.
