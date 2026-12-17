# Standards, packs, and why NIST SSDF first

A standard pack lets riskrated recommend what to cover for a standard, then report evidence against each clause. For an engineer or auditor using a pack or reviewing the shipped ones.

Run `rr plan recommend --standard nist-ssdf`, edit the plan it writes, then `rr plan check`, `rr plan apply`, `rr report --standard nist-ssdf`. A standard is a data pack (YAML), described below.

It does not certify, attest, or say anyone complies with anything. Nothing it generates is evidence.

riskrated reports evidence against checks you state. It is not a compliance or certification tool. Status: **provisional v1** (`schema_status: provisional`). Shipped packs are `unreviewed-draft` (see [What is UNVERIFIED](#what-is-unverified)).

Technical detail below.

## The shipped packs

| Pack | Clauses | Disposition | Status |
|---|---|---|---|
| `nist-ssdf` (NIST SP 800-218 v1.1) | 42 | 7 compiled, 30 judgment, 5 out of scope, 0 undisposed | unreviewed draft, 50 mappings UNVERIFIED |
| `owasp-asvs` (ASVS 5.0.0; package `riskrated-owasp`, CC BY-SA 4.0) | 345 | 0 compiled, 345 judgment | unreviewed draft, 347 context mappings UNVERIFIED; written by an AI from the source, then checked by a script for ids, size and copied wording only |
| `owasp-api-top10` (2023; package `riskrated-owasp`, CC BY-SA 4.0) | 10 | 1 compiled, 9 judgment | unreviewed draft, 15 mappings UNVERIFIED |
| `soc2-tsc` (AICPA 2017 Trust Services Criteria, revised points of focus 2022; all 61 criteria) | 61 | 3 compiled, 46 judgment, 12 out of scope, 0 undisposed | unreviewed draft, 82 mappings UNVERIFIED; written by AI agents from the source, then checked by a script for ids, size and copied wording only; not reviewed by a SOC 2 practitioner. Mostly organisational, and a SOC 2 Type 2 report is about a period; see Non-claims in the pack |
| `gdpr` (Regulation (EU) 2016/679, selected articles) | 54 | 9 compiled, 42 judgment, 3 out of scope, 0 undisposed | **proof of concept, untested beyond invented examples**; unreviewed draft, 43 mappings UNVERIFIED; clause ids checked against an unofficial transcription only, not EUR-Lex; not reviewed by a data protection officer or counsel |

The `owasp-asvs`, `owasp-api-top10` and `soc2-tsc` counts come from `rr check standard` (2026-12-17; the API Top 10 on 2026-12-13). Both OWASP packs are kept: ASVS is the verification standard, the API Top 10 the risk list. The `owasp-api-top10` counts repeat the first chapter (`rr standard show`, 2026-11-22). The rest of this page is about `nist-ssdf`. Its compiled clauses: PO.1.2, PO.4.1, PO.4.2, PW.1.2, PW.7.2, PW.8.2, RV.1.2.

## The loop

```
rr scan decisions + rr map -> rr plan recommend --standard nist-ssdf   (writes riskrated.plan.yaml)
a person edits the plan: reject an action (with a reason), exclude a clause, add an action, set constraints
rr plan check    schema, nothing silently dropped, every rejection explained, hash recorded
rr plan apply    scaffold stubs + PROPOSED register rows and citations + a standards report
rr report --standard nist-ssdf
```

The edited plan feeds the next generation: a rejected action generates nothing, a constraint shrinks the output. [validation](validation/) holds a real run on this repository. A run on a non-public code base was also made; its records are not in this repository.

Per clause the plan holds the evidence found (with a strength), the gap, recommended actions, a priority, and `status: recommended`.

### What cannot happen

* The register is never edited. `apply` writes proposals to a separate file, each `status: proposed`, `evidence_status: not-evidence`.
* Nothing generated is evidence. Scaffold stubs use the not-satisfying marker: the coverage gate treats each as unfilled, and the stub fails if run. No gate reads the proposals or the plan.
* The report says "evidence against" per clause, never *compliant*, and marks what needs human review.
* A plan edit cannot silently drop a clause, change a disposition, or edit recorded evidence without `rr plan check` noticing (limits: see Known limits). `apply` and `report` run the check first.
* Priority is the project's own impact-led rating (CRITICAL to LOW becomes P1 to P4). A guard in no register row is HIGH (P2) until rated. The standard never sets priority: NIST says SSDF practices are not prioritised.

## What a standard pack is

A pack is **data only** (YAML, no code), strictly validated, hashed by canonical content, versioned:

```
src/riskrated/standards/packs/nist-ssdf/
  pack.yaml            identity, edition, source, review status, practice groups, non-claims
  constitution.yaml    the clause ledger
```

`rr check standard <id>` loads it fail-closed: unknown or duplicate keys, an unsupported `schema_version` and any ledger problem are errors. `rr standard list` and `rr standard show <id>` print what is shipped. The pack sha256 is recorded in every plan and report, so a plan made against one pack version is refused against another.

### The constitution and the clause ledger

For SSDF a clause is a task id such as `PW.8.2`. Every clause has **exactly one** disposition:

| Disposition | Meaning | Carries |
|---|---|---|
| `compiled` | automated checks give *partial evidence* | `mappings` to real collectors (a `required` one at minimum) |
| `judgment` | a person assesses it; riskrated asks and shows context | a `rubric`, optional context mappings |
| `out_of_scope` | riskrated does not assess it | a `reason` and an `approver` |

`rr check standard` fails on no disposition, two, an unknown one, a dropped or invented id (checked against `source_inventory`), or a mapping to a missing collector.

`compiled` does not mean "checked fully". It is evidence of a riskrated check on the register, tests and decisions, never that the practice is carried out.

## Why NIST SSDF first

* **Free and public.** No purchase or licence. The pack still only paraphrases, plus a letters-only fingerprint of each official statement.
* **About software practice.** Building, testing, releasing and patching are what a register, tests, decisions and gates can evidence.
* **Both audiences.** Software auditors ask whether code and tests back the stated risks; operations auditors ask about release integrity and vulnerability response.
* **Not a certification scheme.** No certificate to imply.
* **Unordered.** NIST says the practices are not ranked, so the project's risk ratings drive priority.

## Why not the others first

| Standard | Why not first |
|---|---|
| ISO 26262 (automotive) | Paid text; depends on ASIL decomposition and a safety case; needs a safety practitioner |
| IEC 62304 (medical device software) | Paid text; tied to ISO 14971 and device classification; invites a claim this tool must not make |
| DO-178C (airborne software) | Paid text; certification-authority process, per-level coverage objectives; needs a DER-level reviewer |
| PCI DSS | Controlled by a standards council with its own assessor model; mostly infrastructure |

SOC 2 is done as `soc2-tsc` (above). The rest cost money or are controlled, need a practitioner to review mappings, and would be mostly `judgment`.

## Automotive (ISO 26262): what you can run today

There is **no ISO 26262 pack and no automotive profile**. The standard is paid, depends on an ASIL
rating and a safety case, and needs a safety practitioner to review any mapping. It is on the
planned list. riskrated is not a
qualified tool under ISO 26262 and makes no claim of compliance.

What does apply today is the structural-coverage part. As I recall it, ISO 26262 part 6 asks for
statement, branch and MC/DC coverage at the software unit level, with MC/DC recommended most
strongly at the top integrity level (ASIL D). **[UNVERIFIED: from memory of the 2018 edition; the
text is paid and I did not check it. Confirm with your safety practitioner.]**

```
pip install '.[c]'                                  # or [cpp]; run from a checkout, riskrated is not on PyPI
rr scan decisions src --languages c                 # the decisions and the vectors a test set must show
rr scan --update . --include 'src/**/*.c' --languages c --reviewer you
rr trace run --language c                           # your build and test command, on the host
rr trace check
```

Use the default, **masking MC/DC**. `--criterion unique-cause` is available, but C short-circuits `&&`
and `||`, so for `(a && b) || c` it reports no unique-cause pair for `a` and `b` (run on 2026-11-29).
That is a fact about the language, not a tool fault. If your safety plan requires unique-cause,
take that to your practitioner before using this tool.

### What masking and unique-cause mean in riskrated

These are this tool's own definitions. ISO 26262 does not name either term **[UNVERIFIED: the text is
paid and I did not read it; it asks for MC/DC and leaves the variant to you]**. Take the definitions
here to your safety practitioner; do not assume they match another tool's.

* A **vector** is one assignment of the conditions, each `T`, `F` or `U` (`U` = not evaluated because an earlier operand decided the result).
* **Masking** (default): a condition has a pair when two vectors differ in it, the outcomes differ, and every other condition either has the same value in both or is `U` in at least one of them.
* **Unique-cause**: a condition has a pair only when every condition is evaluated in both vectors and only the target differs. Under short-circuit evaluation some conditions have no such pair, and the tool reports "NO PAIR" with the reason.

Example, run on a C file with `(a && b) || c` (2026-12-14). Masking gives four vectors: `T T U -> T`,
`T F T -> T`, `T F F -> F`, `F U F -> F`; each of `a`, `b`, `c` has a pair (`a`: v1 with v4, where `b`
and `c` are `U` or equal). Unique-cause gives two vectors, a pair for `c` only, and
`NO PAIR for A` and `NO PAIR for B`: every pair that flips them leaves another condition unevaluated.
Unique-cause here is stricter than a truth-table definition: that one ignores short-circuiting and
would find a pair for `a` and `b`, while this tool requires every condition to have actually been
evaluated in both vectors. How riskrated's masking relates to the masking that CAST-6 and
commercial tools accept is **[UNVERIFIED]**: I did not compare it with any other tool.

Counting differences: identical condition text in one decision is one condition, so
`(a && b) || (!a && c)` has 3 conditions, not 4, and a repeated `volatile` read becomes `A and A`
with no volatile warning. The vector count can differ from a tool that counts each occurrence.

Limits that matter for automotive:

* **No statement or branch coverage.** ISO 26262 part 6 asks for those too **[UNVERIFIED]**. riskrated measures neither. A single-condition `if (x)` is not a decision, so it gives no evidence at all. Get statement and branch coverage from another tool.
* **Host build, not the target.** The traced run compiles an instrumented copy of the source and runs your tests on the build machine. It does not measure the binary on the ECU or object-code coverage. Out of scope: MCU and cross-compiled targets, bare-metal, RTOS tasks, tests that run only on hardware (HIL), and linking source MC/DC to the shipped binary. If your tests run only on the target, riskrated has nothing to run. The build is your own command (`make` or CMake was not run **[UNVERIFIED]**).
* **Macro-heavy code cannot go green.** A decision in a macro body, an `assert(...)`, an `ALL_CAPS(...)` operand, stays red in the trace gate, and the gate has no waiver (a merged `ok = a && b; if (ok)` is traced when the read is provably the next use). See [languages.md](languages.md) section 4.
* **Read before the preprocessor.** Macro bodies and every `#if` branch are read as written and marked. It is not a MISRA check and has no types.
* **Side effects.** A decision containing a call or `++` is marked tainted and is not accepted as evidence.
* **Small fixtures only.** The C and C++ analyzers were tried on author-labelled files and tiny projects, with no measured miss rate.
* **No tool qualification, and nothing depends on an ASIL.** The [tool-qualification plan](plans/07-tool-qualification-plan.md) is a plan, not a delivered kit: the per-release evidence bundle and the independent oracle it describes are not delivered (no code in `src/` produces the bundle, and a generated report carries no bundle, problem-report log or "not independent" label). The plan does not cover C or C++ at all (its component table lists the gate, solver, Python, Rust and TypeScript analyzers and the tracer).

## What is UNVERIFIED

Everything a practitioner has not signed off. In `nist-ssdf`:

* all 50 mappings;
* every paraphrase and judgment rubric (written by the maintainers);
* the five `out_of_scope` decisions (approver `PENDING`);
* pack `status: unreviewed-draft`.

Checked: an AI agent (not a human practitioner) matched the 42 task ids and practice names against Table 1 of the NIST PDF. `rr check standard nist-ssdf --passages <file>` re-checks ids and statement fingerprints against passages extracted from a copy of the PDF by [validation/nist-ssdf-source-check](validation/nist-ssdf-source-check/extract_passages.py). That proves ids and wording match, not that a mapping is good.

Draft-pack plans and reports carry a warning. `rr check standard --require-approved` fails an unreviewed pack; use it in CI after sign-off.

## Known limits

* Collectors give evidence about riskrated checks, not practices. Passing every compiled clause says nothing about the 30 `judgment` clauses.
* Dead and suspect citations come from an `rr map` result, not the `rr check trace` gate. A static map cannot see a test that reaches code through CLI dispatch.
* Guard detection is a heuristic. Early-return denials are not guards, and single-condition guards are not scanned.
* Plan hashes catch accidental edits only: anyone who can run the tool can edit evidence and recompute them. A forged plan is caught by `rr plan check` re-deriving evidence (give it `--config` and `--map`): ids must equal a fresh recommendation, or the plan fails (unchanged project) or is flagged stale (changed project; `--strict` and `apply` fail it). Without the project it only cross-checks evidence against the pack.
* A plan names its standard only by id. The pack is the shipped one with that id, or the directory given with `--pack-dir`.
* Without an `rr map` result the test-link collectors report `unavailable` and the plan says to run one. Without `--map` the plan is smaller, not an error.
