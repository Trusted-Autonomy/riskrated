# What ISO 26262 support would need (not built)

Short answer: six pieces of work and two things only people can supply. Today riskrated has none of the six as a finished feature. It can already find decisions in C and C++ source and trace MC/DC on the build machine ([../standards-and-choices.md](../standards-and-choices.md), "Automotive"). It makes no compliance claim and is not a qualified tool.

Everything about the standard's content below is from memory of the 2018 edition and is **[UNVERIFIED]**. The text is paid. A functional-safety practitioner must check each point against the licensed copy before anything is built on it.

## What only people can supply

| Need | Why |
|---|---|
| A licensed copy of the standard, and a functional-safety practitioner who reviews every mapping | The text cannot be copied into the repo. Pack text is paraphrase, and a paraphrase is only as good as its reviewer. Same rule as the existing packs ([../adding-a-standard.md](../adding-a-standard.md)). |
| A real automotive code base and a second rater | There is no measured miss rate for the C and C++ analyzers on production code. Without one, "found every decision" is a claim nobody has tested. |

## What would be built

| # | Work | What it means | State |
|---|---|---|---|
| 1 | **ASIL as data** | A register row says which integrity level it carries. A classification table (severity, exposure, controllability to ASIL) is data in a pack, not engine code. riskrated would not do the hazard analysis; it takes the ASIL as input. | Table-driven classification is designed in [../plans/09-standards-layer.md](../plans/09-standards-layer.md); not built. [../adding-a-standard.md](../adding-a-standard.md) lists "a way to represent ASIL levels" as missing. |
| 2 | **Obligations per ASIL** | A pack says which structural coverage each level asks for at the software unit level (statement, branch, MC/DC; strength rises with the level). A gate then picks the criterion from the row's ASIL, not from one `min_score`. | Designed ("obligations", plan 09); not built beyond two draft packs. Today the gate uses `min_score` and `--min-band` only. |
| 3 | **A pack for the software parts** | Paraphrased clauses and evidence kinds for the software unit and integration verification clauses and the supporting verification clauses. | No pack. The pack format and the `rr plan` loop exist and work for `nist-ssdf` and `owasp-api-top10`. |
| 4 | **Evidence from the target, or a justified host run** | Today the traced run builds an instrumented copy and runs your tests on the build machine. A safety case usually needs coverage on the target build, or an argument that the host run stands in for it. Two routes: (a) import a native tool's coverage report as evidence (for example the compiler's own MC/DC support, or a commercial coverage tool), with the tool and version recorded, or (b) make the probe runtime run on a target. Route (a) is smaller. | Not built. The tracer seam and `rr scans record` (external results with versions and an expiry) are the starting points. Compiler MC/DC options in recent GCC and LLVM exist **[UNVERIFIED: versions and exact flags]**. |
| 5 | **C and C++ analysis that survives real code** | Macros and `#if` variants, decisions with side effects (today marked tainted and rejected as evidence), templates, and a run on a compiler other than Apple clang. Measured against labelled real code. | Fixtures and small projects only. See [../languages.md](../languages.md) section 4. |
| 6 | **Tool qualification** | The standard's tool part asks you to classify each tool by what it could fail to detect and how likely that is, and to qualify the tool when the level needs it. That means a tool qualification plan, a validation suite, a known-bugs list, version control, and a frozen released version. The tool would be classified by a practitioner, not by this repo. | There is a plan ([../plans/07-tool-qualification-plan.md](../plans/07-tool-qualification-plan.md)) and an oracle directory. Nothing is qualified. An alpha cannot be. |

Also needed, smaller:

* **Requirements in and out.** Two-way traceability between requirement, test and code. `req` tags exist; importing from a requirements tool is not built.
* **Independence records.** Who reviewed, and how independent they are. `--reviewer` and the gap records exist; independence by level is not modelled.
* **No model as evidence.** Unchanged. A drafted row or explanation never counts.

## What to do first

[INFERENCE] Smallest useful order: 2 (obligations), then 4 route (a) (import a native coverage report), then 5 on a real code base, then 1 and 3, then 6. Items 1 to 3 need the practitioner first. No sizes are given because none were measured.

## Not run

Nothing here was run. The statements about the standard were not checked against its text.
