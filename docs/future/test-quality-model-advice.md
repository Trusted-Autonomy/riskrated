# Per-test "is this test reducing risk?" with TypedAsk: partly built as `rr review`

**Status.** The core of this idea is now built as `rr review` (docs/review.md): an opt-in,
advisory layer with a Tier 1 deterministic fact set, three typed model questions per test, a
deterministic combiner, a versioned sidecar and a calibration command. A `fixture` backend and a
loopback-only `decider` backend exist. The `decider` wire format is unverified against a real
server. The rest of this page is the original design and rules, kept as the reference they were
built against.

**Still not built:**

* A hosted backend (plan 06 gate O7 is not met: no data-map review for sending test code out).
* Human override beyond editing the labels file used for calibration.
* Showing the sidecar in the standards report (for example under PW.8.2).
* Test bodies in languages other than Python.
* Any use of TypedAsk `Score` schemas.

The wording below describes the idea as first written, before the build.

## The idea

Today riskrated reports test *coverage*: which register rows cite tests, whether the citations
resolve, which tests reach which code (`rr map`). It says nothing about test *quality*: a test can
execute a function and assert nothing that would catch a defect in it. The owner's wish is to ask,
per test, a bounded question such as "Is this test reducing risk for the row it is cited under?",
and to report coverage **plus** quality.

[TypedAsk](https://github.com/Trusted-Autonomy/typed-ask) is a bounded typed question API: the
caller supplies a question and a response schema (yes/no, or a choice from a fixed set) and gets a
typed answer with a confidence value, instead of free text. Trusted Autonomy already uses it this
way in its `decision_reviewer`, which asks "Does this diff look safe to commit?" against a
`DecisionSchema::YesNo` schema. The same shape fits here: one test body, the code it covers and the
row's description in; yes/no (or a small choice such as `reduces_risk | executes_only | unclear`)
and a confidence out.

## What a result would look like

Per test cited by or discovered for a gated row, an advisory record:

* the question and schema version, the test id, and the row id;
* the answer and the confidence the API returned;
* the model id and the TypedAsk version that answered, and the digest of the exact inputs sent;
* a clear label that the record is advisory and was produced by a model.

Reports would show it next to coverage ("3 cited tests; 2 judged `reduces_risk`, 1 `executes_only`,
all advisory") and the standards plan could use it as one more input when ranking which tests to
review first.

## Boundary rules (plan 06, the LLM layer, and the owner's rules)

Rules 1 to 4 restate [plan 06](../plans/06-llm-layer.md) and the owner's stated boundary (plan 06
keeps the model layer entirely outside the gate path, logs the model id, and revalidates on any
model, prompt or schema change; the owner added that an AI is never the independent party for a
CRITICAL row). Rules 5 and 6 are this page's own additions. They are fixed before any
implementation, and any implementation must be rejected if it breaks one:

1. **Never in the gate path.** No gate (`rr check coverage`, `rr check trace`, the decision gates,
   `rr plan check`) reads a model answer. A gate result must not change depending on whether the
   quality pass ran, or what it said.
2. **Advisory only.** The answer can order a reviewer's queue or add a note to a report. It cannot
   satisfy a requirement, count as coverage, or close a gap.
3. **Record the model id and the confidence** with every answer, so a report can be re-examined
   later and a change of model is visible.
4. **An AI is never the independent party for a CRITICAL row.** Where the register requires a second,
   independent assessor for a CRITICAL row, a model answer does not fill that role.
5. **Deterministic outputs stay deterministic.** The model-derived section is separate from, and
   does not change the bytes of, the existing deterministic outputs (map, plans, reports); it is
   opt-in and clearly labelled.
6. **No secrets or customer data are sent.** What is sent (test body, code under test, row text)
   would be reviewed against the project's data rules before the feature is enabled.

## What would have to be decided before building it

* Where TypedAsk runs (its own service, or in-process) and who operates it.
* A calibration set: a sample of tests labelled by humans, so the answer's usefulness and its error
  rate are measured before any report shows it. Without one, the confidence value is not evidence
  of anything.
* How the result is stored and versioned (a sidecar file keyed by test id, row id, test source
  digest and model id).
* How a human overrides it.
* What a project that does not want a model in the loop sees (the default: nothing).

## Where it would plug in

Next to `rr map`, which already knows which tests reach which rows: a separate opt-in command
would read the map, ask the question per test, and write a sidecar. The standards layer could show
the sidecar in the report under the evidence for PW.8.2 as clearly labelled advisory context. None of
this exists; the standards plan and report today use coverage facts only.
