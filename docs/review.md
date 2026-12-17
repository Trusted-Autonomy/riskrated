# rr review: advisory per-test quality review

`rr review` asks a model, for each test a register row cites, whether the test checks what the row claims. For an engineer or auditor who wants a hint about which cited tests are weak.

Run `rr review tests --dry-run` to see exactly what would be sent. Nothing is sent or written.

**ADVISORY. Model-derived. Not evidence.** No gate reads it. It cannot satisfy a requirement, close a gap or count as independent assessment (docs/future/test-quality-model-advice.md, rules 1 to 6). Not a compliance tool. Python tests only.

Technical detail below.

## Turning it on

No `[review]` table in `riskrated.toml`: feature off, `rr review` exits 2.

```toml
[review]
backend = "decider"               # optional, default "decider"; or "typedask" or "fixture"
url = "http://127.0.0.1:8700"     # decider and typedask; loopback, plain http only
model_label = "my-model-v3"       # optional; recorded in every answer (typedask: also the model id)
serve_script = "/opt/decider/scripts/serve.sh"  # typedask only, optional; absolute path, or the
                                  # word "decider" (see below: rr starts the decider-ai server)
startup_timeout_seconds = 60      # typedask with serve_script; above 0, at most 600
                                  # (default 300 when serve_script = "decider")
max_context_chars = 6000          # 500 to 100000
timeout_seconds = 30              # above 0, at most 600
sidecar = ".riskrated/review.json"  # relative path
min_row_score = 12                # optional; rows below this score are skipped
```

Unknown keys, wrong types and bad values are errors (exit 2).

## Commands

```
rr review setup [--model ID] [--no-download] [--startup-timeout S]
rr review tests [--config] [--map] [--rows] [--dry-run] [--refresh]
rr review show [--sidecar]
rr review calibrate --labels labels.yaml --results review.json [--out] [--record]
```

Exit is 0 or 2 only, never 1: a verdict is never a finding.

| Command | Does |
|---|---|
| `setup` | needs `riskrated[decider]`. Downloads the model (unless `--no-download`), starts the built-in server on a free loopback port, asks two closed questions with known answers, stops it, prints the `[review]` table to use. Needs no `riskrated.toml`; sends no project data |
| `tests` | reviews every test cited by a row at or above the minimum score. `--dry-run` prints what would be sent; sends and writes nothing. Stored answers are reused while test source, context, question set version, model label and backend are unchanged; `--refresh` asks again |
| `show` | prints the sidecar. Marks an entry stale when the test source changed since |
| `calibrate` | compares the model's verdicts with labels a human wrote (see Calibration) |

## Three tiers, never blended

**Tier 1: deterministic facts.** Python `ast`, no model: assertion counts (`assert`, `raises`/`warns`, unittest `assert*`), how many are trivially true, whether the body has no assertion, and whether the test names the implementation file or symbol. Naming facts are **name-level only**: helpers are not followed, and naming a symbol does not show the code runs or is checked.

**Tier 2: three typed questions**, asked separately with the same context:

1. `relevance` (yes/no): does this test exercise the behaviour the risk describes?
2. `assertion_strength` (`asserts_outcome`, `asserts_weak`, `no_meaningful_assertion`).
3. `would_catch` (yes/no): if the protective behaviour were removed or broken, would this test fail?

A fixed combiner gives one verdict: `supports`, `weak`, `unclear` or `contradicts`. Rules in order: (1) not relevant and not would_catch is `contradicts`; (2) relevant, `asserts_outcome` and would_catch is `supports`; (3) would_catch yes with relevance no or `no_meaningful_assertion` is `unclear`; (4) else `weak`. All 12 combinations:

| relevance | assertion_strength | would_catch | verdict |
|---|---|---|---|
| yes | asserts_outcome | yes | supports |
| yes | asserts_outcome | no | weak |
| yes | asserts_weak | yes | weak |
| yes | asserts_weak | no | weak |
| yes | no_meaningful_assertion | yes | unclear |
| yes | no_meaningful_assertion | no | weak |
| no | asserts_outcome | yes | unclear |
| no | asserts_outcome | no | contradicts |
| no | asserts_weak | yes | unclear |
| no | asserts_weak | no | contradicts |
| no | no_meaningful_assertion | yes | unclear |
| no | no_meaningful_assertion | no | contradicts |

Verdict confidence is the **minimum** of the three answers' confidences.

**Tier 3: calibration.** See below. Tiers are shown side by side, never merged into one score.

## Confidence

Until a calibration file is referenced from the sidecar, output prints `confidence: UNCALIBRATED (the model's own number; not a probability)`. For a Decider bool answer reporting `p`, recorded confidence is `p` if `p > 0.5` else `1 - p`. Unchecked unless you ran `calibrate`; a small sample is anecdote (warning below 30 labelled tests).

## Calibration

Write `labels.yaml` by hand, one human verdict per (row, test):

```yaml
labels:
  - row: FIN-01
    test: "pytest:app/tests/test_ledger.py::test_rejects_non_positive_amount"
    verdict: supports
```

`rr review calibrate` prints accuracy, a confusion table, a reliability table (confidence bin vs observed agreement) and sample size. `--out` writes a JSON report; `--record` references it from the sidecar by relative path and sha256. Stored calibration is dropped if the model label or question set changes.

## Rules this layer obeys

1. Not in the gate path. No check imports `riskrated.review` (import-graph test and subprocess `sys.modules` test).
2. Every output carries the advisory banner.
3. Every answer records the model id (`decider:<label>` or `fixture:<label>`) and confidence.
4. An AI is never the independent party for a CRITICAL row; those rows print a note that a human independent assessor is still needed.
5. Existing deterministic outputs keep their bytes.
6. Contexts that look like they contain a secret are withheld (see Limits).

## Backends

* `fixture`: canned answers, for demos and tests. Output is stamped `FIXTURE BACKEND: the answers are canned and say nothing about these tests`.
* `decider`: talks to a TypedAsk Decider server **you operate on this machine**. Loopback only, plain http, no proxy, no redirects, a timeout, a 64 KiB response cap, strict reply validation, no retries. The core dependency is `pyyaml` only; `typed-ask` is the optional `typedask` extra. Server unreachable: the run stops, saves what it has, exits 2.
* `typedask`: the same Decider server, reached through the `typed-ask` library (`pip install "riskrated[typedask]"`, typed-ask 0.1.x from PyPI). With `serve_script` set, rr starts that script as `script MODEL PORT` (`MODEL` is `model_label`, default `decider`; `PORT` is the port in `url`, which must then carry one), waits up to `startup_timeout_seconds` for `/health`, and stops the process when it finishes. **The script runs with your privileges and `riskrated.toml` is project content: review a change to `serve_script` like code.** It must be an absolute path. Differences from `decider`: one request per question (`decider` batches the questions about a test into one), no per-option probability map for a choice answer (a yes/no map is derived from the confidence), and typed-ask's own fixed 30 s request timeout instead of `timeout_seconds`. Not run: other typed-ask backends (rules, a callable), Windows, and a real model server; the tests use a stand-in server and a stand-in script `[UNVERIFIED against a real Decider]`.
* `typedask` with `serve_script = "decider"` (the quick start: `pip install "riskrated[decider]"`, then `rr review setup`). rr starts the Decider server of the installed `decider-ai` package itself, so no project-chosen file runs: it writes a three-line launcher into a private temporary directory (mode 0700, removed when the run ends) that runs *this* Python with `-m uvicorn decider.serve:app --host 127.0.0.1 --port PORT` and `DECIDER_MODEL` set. `model_label` is then the model: a Hugging Face id (`owner/name`, default `Mapika/decider-4b`) or an absolute path to a model directory; anything else is refused. A model that is not on this machine is **not downloaded during a review**: the run stops and tells you to run `rr review setup`, which downloads it (several GB, from Hugging Face) and proves the server answers. Not supported on Windows. `DECIDER_DEVICE=cpu` (an environment variable the server reads) forces the CPU; needed on a Mac whose macOS is too old for the installed PyTorch Metal build. Run once, on one Mac (Apple silicon, macOS 14, `DECIDER_DEVICE=cpu`, `decider-4b`): `rr review setup` started the server and both test questions came back as expected, in 10 s and 6 s on the CPU. With the default device the server failed with a Metal error. `rr review tests` through this path, Linux and CUDA were not run `[UNVERIFIED]`.
* The same Decider client is used by the optional `rr draft` domain check ([domains.md](domains.md)). Checked by hand against one real local server (one model, one run).
* There is **no hosted backend**. Sending test code to a third-party service would need the data-map review in docs/data-map.md first (plan 06 gate O7 is not met).

## Limits (read before trusting any verdict)

* **A verdict can be wrong in both directions.** A model can call a weak test `supports` and a good test `weak`. The worked example shows the first case.
* Tier 1 is name-level. A test that asserts only through a helper shows "no assertion at all".
* Python tests only. Manifest-layer citations, dead citations, whole-file citations and files outside the project are listed `unreviewable` with the reason.
* Test source is truncated to `max_context_chars`; `--dry-run` shows the truncation.
* The secret scanner is best-effort pattern and entropy matching. It misses some secrets and withholds some harmless text. Not a data-loss guarantee. docs/data-map.md governs what may leave the machine.
* The `Score` schema type of TypedAsk is not used.
* **The Decider wire format was checked against one real server only** (one model, one run, by hand). An earlier version of this client did not match that server's reply format and was fixed. The `rr review` verdicts themselves were not re-measured with the real server **[UNVERIFIED]**. Confirm against your server first.

## Worked example

Scratch project, one CRITICAL row (FIN-01, score 25), two Python tests, one manifest scenario. Real output, `backend = "fixture"`.

`rr review tests --dry-run` (nothing sent or written; excerpt):

```
rr review tests: Scratch
  DRY RUN: nothing is sent and no sidecar is written

  row FIN-01 / pytest:app/tests/test_ledger.py::test_rejects_non_positive_amount
    would send to: fixture
    context: 324 chars, 324 bytes, truncated: no (limit 6000; test source 106 of 106 chars)
  row FIN-01 / functional:settlement_end_to_end
    unreviewable: layer 'validation' is a manifest layer: its scenarios are listed by a command, so there is no test source text to read
```

`rr review show` (excerpt). `test_transfer_runs` asserts nothing, yet the canned model says `supports`. Tier 1 and the note expose it:

```
  test pytest:app/tests/test_ledger.py::test_transfer_runs  [reviewed]
    tier 1 (deterministic): 0 assertion(s) (assert 0, raises/warns 0, unittest 0; 0 trivially true); no assertion at all: YES
    verdict (advisory): supports, confidence 0.90 (the lowest of the three)
    note: the model says the test asserts an outcome, but Tier 1 found no assertion in the test body (a helper may assert; check by hand)
```

`rr review calibrate` against two hand labels (excerpt):

```
sample size: 2 labelled test(s); agreement 1/2 = accuracy 50.0%
WARNING: fewer than 30 labelled tests; these numbers are anecdote, not a measured error rate
confusion (rows: human label, columns: model verdict)
                  supports         weak      unclear  contradicts
  supports               1            0            0            0
  weak                   1            0            0            0
...
  bin               n  mean conf  agreement
  0.8-1.0 (incl.)    2      0.900      0.500
```
