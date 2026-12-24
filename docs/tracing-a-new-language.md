# Tracing a new language

This is for you if you are adding a tracer for another language, so riskrated can show which condition
combinations that language's real tests exercised. A tracer is one Python module,
`src/riskrated/tracing/langs/<language>.py`, plus the small runtime file(s) that run inside the target's
tests. Nothing else in riskrated changes.

riskrated reports evidence against checks you state. It is not a compliance or certification tool.
Status: the seam is **provisional v1**. Tracers exist for Python, Rust (`cargo test`), TypeScript
(`node --test`), Go (`go test`), C and C++ (source probes), Java (Maven or Gradle, JUnit 5) and Kotlin (Gradle, JUnit 5), each run only on small fixtures; beyond that is [UNVERIFIED].

**What you write (the checklist):**

| You write | Where |
|---|---|
| (a) `rewrite`: put probes in the source, then prove the program is unchanged | the module |
| (b) `runtime`: the runtime files, pinned by SHA-256 | a directory of its own under `tracing/` |
| (c) `run_tests`: start the test runner in the sandbox, tag the current test | the module |
| (d) `collect`: read evidence back (use `jsonl.collect`, you write no parser) | the module |
| (e) `compare_runs`: identical pass/fail, plain vs instrumented (`TracerBase` has it) | the module |
| (f) the list of untraceable decisions, each with a reason | the module |
| `limits` and `how_traced` text; optional mutation hooks | the module |
| an optional extra for a parser dependency | `pyproject.toml` |
| a copy of the contract test run against your tracer | `tests/tracing/` |

**What you get for free:** resolving decisions from the lock, copying the project twice, `plan.json`, the
run record and hash bindings, the two-run protocol, flake reruns, replay of every observation against the
expression, independence pairs, qualification rules, mutation verdicts, the evidence JSON and the report.
A tracer that records badly can lose evidence. It cannot make the gate accept a vector the expression
could not produce.

**What you must guarantee (each is fail-closed; if you cannot meet one for a construct, report that
decision untraceable):**

1. Probes return the value unchanged (same type and identity).
2. Each condition is evaluated exactly once.
3. Short-circuit is preserved.
4. Side-effecting observations are tainted, never evidence.
5. Behavior preservation is checked (self-check after rewrite; line numbers stable).
6. The runtime is pinned by SHA-256 and installed only after it matches.
7. The runtime tags every observation with the current test.
8. Interleaved evaluations of one decision never merge.
9. Every error in the tracer itself fails closed, never a silent pass.
10. `how_traced` and `limits` say honestly what is and is not covered.

A language without a tracer is never a pass: its decisions report "no tracer for X: structural coverage
evidence cannot be produced; this is not a pass".

Technical detail below. Details of guarantees 1 to 10: section 3. The smallest complete reference is a
toy language in `tests/tracing/test_seam_contract.py`, which runs the real runner, gate, mutation check
and reader end to end. The TypeScript tracer (`src/riskrated/tracing/langs/typescript.py`, runtime in
`src/riskrated/tracing/hook_node/`) is a worked example of a real runtime on the JSON-lines format of
section 4. Per-language limits: `docs/languages.md`.

## 1. What is shared and what is yours

| shared, never edited to add a language | yours, one module in `tracing/langs/` |
|---|---|
| resolving decisions from the lockfile and re-deriving them from current source | (a) `rewrite`: probes into the source, with a self-check |
| copying the project twice (plain copy, instrumented copy) | (b) `runtime`: the pinned runtime files |
| `plan.json`, the run record, hash bindings, tree freshness | (c) `run_tests`: start the test runner, tag the current test |
| the two-run protocol and the flake reruns of witness tests | (d) `collect`: read the evidence back into `RunData` |
| replaying each observation against the expression (`gap.py`) | (e) `compare_runs`: identical pass/fail, uninstrumented vs instrumented |
| independence pairs per condition, required vectors, masking | (f) which decisions are untraceable, with reasons |
| qualification rules (passed in both runs, not a stub, requirement tag, flake-stable) | `run_mutant` and `mutate`: the optional mutation check |
| the mutation verdicts, the evidence JSON, the Markdown report | `test_inputs`, `environment`, `portable_settings` |

Shared code is in `riskrated/tracing/`: `runner.py`, `gate.py`, `gap.py`, `context.py`, `evidence.py`,
`mutate.py`, `report.py`. Contract types: `seam.py` and `plan.py`. Registry: `tracers.py`.

## 2. The contract

`seam.TracerSupport` is a `typing.Protocol` (checked with `isinstance` at registration).
`seam.TracerBase` supplies defaults for `validate_settings`, `portable_settings`, `compare_runs`,
`isolation_findings`, `copy_exclude`, `how_traced` and `limits`; subclass it.

```python
class TracerSupport(Protocol):
    language: str            # the LanguageSupport.language this tracer serves; one tracer per language
    tracer_id: str           # versioned id written into the run record, e.g. "rust-llvm-v1"
    runtime: RuntimeArtifact # (b) files copied to <run>/hook and pinned by SHA-256
    runner_label: str        # the test runner's name in messages: "cargo test", "vitest"
    copy_exclude: tuple[str, ...]   # extra directory names the sandbox copy must skip (target/, node_modules/)
    how_traced: str          # report text: how this language is instrumented and tagged (markdown)
    limits: str              # report text: this language's limits of the evidence (markdown bullets)

    def validate_settings(self, settings: TraceSettings) -> None
    def rewrite(self, source: str, decisions: Sequence[Decision], k_of: Mapping[str, int]) -> RewriteResult
    def mutate(self, source: str, decision: Decision, condition: str) -> str
    def run_tests(self, request: RunRequest) -> RunOutcome
    def run_mutant(self, request: MutantRequest) -> MutantOutcome
    def trace_files(self, trace_dir: Path, role: str) -> dict[str, str]
    def collect(self, run_dir: Path, record: Mapping[str, Any], role: str) -> tuple[RunData | None, list[str]]
    def test_inputs(self, sandbox: Path, traced: RunData) -> dict[str, str]
    def environment(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]
    def portable_settings(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]
    def compare_runs(self, plain: RunData, traced: RunData) -> list[str]
    def isolation_findings(self, traced: RunData, settings: TraceSettings) -> list[str]
```

### Registration

Put the module in `src/riskrated/tracing/langs/<language>.py` and define a module-level `TRACER`.
`tracers.py` imports every non-underscore module in that package the first time anything asks for a
tracer, so there is no list to edit.

* The module must import cleanly when the language's optional dependencies are absent: import them inside the methods.
* `tracers.get(language)` returns the tracer or `None`. `tracers.register`, `tracers.unregister` and `tracers.known` exist for tests.
* A language is *analyzable* (`LanguageSupport`, `docs/languages.md`) independently of being *traceable*. You add no flag: the existence of the tracer module is the flag.

### The pieces

**(a) `rewrite(source, decisions, k_of) -> RewriteResult`.** `decisions` are all the lock's decisions in
this one file (already re-derived from current source and compared with the lock). `k_of` maps decision id
to a dense integer `k` that identifies the decision in every evidence file. Return a `plan.RewriteResult`:

| Field | Meaning |
|---|---|
| `source` | the new text (or the old text when nothing was instrumented) |
| `plans` | one `plan.DecisionPlan` per instrumented decision: `k`, `decision_id`, `path`, `source_hash`, `context`, `leaves`, `tree` and the probe line range (`line_start`, `line_end`, 1-based, inclusive; the runner fills in `file`) |
| `untraceable` | decision id to a human reason, for each decision you cannot instrument faithfully (f). Those stay unmodified and the gate fails them with `not traceable: <reason>` |

* `leaves` are `Leaf(pos, cond, text)`: `pos` is the left-to-right source index of each condition occurrence; `cond` is the decision's condition id (`A`, `B`, ...).
* `tree` is a positions tree over the `pos` values that follows the **real evaluation structure**, not the normalized expression: `["c", pos] | ["not", t] | ["and", [t, ...]] | ["or", [t, ...]]`. The gate replays observations against it.
* Raise `plan.Untraceable` when a whole file cannot be rewritten safely (for example it already uses your reserved probe name); every decision in it is then reported with the message.

**The self-check is yours and is mandatory.** After rewriting, remove the probes again and require the
program to be the same program. Python compares syntax trees; a language without a convenient parser can
compare token streams with the probes filtered out. Also re-derive the decision from the rewritten text if
you can. Fail closed: if you cannot prove the rewrite preserved the program, report the decision untraceable.

**(b) `runtime: RuntimeArtifact`.** `RuntimeArtifact(source_dir, files, pinned_digest)` in `hookpin.py`.

* The files in `source_dir` are copied into `<run>/hook/` only after their digest equals `pinned_digest`. The digest is SHA-256 over, for each file in `files` in order: name, NUL byte, file bytes, NUL byte. A mismatch raises `HookPinError` and nothing runs.
* The digest is recorded as `hook_version` in the run record, written into every evidence file header (`runtime_version`), and re-checked when evidence is re-verified.
* Hard-code `pinned_digest` in your module and keep a test that fails, printing the new value, when a runtime file changes (see `tests/tracing/test_cli_config_hook.py` for the Python one).
* A compiled runtime (Rust, C) ships its source or a build recipe as the runtime files and builds it inside the sandbox. The pin covers what you ship, and the build must be deterministic enough that you can say what was run. [UNVERIFIED] how a compiled runtime should be pinned beyond its source.

**(c) `run_tests(request) -> RunOutcome`.** Run the language's test runner inside `request.sandbox` (a
copy of the project; the original is never touched), under `request.settings.timeout_seconds`, in a
scrubbed environment (drop anything that could inject code: preload variables, startup hooks, option
variables of the test runner).

* Use `proc.run_process(command, cwd, env, timeout, log_path)`: it kills the whole process group on timeout, when the command exits (children it left running) and when rr is interrupted, and writes output to `<run>/logs/<role>.log`.
* Return `RunOutcome(exit_code, seconds, command, timed_out)`. `command` is stored in the run record, so it must contain no absolute local paths.

`RunRequest` carries: `settings`, `project_root`, `sandbox`, `run_dir`, `runtime_dir` (the digest-checked
copy, `<run>/hook`), `trace_dir` (`<run>/traces`, where the runtime must write), `run_id`, `role`, `mode`,
`plan_hash`, `plan_path`, `manifest_path`, `args` and an optional `executable` override.

* `role` is `plain`, `traced` or `rerun-<n>`.
* `mode` is `seam.MODE_PLAIN` (uninstrumented copy: record results only, no probes) or `seam.MODE_TRACE`.
* `args` is `settings.test_args` for a full run, or the exact test ids of a flake rerun, as your runtime names them.

`seam.trace_env(request)` returns the neutral half of the launch contract, which every runtime reads:

| variable | meaning |
|---|---|
| `RR_TRACE_MODE` | `plain` or `trace` |
| `RR_TRACE_DIR` | directory the runtime writes its evidence files into |
| `RR_TRACE_RUN_ID` | run id; goes into every file header |
| `RR_TRACE_ROLE` | `plain`, `traced`, `rerun-<n>`; goes into every file name and header |
| `RR_TRACE_SANDBOX` | the sandbox root; evidence paths are relative to it |
| `RR_TRACE_PLAN_HASH` | (trace mode) digest of `plan.json`; goes into the header |
| `RR_TRACE_PLAN` | (trace mode) path of `plan.json` |
| `RR_TRACE_MANIFEST` | (trace mode) path of `instrumented/manifest.json` (file name to SHA-256) |

Add your own language variables (a search path, a library path) on top.

**(d) `trace_files(trace_dir, role)` and `collect(run_dir, record, role)`.**

* `trace_files` returns file name to SHA-256 for every evidence file of `role`. The run record lists them; a file that is unlisted, missing or whose hash differs is rejected.
* `collect` reads and verifies the files into `evidence.RunData` and returns `(data, problems)`. Any problem makes the whole run untrustworthy and fails the gate.
* For the format in section 4 use `jsonl.list_trace_files` and `jsonl.collect(run_dir, record, role, tracer_id=...)`. Python uses its own older per-process JSON file (`evidence.load_run`).

**(e) `compare_runs(plain, traced)`.** The suite must pass uninstrumented, and every test must have the
same outcome in every phase in the instrumented run, with the same exit status. `TracerBase` implements
this with `seam.compare_outcomes(plain, traced, runner_label=...)`. Override only to add language-specific findings.

**Mutation (optional but wired).**

* `mutate(source, decision, condition)` returns the source with `condition` negated everywhere it occurs in `decision`, and no probes. Raise `Untraceable` if no faithful mutant exists.
* `run_mutant(MutantRequest)` runs the named tests against it and returns a `MutantOutcome`: `MUTANT_KILLED` (a test failed), `MUTANT_SURVIVED` (all passed), `MUTANT_ERROR` (the runner itself failed; not a kill). A timeout counts as killed, with a note.

**Other methods.**

* `test_inputs(sandbox, traced)`: relative path to SHA-256 of the test files and test configuration used. They are bound in the run record; a later change makes the evidence stale.
* `environment(settings, project_root)`: toolchain facts (versions, platform).
* `portable_settings`: `settings.to_json()` with absolute local paths made portable.
* `validate_settings`: raise `ConfigError` for options it cannot use.
* `isolation_findings(traced, settings)`: facts only your language has (Python: an unexpected `sitecustomize`); return `[]` otherwise.

### Settings

`[tracing].language` (or `rr trace run --language`) picks the language of a run: one language per run.
Decisions of another language in the same lock are reported "not traced in this run" and fail; run again
with the other language.

* Free-form per-language options live in `[tracing.options.<language>]` and arrive as `settings.options["<language>"]`; validate them in `validate_settings`.
* A Python run's record is byte-for-byte what it was before the seam existed: `language` and `options` are written only when not the defaults, and the record names the tracer (`"tracer": {"language": ..., "id": ...}`) only for non-Python runs.
* When stored evidence is loaded again, the named tracer must be installed with the same `tracer_id`, or the load fails closed.

## 3. Guarantees

### What the shared gate guarantees (you can rely on these)

1. **Replay.** Every recorded observation is replayed against `DecisionPlan.tree`. One whose condition order, set of conditions or outcome does not match is rejected and counted; it never becomes a vector. Tainted observations are never used.
2. **Real, passing, qualifying tests only.** A test supplies a vector only if it passed in the traced and the uninstrumented run, is not a generated scaffold stub, carries a requirement tag for the decision (unless the run states otherwise), and gave the same observation on every flake rerun.
3. **Identical results.** The uninstrumented run must pass and each test must have the same outcome in the instrumented run.
4. **Evidence is bound.** Every file is listed with its hash in the run record and bound to the run id, role, tracer id, runtime version and plan hash; sources and test files are bound to the tree. A stale, copied, truncated or foreign file fails the gate.
5. **The file was loaded.** A decision passes only if its instrumented file was reported loaded from the sandbox copy (a `loaded` line), whether or not evaluations were recorded for it.
6. **Fail closed on anomalies.** A probe or outcome without a started evaluation, or a probe from an unexpected site, is counted and fails the gate. A file modified after it was loaded fails it. A missing tracer, an untraceable decision, a lock that no longer matches the source, or a missing pair all fail.
7. **Independence pairs, required vectors, masking and mutation verdicts** are computed in shared code from the decision's expression, not from anything the runtime says about coverage.

The gate does **not** guarantee: that the tests assert anything (the mutation check is the evidence for
that); that the recorder was honest (hostile test code that can rewrite the evidence directory or patch the
runtime is out of scope, signing is a later phase); or anything about code outside the instrumented decisions.

### What the tracer must guarantee

Each is a fail-closed obligation. If you cannot meet one for a construct, report that decision untraceable.

1. **Probes return the value unchanged.** Same type and identity. A probe never converts, copies or stringifies it.
2. **Each condition is evaluated exactly once.** The probe wraps the original sub-expression. It must not re-evaluate it, evaluate it before or after the original would have, or evaluate it a second time to read it.
3. **Short-circuit is preserved.** If the language skips the right operand, the instrumented program skips it too, at the same points. A probe must not turn a lazy operator eager. A condition that did not run is absent from the observation (the gate treats it as unknown).
4. **Side-effecting observations are tainted.** When reading a condition's truth value for the record could change behavior (Python: `__bool__` of a custom object whose value escapes), either do not read it and mark the observation tainted, or read it only where the program reads it anyway. Tainted observations are written with `!<reason>` (section 4) and are never evidence. A decision that is only tainted evaluations fails.
5. **Behavior preservation is checked.** The self-check in (a). Keep line numbers stable where your language reports them (stack traces, `assert` messages). Do not rewrite code the lock does not name.
6. **The runtime is pinned.** `RuntimeArtifact` with a hard-coded digest, installed only after it matches. No network, no download of runtime code at test time.
7. **The runtime tags every observation with the current test** (see "Per-test tag" in section 4). If it cannot tell which test it is in (a background thread, a shared worker), the observation is tagged `<outside-test>` or counted as an anomaly, never guessed.
8. **Evaluation identity.** Two interleaved evaluations of one decision (recursion, threads, async tasks, a re-entrant call from within a condition) must not merge into one record. Key the in-progress record by the evaluation (frame, task or thread), or count `interrupted-evaluation` and drop it.
9. **Fail closed on every error in the tracer itself.** A rewrite that cannot be proven, a runtime that cannot write, a test runner that crashes, a timeout, a missing evidence file: each becomes a finding, never a silent pass and never an exception that hides the other decisions.
10. **Do not widen what is called traced.** `how_traced` and `limits` must say what is and is not covered for your language (source level versus machine level, macros, generated code, what the probes cannot see). The report prints them next to the verdict.

The shared limit text also says probe call sites are checked. If your runtime cannot check where a probe
is called from (the Python runtime inspects the caller frame), say so in `limits`.

## 4. Evidence format for non-Python runtimes: `rr-trace-jsonl-v1`

Written by the runtime, read by `jsonl.collect`. JSON lines, so a runtime with no JSON library beyond
string concatenation can write it and a crash loses at most the last line. Provisional v1.

### Files

One file per **process**, named `process-<role>-<worker>-<pid>.jsonl`, in `RR_TRACE_DIR`.

* `<role>` is `RR_TRACE_ROLE`; `<worker>` is a short label without `-` (`main`, `w1`); `<pid>` is the OS process id (or any unique integer).
* The run record lists each file with its SHA-256.
* Files are UTF-8 and every line ends with `\n`. Keys may appear in any order; unknown keys are ignored; numbers are integers.

### Lines

The file is: one `header`, any number of fact lines, one final `end`.

```json
{"t":"header","schema":"rr-trace-jsonl-v1","run_id":"<RR_TRACE_RUN_ID>","role":"<RR_TRACE_ROLE>","tracer_id":"<tracer_id>","runtime_version":"<runtime digest>","plan_hash":"<RR_TRACE_PLAN_HASH, or \"\" in plain mode>","worker":"main","pid":4242}
{"t":"loaded","files":["src/rules.toy"]}
{"t":"test","test":"tests/cases.toytest::allow_both","file":"tests/cases.toytest","req":["REQ-1"],"mcdc":[],"scaffold_marker":false,"scaffold_sentinel":false}
{"t":"obs","test":"tests/cases.toytest::allow_both","k":0,"token":"0T,1T>T","count":1}
{"t":"result","test":"tests/cases.toytest::allow_both","xfail":false,"phases":{"setup":"passed","call":"passed","teardown":"passed"}}
{"t":"anomaly","name":"probe-without-start","count":1}
{"t":"modified","files":["src/rules.toy"]}
{"t":"end","exit_status":0,"lines":5,"digest":"<sha256 hex>"}
```

| line | fields | meaning |
|---|---|---|
| `header` | `schema`, `run_id`, `role`, `tracer_id`, `runtime_version`, `plan_hash`, `worker`, `pid` | first line; must equal the run record's run id, this role, the tracer's id, the pinned runtime digest, and the plan hash (`""` for `plain`), else the whole file is rejected as foreign or stale |
| `loaded` | `files` | sandbox-relative POSIX paths of instrumented files the runtime saw loaded (required for the "file was loaded" guarantee) |
| `test` | `test`, `file`, `req`, `mcdc`, `scaffold_marker`, `scaffold_sentinel` | metadata per test: its source file, requirement tags, vector tags, whether it is a generated scaffold stub |
| `obs` | `test`, `k`, `token`, `count` | `count` evaluations of decision `k` with this token during `test` (one line per evaluation with `count: 1`, or aggregate) |
| `result` | `test`, `xfail`, `phases` | outcome per phase (`setup`, `call`, `teardown`: `passed`, `failed`, `skipped`, ...); a test passes only if all three are `passed` and it is not `xfail` |
| `anomaly` | `name`, `count` | a runtime-detected oddity. `probe-without-start` and `outcome-without-start` (a probe fired outside a started evaluation) and `probe-from-unexpected-site` fail the gate; use `interrupted-evaluation` for a dropped re-entrant evaluation |
| `modified` | `files` | instrumented files whose bytes changed after they were loaded (a runtime that can detect it reports it; it fails the gate) |
| `end` | `exit_status`, `lines`, `digest` | last line. `lines` is the number of lines before it. `digest` is the SHA-256 (hex) of the exact bytes of every line before it, newlines included. `exit_status` is the test runner's exit status as the runtime knows it |

`k` is the decision's `DecisionPlan.k`. Test ids are whatever the runner calls a test; they must be stable
across runs (flake reruns select tests by them) and the same id in the plain and the traced run.

### Observation token

`<pos><T|F|?>[,<pos><T|F|?>...]>(T|F|?)[!<taint>[+<taint>...]]`, for example `0T,1F>F` or `2T>T!truthiness`.

* A condition record is its `pos` (from the plan's leaves) and its value, in **the order the conditions were evaluated**. A condition that short-circuited away has no record.
* After `>` comes the outcome of the whole decision. `?` means the value could not be read without side effects.
* `!<taint>` marks the observation tainted (never evidence); several taints join with `+`.
* Each `pos` may appear once per observation. The gate replays the token against the plan's tree and rejects it if the order, set or outcome differs.

### Per-test tag

Every `obs` is filed under the test that was running when the decision was evaluated:

| Filed under | When |
|---|---|
| the test's id | evaluations during the test body |
| `<id>@setup`, `<id>@teardown` | fixtures and hooks around it: recorded, never count for the test (they match no `result`) |
| `<outside-test>` | anything between tests |
| `<collection>` | while the runner discovers tests |

A runtime without the setup / body / teardown distinction files everything under the test id and says so
in `limits`.

### Processes, threads, forks

* **One file per process.** A runtime that forks or spawns children that keep running instrumented code must have each child open its **own** file with its own header (new `pid`) and its own `end`. A child that writes into the parent's file, or runs instrumented code without the runtime, is what the two-run comparison catches (the outcome differs); do not paper over it. A test runner with worker processes (a controller plus workers) writes one file per worker, and the controller writes `result` lines too; the same test reported by two processes must agree on phases, or the gate marks it conflicting.
* **Threads and tasks.** Writes from several threads must not interleave inside a line: serialize with a lock (or one writer thread) and write whole lines. The "current test" is process-wide unless the runner gives threads their own; evaluations on a thread that outlives its test are mis-attributed unless you key them. Follow tracer guarantee 8. [UNVERIFIED] how this holds for any real multithreaded runtime; the toy runtime is single-threaded.
* **Merging.** The reader sums `count` across files and lines, unions `loaded` and `modified`, collects every `exit_status`, and counts processes.

### Flush, crash and size

* **Flush every line**, or at least before the next test starts and at exit. Use unbuffered or flush-per-line writes; do not rely on an exit hook that a kill skips.
* **Write `end` on the way out**, including on a failing run. A file with no valid `end` line (killed, crashed, lost the buffer) is **truncated**: the reader still merges its complete lines so the report can show what was seen, but it reports a problem and the gate fails. A trailing partial line is the same. The one exception is a process the project lists in `[tracing] force_terminated` (a test kills it on purpose): for a file that has no other problem, `jsonl.collect` still merges the complete lines, drops the half line, and returns the file in `RunData.ignored` instead of a problem; a stale entry is a gate finding. Nothing for a new tracer to implement: it comes with `jsonl.collect`.
* **Never skip the digest.** An `end` whose `lines` or `digest` do not match the bytes before it, a second `end`, or data after `end` rejects the whole file.
* **Size limits** (enforced by `jsonl.collect`): at most `jsonl.MAX_LINE_BYTES` (1 MiB) per line and `jsonl.MAX_FILE_BYTES` (64 MiB) per file; a larger file is refused outright. Write one `obs` line per distinct `(test, k, token)` with a `count`, not one per evaluation. A runtime that cannot bound its output should stop recording, emit an `anomaly`, and still write `end`. [UNVERIFIED] the limits were chosen, not measured against a large real suite.
* **No repair.** A line that is not valid JSON, has the wrong shape, or is of an unknown type rejects the rest of that file with a problem.

## 5. Writing the tracer

1. **Analyzer first.** The language needs a `LanguageSupport` (`docs/languages.md`) and a lock, so `rr scan` knows its decisions.
2. **Create `src/riskrated/tracing/langs/<language>.py`**: subclass `TracerBase`, set `language`, `tracer_id`, `runtime`, `runner_label`, `how_traced`, `limits`, and implement the methods of section 2. End with `TRACER = <Name>Tracer()`.
3. **Write the runtime** (a small file, no dependencies where the language allows) in a directory of its own under `src/riskrated/tracing/`, and declare a `RuntimeArtifact` with a hard-coded digest. Keep a test that fails, printing the new digest, when a runtime file changes.
4. **Use the shared reader**: `trace_files` is `jsonl.list_trace_files`, `collect` is `jsonl.collect`.
5. **Ship an optional extra** for a parser dependency in `pyproject.toml`; the core dependency stays `pyyaml`. Import the dependency inside the methods, so `import riskrated.tracing.langs.<language>` works without it.
6. **Copy the contract test.** `tests/tracing/test_seam_contract.py` shows each obligation as a test: a passing run, a missing vector, an untraceable decision, a forged observation re-sealed with a valid hash (caught by the replay), a truncated file, a tampered or foreign file, a modified runtime refused, the mutation check, and the missing-tracer message. Run the same scenarios against your tracer with your language's tiny project.
7. **Write down the limits** in `limits` and in a section of `docs/languages.md`, and mark anything you did not run `[UNVERIFIED]`.

### The reference example: the toy tracer

`tests/tracing/test_seam_contract.py` implements a complete tracer for a toy language: rule lines
`rule NAME: a and b or not c` in `.toy` files, tests as `test NAME [REQ-1]: allow(active=1, admin=0) == 0`
lines in `.toytest` files. Its parts map one to one onto the contract:

| Part | What it does |
|---|---|
| `ToyTracer.rewrite` | wraps each rule as `@k( ... )` and each identifier as `@k.pos:ident` (`rule pick: @1(@1.0:a or (@1.1:b and @1.2:c))`), builds the `DecisionPlan` and positions tree, reports a rule that uses an `io_*` condition as untraceable, self-checks by stripping the probes and comparing with the original text |
| `TOYRUN` (written to a runtime directory and pinned by `_pin`) | a standalone script that evaluates the rules with short-circuit, records `(pos, value)` per probe, aggregates a token per evaluation, and writes the `rr-trace-jsonl-v1` lines with a flushed write per line and a final `end` line carrying the digest |
| `ToyTracer.run_tests` | launches that script in the sandbox with `trace_env(request)` and a scrubbed environment |
| `ToyTracer.collect` | `jsonl.collect`; `compare_runs`, `isolation_findings` and `portable_settings` are the `TracerBase` defaults |
| the test | registers a fake `LanguageSupport` and the tracer, calls the real `trace_run`, and asserts the shared gate passes, fails a missing vector, rejects forged, truncated and foreign evidence, refuses a modified runtime, and runs the mutation check. No Python-specific code is involved on the gate's side |

## 6. What this seam does not do

* It does not make a tracer correct. [UNVERIFIED] that a runtime can meet guarantees 1 to 8 for every construct. Each tracer must list the constructs it declares untraceable (the Rust, TypeScript, C and C++ ones do, in `docs/languages.md`, and have been run end to end on small fixtures only).
* It does not change what the gate accepts as evidence for Python: Python runs are byte-identical to before (checked against fixture runs, with the run id the only difference).
* It makes no claim of compliance, certification or tool qualification. The evidence is for an auditor to read next to the requirement and the tests.
