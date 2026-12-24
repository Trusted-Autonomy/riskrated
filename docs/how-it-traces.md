# How RiskRated traces real test runs

`rr trace run` tells you which condition combinations your real tests produced, and which are missing.
It is for you if you ran `rr scan` and now want to know whether your tests actually cover each decision.
Run it after `rr scan --update`:

```bash
rr trace run --project .
```

It does not: certify anything, accept waivers (a missing pair always fails the gate), or produce a
risk score. riskrated reports evidence against checks you state. It is not a compliance,
certification or tool-qualification tool. Status: every schema here (`rr-trace-evidence`,
`rr-trace-run`, `rr-trace-process-v1`, `rr-trace-mutation-v1`, the `[tracing]` table) is **provisional v1**.

What it measures: for each in-scope decision, whether every condition has an independence pair (two test
runs that differ in that condition alone and flip the outcome) made of vectors from real, passing tests.

How it works, in six steps:

1. It reads the decisions from the lock (`riskrated.decisions.lock.json`).
2. It copies your project to a temp dir. Your original tree is never changed.
3. It rewrites the in-scope decisions in the copy so each condition reports the value it evaluated to.
4. It runs your tests in the copy, tagging each observation with the running test.
5. It runs the same suite on an untouched copy. Pass/fail per test must be identical.
6. The gate checks, independently of the recorder, that every condition has a pair from qualifying tests.

"No-waivers mode" (in the gate output) and "this wave" (in reasons) mean the same thing: in this
release a missing pair or an untraceable decision fails and no record can excuse it, with one
exception: a SQL predicate the database evaluates can be waived with a dated, signed-off record
(section 6, "Waiving a database-evaluated decision"). If a run
fails in the plain pass, the cause (for example `No module named pytest` when `rr` uses an interpreter
without your test dependencies) is only in `.riskrated/evidence/<run>/logs/plain.log`; pass
`--python PATH_TO_VENV_PYTHON` and read that log first.

Technical detail below. This page describes the **Python tracer** (plan phase 4, no-waivers wave,
`docs/plans/04-mcdc-verification.md`). Other languages share the runner, gate, evidence record and
report (sections 4 and 5) and differ in how they instrument and run tests; see section 9 and
`docs/tracing-a-new-language.md`. Where this page says "pytest", "Python" or "CPython", it means the
Python tracer. A trace is evidence against the criterion for the tests that ran, not a pass of anything.

Evidence it works on a real codebase: a run on a non-public backend service code base [raw record withheld: derived from a non-public codebase].

## 1. The short version

`rr scan` (see `docs/how-it-scans.md`) tells you which condition vectors *should* be exercised. `rr trace`
finds out which ones *were*.

* It records "test T produced vector V of decision D".
* It checks that every condition has an independence pair made of vectors from real, passing, non-stub, non-flaky tests.
* It requires identical pass/fail per test with and without instrumentation.

## 2. How code is instrumented

| Topic | What happens |
|---|---|
| Which decisions | those in the lock, after the lock's scope and `source_hash` are re-checked against the files the tracer sees. A decision whose source no longer matches its lock entry is reported and fails |
| Text splicing, not re-printing | the tool edits the *text* of the copied source: a probe call around each condition and one around the whole decision, nothing else. Line numbers, comments and formatting stay, so tracebacks point at the right lines |
| Behavior preserved, and checked | probes return their argument unchanged. Where a decision is only consumed as a truth value (`if`, `while`, `assert`, ternary test, comprehension filter, match guard) the probe evaluates the truth value **exactly once** and returns that `bool`, so a side-effecting `__bool__` runs the same number of times. Where the decision's *value* escapes (`return a or b`, `f(a and b)`) the original object is returned untouched; its truthiness is recorded only for plain built-in types. For any other type the observation is *tainted* and never evidence |
| Self-check on every rewrite | all probe calls are stripped from the rewritten file and the result must be the *same syntax tree* as the original (`ast.dump` equality). The decision is re-derived from the rewritten text and its hash compared to the lock. A rewrite that cannot prove both is refused and the decision is untraceable |
| The runtime | one small stdlib-only file plus a pytest plugin, copied into the evidence directory and pinned by SHA-256 (also hard-coded in the tool). A modified copy is refused |

Example:

```python
if account is None or account.status != "active":
# becomes (branch context):
if __rr_rt__.ob(3, __rr_rt__.cb(3, 0, account is None) or __rr_rt__.cb(3, 1, account.status != "active")):
```

**Untraceable decisions fail closed with a reason.** In this wave:

* chained comparisons in the few Python places where no temporary variable can be added (a comprehension's iterable, a class body, a lambda default, annotations, f-strings, type aliases);
* assigned booleans merged across two statements (except when the read is provably the next use: Python, Rust, TypeScript, Go, Java, Kotlin, C, C++);
* multi-`if` comprehension filters;
* decisions the analyzer marked unanalyzable;
* a decision where a literal operand was folded away together with a non-literal operand it swallowed (`a and (b or True) and c`: `b` is in no condition of the lock). The reason says the condition is not one of the lock's conditions and mentions the folded literal. Plain literal operands (`a and True`, `a ?? ''`) are traced, see "Literal operands the scan folded away" in section 4;
* files that already use the reserved name `__rr_rt__`.

They show in the report as "not traceable" and the gate fails them. There is no waiver route, except
for SQL predicates (next paragraph).

**SQL predicates** (`sql-where`, the `::sql` ids) are untraceable with the machine code
`database-evaluated`, stored in the run record (`targets.<id>.untraceable_code`) and in the
evidence JSON (`untraceable_code`). Only this code can be waived: see section 6.

A chained comparison (`0 <= percent <= 100`) is traced since 2026-12-16: each link is one condition and
a temporary variable keeps the middle operand evaluated once, in order, with the original
short-circuit (tests: `tests/tracing/test_e2e_chain.py`).

For C and C++ a decision inside a macro, an `assert(...)` or an `ALL_CAPS(...)` operand stays red with
no waiver; firmware with many of them cannot reach a green traced gate.

A merged `ok = a && b; ... if (ok)` is traced at the assignment (Python, Rust, TypeScript, Go, Java, Kotlin, C, C++; since
2026-12-16) when the tracer proves from the source that the read is the very next thing that runs. The probes
record the vector and the value assigned there, which is what the read sees. An odd number of `!`/`not` records
the negated outcome. Other merged shapes stay red ([languages.md](languages.md) section 4).

## 3. How a test is tied to a vector

1. The pytest plugin sets "the current test" (its node id) at the start of each test's **call** phase.
2. Each probe records `(position, truth value)` of a condition in the current frame's evaluation record. When the decision's outcome probe fires, the record is closed and stored as one token such as `0T,1F>F` ("condition 0 true, condition 1 false, outcome false") under the current test.
3. Evaluations are keyed by *(frame, decision)*, so recursion, generators and coroutines each get their own record. Evaluations during fixture setup or teardown are filed under `<node>@setup` / `<node>@teardown` and **never** count for the test.
4. After the run the **gate rebuilds the vector itself**: it replays the token against the decision's expression tree (and/or/not with short-circuit rules). The recorded condition order, the set of conditions and the outcome must match the replay; short-circuited conditions become `U` (unknown). A token that does not replay (wrong order, missing or extra condition, wrong outcome, tainted) is *rejected* and counted. So a recorder bug can lose evidence but cannot invent a vector the expression could not produce.

### Who may call the probes (what is and is not defended)

Probe calls are ordinary Python calls through a builtin named `__rr_rt__`, so test code can call them
too. Three layers limit that:

| Layer | What it does |
|---|---|
| Call-site check | the runtime is configured from `plan.json` (verified against `RR_TRACE_PLAN_HASH`) with, per decision, the instrumented file and its lines. Every probe checks the caller's frame: the code object's file (resolved) must be that file and the current line inside that decision's lines. Any other caller is dropped, counted as `probe-from-unexpected-site`, and the gate fails with a finding |
| Loaded-file requirement | a decision cannot pass unless its instrumented file was actually loaded from the sandbox copy, even if evaluations were recorded for it |
| Hidden runtime | the plain run never imports the runtime or sets `__rr_rt__`; in the traced run the runtime module is removed from `sys.path` and `sys.modules` after setup, so `import riskrated_trace_runtime` fails |

**Not defended:** test code that deliberately builds a frame that looks like the instrumented site (for
example compiling its own code under the instrumented file name and line numbers), or reaches the runtime
through interpreter internals, can still author vectors. Hostile test code that rewrites the evidence
directory is out of scope (section 5). These checks stop careless or naive forgery and make it visible.
They are not a defence against an adversary who controls the tests.

## 4. What "covered" means

A condition is **covered** when two vectors form an independence pair for it and each vector came from a
qualifying test. Pair rules are in `docs/how-it-scans.md` section 3 (masking by default, unique-cause if
the lock says so; a short-circuited condition counts as unknown on that side), plus a completion witness:
the two vectors must be completable to two full evaluations that differ only in that condition and
reproduce both outcomes. The pair check is tested against the independent brute-force oracle in
`tests/decisions/`.

A test **qualifies** to supply a vector only if all of these hold:

| rule | why |
|---|---|
| it passed in the traced run **and** the uninstrumented run | LIB-34: a test that fails or behaves differently when instrumented is not evidence |
| it is not a generated scaffold stub (`riskrated_scaffold` marker, or the "not satisfying" sentinel in its body) | stubs are placeholders |
| it carries `@pytest.mark.req("<id>")` matching one of the decision's lock `requirement_ids` (unless the run used `--allow-untagged-tests`, which the report states) | ties the evidence to a requirement |
| it gave the same observation on every flake rerun and its pass/fail never varied | LIB-31: a flaky test never supplies a pair. The witness tests (the first qualifying test per vector of a pair) are rerun `flake_reruns` times, alone, traced |
| the vector came from a single evaluation | no stitching of two partial evaluations |

Not enough:

* a citation of the decision or vector in a comment, test name, docstring or tag;
* executing a vector without the test passing;
* a generated stub;
* a disposition record: gap-disposition files only *annotate* a missing pair. A `waived` kind is rejected in this wave and a missing pair fails.

### Literal operands the scan folded away

`rr scan` removes literal operands from a decision (`a ?? ''`, `x or {}`, `cond && 'text'`; `docs/how-it-scans.md` section 4.1), so the lock's conditions and required vectors are over what is left. The probes still wrap every operand in the source, literals included, and the replay checks the source's own evaluation tree. The gate then **projects** each observation onto the remaining conditions before it matches vectors and independence pairs:

* The literal is dropped from the vector. `a ?? ''` observed as `a` null, default taken, is the vector `A=F`.
* A recorded literal must equal its folded value. `x or {}` folds `{}` to false; an observation that records it true (or `cond && 'text'` with `'text'` false) contradicts the scan. That is an **internal fault**: the decision fails, the reason and the gate findings start `INTERNAL FAULT` and name the decision id, and no observation of that decision is used as evidence. It is not counted as an ordinary rejected observation.
* The projected outcome is the folded expression evaluated on the remaining conditions. For a literal default (`a ?? ''`) the source outcome is always true, so the gate uses the folded one: `A` true means a real operand was selected, `A` false means the default was used. Without a default the folded and the source outcome must agree, else it is an internal fault.
* The projection comes from the record the scan stored: the `folded_operands` of the lock entry (part of `source_hash`) and the same folding code the scan ran. A lock whose hash no longer matches the code is refused as drift (`the decision in the source no longer matches the lock`, or the rewrite's `source_hash` check), never projected. Editing a folded literal in the code is that drift.
* A missing vector is named over the remaining conditions only: `condition A: no independence pair`, required vector `A=F -> F`.

Plan documents (`plan.json`) carry the literal as a leaf with an empty `cond`, a `const` value and, for a dropped default, `default: true`. Plans of decisions without folded literals are byte for byte what they were.

Checked by `tests/tracing/test_folded_operands.py`: Python, TypeScript, Go, Rust and C end to end with real test runs (complete tests pass, a missing vector fails and is named, a forged contradicting observation fails loudly); every tracer's rewrite and the gate's projection on invented sources, including Java and Kotlin. A live Java or Kotlin run of a folded decision is `[UNVERIFIED]` (no JRE or Kotlin toolchain where this was written).

The gate passes a decision only if **every** condition has a pair, no required observation is tainted,
the decision is traceable, and (when mutation is mandatory for it) the mutation check ran and every
mutant was killed. It passes the run only if every in-scope decision passes and the two runs agree.

### Two runs (LIB-34)

The **plain** run executes the suite on a second copy with no probes and no plugin recording. The
**traced** run executes the instrumented copy.

* For every test the outcome in each phase must be identical.
* The plain run's exit status must be 0 and the traced exit status must equal it.
* Any difference fails the gate and names the test.
* Tests that start a subprocess or fork are the common cause: the child runs the instrumented module without the runtime, fails with `NameError`, and the mismatch turns the run red instead of silently dropping evidence.

### Mutation check (LIB-33: executed is not asserted)

A vector can be *executed* by a test that never checks the result. `rr trace run --mutation all|listed`
(or `rr trace mutate --decision ID`) builds, per decision, one mutant per condition with that condition
negated (`(not (cond))`, no probes), and reruns the exercising tests in the sandbox.

* **killed**: a test fails (or the run times out).
* **survived**: everything still passes. A survivor fails a decision for which mutation is mandatory, with "executed but not asserted".
* The operator is small and deterministic (negate one condition). There is no equivalent-mutant analysis, and a value-context negation changes the value's type.

## 5. Evidence and tamper checks (LIB-32)

Each run writes a self-contained directory under `.riskrated/evidence/<run-id>/`:

```
run-record.json        what ran, bound to inputs (git sha, lock, config, test files, sources, hook, tool)
plan.json              the decisions instrumented, with the position tree of each
lock.json              the lockfile the run used
hook/                  the exact runtime + plugin that ran
instrumented/          the rewritten sources + manifest of their hashes
traces/process-*.json  one file per pytest process: results, markers, raw observations
junit-*.xml, logs/     raw pytest output of every run
mutation/*.json        mutation results (optional)
trace-evidence.json    the gate's analysis (rr-trace-evidence, provisional v1)
report.md              the human-readable report
```

`rr trace check` re-evaluates a stored run against the *current* tree and fails closed when the lock,
tracing config, git HEAD or tool/hook version changed since the run, or when **any file of the project
copy** the tests ran in was changed, added or removed. The run record binds a SHA-256 of every file in
that copy (tests, conftests, helper modules, data, configuration, sources; `binding.tree`). Files outside
the project (installed packages, the interpreter) are not bound. `rr trace report` makes the same tree
check, so a changed tree can never be re-reported as PASS.

A trace file is rejected when it is not listed in the run record, its hash differs, its own binding digest
does not recompute, or its run id, role, hook version or plan hash differs from the record. Flake state is
recomputed from the verified rerun files, never read from a stored summary.

**Sandbox safety.** The sandbox copy contains no symlinks (file links become copies; a link to a
directory outside the project, or looping onto it, is refused). Every write into it is re-checked to be a
non-symlink path under the sandbox, so instrumenting or mutating never writes through to the target tree.
Lock entry paths must be relative POSIX paths without `..`; the lock is rejected otherwise.

**`.git` is not copied.** The sandbox copy leaves out `.git` (and `.venv`, `node_modules`, caches), so a test that
runs `git` (a build stamp from `git rev-parse`, a `git diff` check) fails in the copy and the plain run fails
with `the suite does not pass uninstrumented`. `[tracing] copy_git = true` copies `.git` into both sandboxes
(default `false`). The copy is a plain copy of the directory: tests that write to the repository write to the
copy, never to yours. `.git` stays out of the tree digests, so a new commit does not make a record stale.
A `.git` that is a file (a linked worktree) is copied as that file and still points at the original repository `[UNVERIFIED]`. The setting is written to the run record only when `true`.
When the plain run fails, the finding names the failing tests (up to 10, then `and N more`) and, with `copy_git` off, says that tests which read git state need `[tracing] copy_git = true`; with it on, it only points at `logs/plain.log`. `rr` cannot tell that a failure came from git state, so the hint is advice, not a diagnosis. The plain pass must still pass before anything is traced: `copy_git` changes what the sandbox holds, never that rule. A copied `.git` is copied in full into each of the two sandboxes (a 6 GB `.git` costs about 12 GB of disk for the run).

**Processes a test run leaves behind.** Each test run (plain, traced, each rerun) starts in its own process group. When the runner exits, times out or `rr trace run` is interrupted (Ctrl-C, SIGTERM, SIGHUP), the whole group is killed, so a stand-in daemon a test started and never stopped (a failed assertion before its `kill()`) does not outlive the run. A process that starts its own session or process group is out of reach and stays.

**A test that kills a process it started (`force_terminated`).** A process the instrumented code runs in
(a daemon, a server a test starts) writes its own trace file and closes it with an `end` line when it
exits. If a test kills it, the file has no `end` line, and the gate fails with `trace file ... has no end
line`. That stays the default, for the plain reason that rr cannot tell a kill the test meant from a crash
or a lost write. When the kill is the point of the test, say so in `riskrated.toml`:

```toml
[tracing]
force_terminated = [
  { process = "worker_daemon", reason = "the restart test kills the worker it starts" },
  { test = "tests::kill_*",    reason = "these tests SIGKILL a child" },
]
```

* Each entry needs a `reason` and exactly one of `process` or `test`; both are `fnmatch` patterns. Anything
  else in the entry, a missing reason or a bad type is a config error (exit 2) that names the entry.
* **`process`** is matched against the worker name in the file name `process-<role>-<worker>-<pid>.jsonl`,
  which is what the finding prints. For Rust it is the executable's name (`worker_daemon` for
  `src/bin/worker_daemon.rs`). A trace file does not name the test that started the process, so this is the
  key to use for a daemon.
* **`test`** is matched against the test ids that the file's own lines name (`<outside-test>` is not one).
  The file is covered only if it names at least one test and every test it names matches. A process that
  records under no test cannot be reached this way; use `process`.
* **What it changes.** A covered file with no `end` line, or with a half-written last line, is no longer a
  finding. It is a note in the report and in `trace-evidence.json` (`force_terminated.ignored`):
  `ignored: force-terminated (<reason>): process `x`, 4 trace files (traced 1, rerun-1 1, ...); 12 complete lines kept as evidence; 1 half-written last line dropped`.
  The complete lines before the kill are still read and still count; the half-written line is dropped
  (the reader discards it with or without an entry). The Rust runtime writes a process's observations only
  when it exits, so a killed Rust process leaves its header and nothing else: it adds no evidence and no
  decision can pass on it. [UNVERIFIED] for the other runtimes on a real kill; the reader itself is tested with
  cut files for all of them.
* **What it does not change.** It covers only the missing `end` line and the half-written last line of the
  file. A malformed or edited file, a file of another run, a hash mismatch, a file that has an `end` line
  with trailing data, an untraceable or tainted decision, a missing independence pair, a failing test and a
  differing exit status all stay findings. A process that writes its `end` line (it exited, even with an
  error) is not touched. A process that crashes cuts its file the same way a kill does, so an entry for
  `worker_daemon` also covers a crash of `worker_daemon`: name only processes you kill on purpose.
* **A stale entry is a finding.** An entry that covered no file in any role of the run
  (`stale-force-terminated: ... matched no cut-short trace file in this run`) fails the gate, so entries
  are removed when the kill goes away and cannot be left to hide a later one. An entry counts as used when
  it covers a file in the traced run or in any rerun; a process that sometimes exits cleanly makes the
  run where it did fail on the stale entry.
* The entries are part of the settings stored in the run record, so adding one after a run is refused
  like any edited setting; run again. They apply to the JSON-lines runtimes (Rust, Go, TypeScript, Java and
  Kotlin, C and C++). The Python tracer writes one file at the end of the process, so a killed Python
  process leaves no file and there is nothing to cover.
* There is no marker in the test source (no pytest marker, no Rust attribute): the config is the one place
  that lists them, so a reviewer reads the list in one diff.

**Portable evidence.** `run-record.json`, `plan.json` and `traces/process-*.json` do not record local
absolute paths (project root, interpreter, sandbox and junit locations are tokens or names).

* **The raw pytest output is not scrubbed:** `logs/*.log` and `junit-*.xml` are verbatim and contain what pytest prints, such as `rootdir: /abs/path` and file paths of the copy. Treat them as local artifacts when sharing evidence.
* Pass `--python` to `rr trace mutate` when the stored interpreter name is not on `PATH`.
* After a run, `rr scan --check .` also reads `.riskrated/evidence/` (scan does not skip it); pass `--include` for your own source. For C and C++ also keep evidence outside the project with `rr trace run --evidence-dir`.

**What this does not do:** the bindings are SHA-256 digests, not signatures. They catch stale, copied and
accidentally or carelessly edited evidence. They do not stop someone who can rewrite the whole evidence
directory consistently. Signing evidence is a later phase.

## 6. Commands

```
rr scan --update ROOT --include GLOB          # make/refresh the decisions lockfile first
rr trace run --project P [--lock L] [--python PY] [--pythonpath src] [--flake-reruns N]
             [--mutation off|all|listed] [--mutation-decision ID] [--allow-untagged-tests]
             [--dispositions FILE] [--timeout S] [-- <pytest args>]
rr trace check  [--run DIR]     # re-evaluate the latest (or a given) run against the current tree
rr trace report [--run DIR]     # regenerate report.md / trace-evidence.json from the stored run
rr trace mutate --decision ID   # run the mutation check on a stored run
```

| Exit code | Meaning |
|---|---|
| 0 | gate passed |
| 1 | gate red |
| 2 | error (missing record, bad config, unusable evidence) |

Configuration is the `[tracing]` table of `riskrated.toml`: `lock`, `test_args`, `python`, `pythonpath`,
`copy_exclude`, `copy_git`, `flake_reruns`, `require_req_tag`, `mutation`, `mutation_decisions`, `timeout_seconds`,
`dispositions`, `allowed_sitecustomize`, `evidence_dir`, `force_terminated`. Every key except `force_terminated`
can be overridden on the command line.
The effective settings are stored in the run record, so a loosened run stays visibly loosened in its
report. The criterion comes from the lock, not from `[tracing]`.

### Waiving a database-evaluated decision

The trace gate reads the same dispositions file as `rr scan`, `rr check authz` and
`rr check mutation` (`riskrated.dispositions.json`, `[tracing] dispositions = "..."` or
`--dispositions FILE`; format in `docs/how-it-scans.md` 5.4). Its key is
`<decision id>#trace:database-evaluated`. No command writes the record; a failing decision's reason
prints the key and the `source_hash` to use. Write it by hand:

```json
{"gap": "app/queries.py::active_licenses::sql1#trace:database-evaluated",
 "kind": "waived",
 "register_row": "REQ-1",
 "reviewer": "ana",
 "date": "2026-12-21",
 "independence": "did not write the query",
 "justification": "row filter is covered by the database integration suite",
 "expires": "2027-03-01",
 "source_hash": "c198867f088e"}
```

The `reviewer` is the approver and `justification` the reason. A waiver is accepted only when all of
these hold; otherwise the decision fails with the finding named here.

| Rule | Finding when broken |
|---|---|
| the decision exists in the run's lock; a record for one that does not is an orphan | `orphaned-disposition` (gate-level) |
| the decision is untraceable with code `database-evaluated`: not a traceable one, not one untraceable for another reason, not another `#trace:` class | `invalid-disposition` |
| `reviewer`, `date`, `independence`, `justification`, `register_row`, `expires` and `source_hash` are present, dates are ISO (`YYYY-MM-DD`), one record per decision | `invalid-disposition` |
| `expires` is no more than 180 days after the day the gate runs (`MAX_WAIVER_DAYS`) | `invalid-disposition` |
| `expires` is not in the past; the gate re-reads the file on every `rr trace check`, so a waiver ends on its date without a new run | `expired-waiver` |
| `source_hash` is a prefix (8+ hex digits) of the decision's current hash in the lock; editing the predicate changes the hash, so the waiver is stale until a person re-reviews and re-waives | `stale-waiver` |

The register row is not looked up in a register by the trace gate (`rr scan --check` does that for
its own records). Mutation checks do not run for a waived decision. A decision that is waived shows
in the report and the JSON as `WAIVED (database-evaluated) until YYYY-MM-DD: <justification>`; the
gate prints `decisions: N passed, M waived, K failed`, the evidence JSON has `summary` with the three
counts, and the gate exits 0 when nothing else fails. A valid waiver excuses its own decision only.
`rr scan --check` ignores `#trace:` records (they are not orphans there).

`rr ci pr`: any dispositions file named by `[ci.scan]`, `[tracing]`, `[authz]` or `[mutation]` is a
gate-control file, so a pull request that edits it blocks every unaccepted finding as touched
(`docs/ci/rr-ci.md`). The PR comment and `ci-result.json` list the `waived` records the change adds
or extends (a new key, a later `expires`, a new `source_hash`) as `new waivers: N`. Reviewers
should require a code owner on the dispositions file. The reviewer name is self-declared and not
authenticated. [UNVERIFIED: no pipeline run against a hosted pull request]

### A `sitecustomize` in the traced interpreter

Python runs `sitecustomize` (and `usercustomize`) at start-up, before pytest and before riskrated's
hook. Code there could change what the tests do, so a run that loaded one fails the isolation check
and names the file. Stock Debian and Ubuntu Python loads `/usr/lib/python3.12/sitecustomize.py`
(a link to `/etc/python3.12/sitecustomize.py`, which installs the apport crash hook when apport is
present). Run on 2026-12-19 in `ubuntu:24.04`: `/usr/bin/python3` loads it, and so does a venv made
with `python3 -m venv` from it, so a venv does not help there.

Default: refuse, and print the file plus the line that allows it. riskrated does not allow a system
`sitecustomize` automatically. The check compares paths, not contents; a file in a root-owned
directory is not safe from a root CI job, and an automatic allowance would also hide a changed
file. Two ways out:

```toml
[tracing]
allowed_sitecustomize = ["/usr/lib/python3.12/sitecustomize.py"]   # after reading the file
```

or point the tracer at an interpreter that loads none: python.org, `uv python install`, pyenv or
the `python` Docker image (`[tracing] python = "PATH"` or `--python PATH`).

## 7. What it cannot see

| Limit | Detail |
|---|---|
| source level only | what is traced is the Python source of the instrumented *copy*, not the code that ships (the shipped bytecode is compiled from the original text). Compilation, optimization and anything outside the instrumented modules are not covered. The report says "source-level" |
| only what the tests drive | a decision no test reaches has zero evaluations and fails with a message saying whether the file was ever loaded from the sandbox copy (a shadowing installed copy of the package is a classic cause) |
| concurrency | threads are attributed to whichever test is globally "current". A background task or thread that outlives its test can be mis-attributed to the next. Async code works (keyed by the coroutine's frame) with the same background-task caveat |
| subprocesses and forks | not traced; tests that rely on them fail the result comparison rather than silently losing evidence |
| custom truthiness | in a value context only built-in types are recorded (section 2) |
| merged assigned booleans whose read is not the next statement (any language), multi-`if` comprehension filters, chained comparisons in a few Python positions | not traceable; no waiver, so the gate stays red until the source is rewritten |
| statement or branch coverage | not measured at all: only condition combinations of compound decisions |
| mutation report for a decision no test executed | the mutation section says no test exercised it, but the "why this decision fails" text can say "executed but not asserted"; for such a decision read "not executed" (reviewer, not re-run) |
| reruns run a test alone | a test that depends on running after another can fail its flake rerun and be excluded (a false negative, never a false positive). Rerun commands pass only node ids, so options in `test_args` such as `-c` or `-o` are not repeated. Python: the ids are made relative to the sandbox root and `--rootdir` pins pytest's rootdir to the one the full run used (a project root above the directory with `pytest.ini` works) |
| a rerun that did not run | a rerun whose runner could not run the tests (pytest exit 2, 3, 4 or 5: usage error, collection error, nothing collected) is `rerun-not-run`, never "flaky". The gate fails with a finding that names the rerun, the exit status and the first line of its log, and the witness tests count as unchecked. Other languages treat any exit status as "ran" |
| CPython only (Python tracer) | the runtime uses `sys._getframe` |
| executed is not asserted | unless the mutation check is on; it is a single small operator with no equivalent-mutant detection |
| hash bindings are not signatures | section 5 |
| SQL predicates (`sql-where` and the `::sql` forms: SQLAlchemy `or_`/`and_`, multi-argument and chained `.where`) | **are** decisions in the scan and the lock, but **not traceable**: the database evaluates each condition per row, so no Python value exists to record, and `rr trace` does not read the data the tests put in the database. The gate fails each one (code `database-evaluated`) unless it carries a valid waiver, which shows as `WAIVED`, is counted apart from `PASS` and is never coverage. A waiver says a person accepted the gap until a date; it is not evidence about the predicate |

**Not done in this wave:** waivers for anything but `database-evaluated` decisions, and gap dispositions that excuse a missing pair; evaluating SQL predicates (a waiver is the stopgap); the plan's mutation tier policy
for critical-authorization decisions (`rr check mutation` is a separate gate over stored results,
`docs/how-it-mutates-security-decisions.md`); a mutation result cache; the control-baseline hash
(recorded as `null`); retagging an existing suite with `req` markers; a CI recipe and PR-time budget
measurement; any language without a tracer (see `docs/languages.md`).

## 8. Risk rows and where they are handled

| risk | handled by | evidence |
|---|---|---|
| LIB-30 instrumentation changes behavior | text splice, truthiness once in branch context, built-in-only recording in value context, strip-probes AST identity, differential corpus | `tests/tracing/test_rewriter.py` |
| LIB-31 missed evaluations / false merge | per-frame records, gate-side replay, rejected-token counting, flake reruns, setup/teardown separation, subprocess mismatch | `tests/tracing/test_gap.py`, `tests/tracing/test_e2e_faults.py` |
| LIB-32 stale or forged record | bindings, listed-hash check, run-id/hook/plan binding, whole-tree staleness check, probe call-site check, loaded-file requirement, symlink-free sandbox, self-contained evidence. Hostile test code that fabricates frames or rewrites the evidence directory is **not** defended | `tests/tracing/test_e2e_faults.py`, `tests/tracing/test_review_fixes.py` |
| LIB-33 executed but not asserted | mutation check | `test_mutation_kills_when_tests_assert_and_survives_when_they_do_not` |
| LIB-34 plain vs instrumented mismatch | two runs, per-test outcome comparison | `test_a_test_that_behaves_differently_instrumented_is_caught` |

## 9. Other languages

The runner, gate (sections 4 and 5), evidence record and report are shared. What changes is how a
language instruments and runs its tests. Each language is a module behind a fixed interface
(`docs/tracing-a-new-language.md`). Per-language config keys, limits and what was run are in
`docs/languages.md`. Read "pytest" above as "the configured test command" for these.

### 9.1 Rust

`rr trace run --language rust` runs `cargo test` on a copy. Full detail: `docs/languages.md` section 2, "Tracing".

* **Probes are calls.** A condition becomes `::rr_trace_rt::cond(k, pos, <condition>)` and a decision `::rr_trace_rt::end(::rr_trace_rt::begin(k), <decision>)`. A call, not a `{ let v = ..; v }` block, keeps temporaries alive exactly as long as before, so drop order does not move (a test pins this). No newline is added. The self-check re-parses the result, strips the probes, compares with the original syntax tree, and requires the probes found to be exactly the planned ones.
* **Test tag.** libtest runs each test on a thread named after the test; the runtime reads the thread name. Observations from an unnamed thread (a spawned thread, a multi-thread async worker) are filed `<outside-test>` and never count. Per-test results (passed, failed, ignored) come from cargo's own output; the run is refused if they do not add up to each binary's summary line.
* **Runtime.** A std-only crate (`riskrated/tracing/rust_runtime/`), pinned by SHA-256, referenced from the run directory by absolute path in the copy's `Cargo.toml`. Inert without the `RR_TRACE_*` variables; the plain run does not contain it at all.
* **Early exits.** A guard's `Drop` closes the evaluation frame, so `?`, `return`, `break`, `continue` and panics inside a decision are safe. That evaluation is dropped (anomaly `interrupted-evaluation`, which does not fail the gate) instead of recording a partial vector.
* **Fails closed:** `const` contexts, `let` chains, non-short-circuit `&`/`|`, `.await` inside the decision, macros other than the `assert` family and `matches!`.
* **Build scripts.** A crate with a `build.rs` that holds decisions in the lock refuses the whole run. The message gives the fix: add `[scan] exclude = ["**/build.rs"]` to `riskrated.toml` and run `rr scan --update`. The trace reads the lock, so the exclude takes effect after the lock is regenerated. Exclude rules: [folders.md](folders.md).
* **Struct-pattern attributes.** A file with an attribute on a struct-pattern field (`Ev::Job { id, #[cfg(windows)] handle, .. }`) is read by the scan with the attribute blanked (grammar gap, [how-it-scans.md](how-it-scans.md#7-what-it-cannot-see)); the tracer marks it untraceable instead of rewriting it, because the rewrite would lose the attribute.
* **Cannot see** (beyond section 7): the shipped binary (debug build of the copy only), `#[cfg]` not evaluated, side effects guessed from syntax, doctests, `harness = false` targets, spawned threads, offline builds of dependencies [UNVERIFIED], Windows [UNVERIFIED].

### 9.2 TypeScript

`rr trace run --language typescript` runs `node --test` (Node 23.6 or newer, built-in type stripping).
Full detail: `docs/languages.md` section 3, "Tracing" (the `typescript.py` tracer).

* Splices thunk and probe calls into a copy of each `.ts` file at tree-sitter byte offsets (nothing is re-printed), proves the splice by stripping the probes and comparing syntax-tree token streams.
* Preloads a pinned, standard-library-only runtime and hands observations to the shared gate in the JSON-lines format `rr-trace-jsonl-v1`.
* Handles `&&`, `||`, `!`, `??`, ternaries, loops, `await` in conditions, generators.
* Refuses logical assignment, `yield` in a condition, and merged assigned booleans unless the read is provably the next statement.
* Runs only `node --test` on `.ts`; no `node_modules` in the sandbox. Checked on one machine and a fixture project only.

### 9.3 C and C++

`rr trace run --language c` (or `cpp`) builds the instrumented copy with your own build command and runs
your own test command (`c-probe-v1`, `cpp-probe-v1`; probes in a pinned C runtime, JSON-lines evidence).
Construct-by-construct limits, the test-tagging protocol and what was and was not run:
`docs/languages.md` section 4, "Tracing". The gate, the two-run comparison, flake reruns and the mutation
check are the same code. Run only with Apple clang 16 on macOS arm64, on small fixture projects.
