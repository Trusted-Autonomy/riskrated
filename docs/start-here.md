# Start here

riskrated reads your code, finds every **decision** (a true/false expression that combines
conditions with `and`, `or` or `not`, wherever it sits) and tells you which combinations of those
conditions your tests should exercise. This is for engineers and QA who want to know how well their
tests probe the logic that matters.

> **Two things riskrated does**
>
> 1. **Check a risk register against tests.** You keep a risk register (a file of the risks you say
>    matter). riskrated checks that each risk is backed by tests that exist and pass, and re-checks
>    that on every change. This is the half described in the [usage guide](usage-guide.md).
> 2. **Analyse decisions.** It finds every compound decision in your code (conditions joined with
>    and/or) and shows which test cases each one needs. This page covers this half: recipes 1 and 2.
>
> They fit together: the decisions found in (2) can be linked to the register rows of (1), and
> `rr ci` (recipe 5) runs both on every change. You can use either half alone. For the words used
> here (decision, condition, vector, MC/DC, lock, register, layer, run record, ratchet, provisional
> row) see the [glossary](glossary.md).

There are two ways to analyse decisions. **Static**: it reads the code only and runs no tests.
**Traced**: it runs your tests and records which condition combinations they actually produced. Pick
your language in the table, then pick a path below.

riskrated reports evidence against checks you state. It is not a compliance or certification tool.
Status: pre-release (0.1.0a6). Reviewed by AI only; no human practitioner has reviewed it. Neither mode
proves your tests assert anything useful, and a model's output is never evidence.

License: Apache-2.0.

**Code or model?** Plain code: the same input gives the same output, with no model. That includes
every gate and `rr ci`. A model is used in exactly three places, only when you run them, and no gate
reads their output: `rr draft` (Claude proposes draft risk rows; sends only the files you allow), the
optional `rr draft --domain-check` (asks a TypedAsk Decider server on your own machine, loopback
only) and `rr review` (advisory test review by a model service you run yourself, loopback only).
TypedAsk ([github.com/Trusted-Autonomy/typed-ask](https://github.com/Trusted-Autonomy/typed-ask)) is
a small library that asks a local model one closed question and gets back a typed answer and a
confidence. By default riskrated speaks its Decider server's HTTP protocol directly, and the address
is a setting (`[review] url`, loopback only). riskrated bundles no server and no model; there are
three ways to get one:

* **One command** (recommended to start): `pip install "riskrated[decider]"`, then
  `rr review setup`. It installs typed-ask and the Decider server (the open-source `decider-ai`
  package, which pulls in PyTorch, a large download), downloads the model from Hugging Face
  (`Mapika/decider-4b`, about 8 GB; the only time rr downloads a model, and only when you run this
  command), starts the server on a free loopback port, asks two test questions, stops it, and prints
  the `[review]` table to paste into `riskrated.toml`
  (`backend = "typedask"`, `serve_script = "decider"`). Later runs start and stop the server for you.
  On a Mac that fails with a Metal or MPS error, run it on the CPU: `DECIDER_DEVICE=cpu rr review setup`
  (and the same variable for later runs).
* **Your own server**: run Decider (or anything that speaks its protocol) yourself and set
  `[review] url`; or add an absolute `serve_script` and rr starts yours (docs/review.md).
* **Neither**: everything except `rr review` and the `--domain-check` option works with no model.

Outside those, the only network call is
`rr ci publish github --comment`, which posts to the GitHub API with your `GITHUB_TOKEN`. In this
page, recipes 1, 2, 4 and 5 are plain code and recipe 3 is `rr draft`.

**Known limits to read before you start** (details in the sections named):

* A C or C++ decision inside a macro, an `assert(...)` or an `ALL_CAPS(...)` operand can never turn green in a traced run: there is no waiver route. (A merged `ok = a && b; if (ok)` is traced in the simple case, see below.) Firmware with many macros cannot reach a green traced gate. See [Polyglot and monorepo](#polyglot-and-monorepo) and [languages.md](languages.md) section 4.
* `rr scan` on a language that is not enabled, or has no analyzer (Erlang, C#, SQL), prints `0 compound decisions in 0 files` and then `N source files not analysed: ...` with the reason. `rr scan decisions` exits 0; `rr scan --check` fails on a language that has an analyzer but is not enabled. Run `rr draft languages .` first.
* Python only: a chained comparison (`0 <= x <= 100`) is traced, except in a few places where the language gives no safe way to add the probe (a comprehension's iterable, a class body, a lambda default, annotations, f-strings); there it stays "not traceable" with the reason.

Technical detail below.

## What each mode tells you

| | Static (`rr scan`) | Traced (`rr trace run`) |
|---|---|---|
| Runs your tests | no | yes, twice (plain and instrumented), plus reruns |
| Answers | which condition combinations (vectors) a test set must show, per decision | which vectors your passing tests did show, and which are missing |
| Needs | the source and the language grammar | the lock from a static scan, plus your test runner |
| Cost | seconds, no model | seconds to minutes (a tiny project: 1 to 3 s); no model |
| Does not tell you | whether any test exists | whether a test asserts the result; real shipped binary behaviour |

Take the rule `if the user is an admin or the request is from the office network`. It has two
conditions. Each can be true or false, so there are four combinations. riskrated calls one
combination a **vector** ([glossary](glossary.md#vector)): "admin yes, office no" is one vector.

What riskrated wants from your tests is proof that **each condition matters on its own**: for every
condition, two tests that differ only in that condition and get different results. In the example,
one test as an admin from outside the office and one as a non-admin from outside the office. If
those two give different answers, "admin" is shown to matter. A rule can look tested while one of its
conditions is never shown to change anything; that is the gap this finds. The method is called
MC/DC ([glossary](glossary.md#mcdc)); you do not need the name to use the tool.

The **lock** is a file, `riskrated.decisions.lock.json`, that lists every decision found and who
approved the list ([glossary](glossary.md#lock)). It is written by `rr scan --update`. Later
`rr scan --check` fails if a decision was added or changed without a new approval. The tracer
reads the lock to know what to watch.

In a traced report, each vector is written as `T` (condition was true), `F` (false) or **`U`** (not
looked at, because an earlier condition had already decided the result: in `A or B`, if `A` is true
nobody checks `B`, so `A=T B=U`). `PAIR` means the tests did show two vectors that prove a condition
matters; `MISSING` means they did not.

## What counts as a decision

Not only `if`. A decision is any boolean expression with at least one `and`, `or` or `not` around two
or more conditions. Python forms (the other languages have the same set in their own syntax):

| Where it appears | Example |
|---|---|
| `if`, `elif`, `while` | `while x > 0 and (y or z):` |
| ternary | `r = 1 if a and b else 2` |
| `assert` | `assert a and b` |
| comprehension filter | `[x for x in xs if p(x) and q(x)]` |
| `match` guard | `case 1 if a and b:` |
| `return`, assignment, call argument, lambda | `return a and b`, `ok = a or b`, `f(a or b)` |
| SQL `where` (SQLAlchemy), inside Python code only | `.where(or_(T.a == 1, T.b.is_(None)))` |

What it does and does not follow:

* **Loops.** A loop exit is a decision when it is written as one: `while a and b:`, or `if a or b: break`. The `for x in xs` header has no boolean, so it is not one.
* **Assignment, then a later test.** `ok = a and b` followed by `if ok:` is read as one decision when `ok` is assigned once, read once, read after the assignment, and none of its names change in between. Otherwise the decision is kept and marked unanalyzable, with the reason.
* **Method and function calls are not followed.** `flag = is_valid(x) and y` has two conditions, and `is_valid(x)` is one opaque condition. The decisions inside `is_valid` are found where it is defined. Calls are assumed pure and repeatable.
* **A single test is not a decision.** `if f(x):`, `if score > 5:` and `score = x * y + z` have no `and`/`or`, so they are not listed. riskrated checks combinations of conditions. It does not check boundary values or arithmetic.
* **Size.** Any nesting of `and`/`or`/`not` is supported, not only two conditions. Over 12 conditions (configurable, hard maximum 16) is reported unanalyzable, never cut short. Run on 2026-11-29: an 8-condition decision gave a 9-vector set; a 13-condition one was reported unanalyzable.
* **How strict the pairing is.** By default a condition that was never looked at counts as "out of the picture" for that test. That is the usual real-world rule: in `A or B`, a test where `A` is true never looks at `B`, and that is fine as long as another test shows `B` matters when `A` is false. A stricter option ("unique cause") requires the two tests to differ in that one condition and nothing else at all, which short-circuit code often cannot satisfy. Technical names: masking MC/DC (default) and unique-cause MC/DC.

## Install

Python 3.11+. `pip install riskrated` installs from PyPI. The current release is an alpha pre-release (0.1.0a6);
pip installs a pre-release when no stable release exists, so this works today. Once a stable release exists,
use `--pre` or pin the version. To work on riskrated itself, install from a checkout (contributors only).

```
pip install "riskrated[rust]"   # extras: rust, typescript, c, cpp, go, java, kotlin (Python needs none); also typedask, decider (see above) and owasp (OWASP packs; pulls the separate CC BY-SA package riskrated-owasp)
pip install "riskrated==0.1.0a6"   # CI and reproducible runs: pin the version (hash pinning: pip install --require-hashes)
pip install '.[rust]'      # contributors, from a checkout of riskrated itself; or: uv sync --extra rust
```

CI and pinning: [usage-guide.md](usage-guide.md) section 5.
The commands below assume riskrated is installed with the extra for your language, and that you are
in your own project directory.
`rr --help` lists every command group; the full list with their subcommands is in [commands.md](commands.md).
`rr init` writes a minimal `riskrated.toml` and `risk_register.yaml` if you have neither.

### Linux and CI notes

Run on 2026-12-19 in `python:3.12-slim` and `ubuntu:24.04` (system Python 3.12.3 plus `python3-venv`), installing
this checkout with `pip install "/src[c]" pytest` into a venv, then `rr scan`, `rr trace run`, `rr trace check`,
`rr ci template` and `rr ci gate` on `examples/seatwise`. What to expect:

* **A venv is required on Ubuntu and Debian.** `pip install` into the system Python is refused (PEP 668).
  `python3 -m venv` needs the `python3-venv` package.
* **`sitecustomize`.** Debian and Ubuntu Python loads `/usr/lib/python3.12/sitecustomize.py`, also inside a venv made from it.
  `rr trace run` then fails the isolation check and prints the file and the `[tracing] allowed_sitecustomize` line to add
  (reasoning: [how-it-traces.md](how-it-traces.md#a-sitecustomize-in-the-traced-interpreter)). The `python` Docker image, python.org, `uv` and pyenv interpreters load none.
* **pytest in the same environment.** Layers run `python -m pytest`, so activate the venv (or put it first on `PATH`) before `rr run` and `rr ci`; otherwise `No module named pytest`.
* **No `git` in slim images.** `rr scan` works without it (the project folder is the root). `rr ci pr` needs git and a base ref,
  and a run record written without git carries no commit, which `rr ci` rejects: install `git` and use `fetch-depth: 0` in CI.
* **Toolchains.** The tracers for C, C++, Go, Rust and the JVM languages need their toolchain (`cc`, `go`, `cargo`, a JDK with Maven or Gradle) on the machine. Their tests skip, with the reason, when the grammar extra or the toolchain is missing.
* **A first seatwise `rr trace run` is red** on every machine: the example's tests do not show every vector. That is the documented first result, not a failure of the install.
* The containers ran as aarch64 (Docker on Apple silicon). Not run: x86-64 Linux, Alpine (musl), Windows, the other CI templates.

## Onboard a new project in 10 minutes

1. Install riskrated and the extra for your language (see Install). Check with `rr --version`.
2. Run `rr draft languages .` to see what is read, then recipe 1 on your source folder. Fix any `parse-failure` it lists.
3. Write a `riskrated.toml` for your mode. Unknown keys are errors. Static and traced runs need only the tables below; `rr ci` needs more (`schema_version = 1`, a `[register]` with at least one row, a layer; see [ci/rr-ci.md](ci/rr-ci.md)).
4. `rr scan --update --config riskrated.toml --include 'src/**/*.ext'`, then recipe 2 if you want traced.
5. Commit the lock and `riskrated.toml`. Add `.riskrated/` to `.gitignore` yourself (`echo .riskrated/ >> .gitignore`): rr writes no `.gitignore`, and `git status` shows `.riskrated/` as untracked until you do. Ignoring it in git does not stop `rr scan` from reading it; keep passing `--include`.

Minimal `riskrated.toml`, static only (Rust shown; list the languages you use):

```toml
[scan]
languages = ["rust"]
```

Traced, Python:

```toml
[tracing]
pythonpath = ["src"]
require_req_tag = false
```

Traced, Rust, TypeScript, Go, Java or Kotlin (set `[scan]` as above). Rust and TypeScript were run on small projects; Go, Java and Kotlin were run only on invented fixtures (2026-12-16):

```toml
[tracing]
language = "typescript"      # or "rust", "go", "java", "kotlin"
require_req_tag = false
```

Go needs `go` and a `go.mod` and runs offline. Java needs a JDK and Maven or Gradle with JUnit 5; Kotlin needs a JDK and Gradle with JUnit 5. riskrated runs your own build on a copy of the project, so a first build may download dependencies. No JDK, no build tool, or a build that fails stops the run with an error; it is never a pass.

Traced, C (the build compiles the runtime file in; `{runtime}` is filled in by riskrated):

```toml
[scan]
languages = ["c"]

[tracing]
language = "c"
require_req_tag = false

[tracing.options.c]
build = ["cc", "-pthread", "-I", "{runtime}", "-o", "build_t",
         "tests/test_rules.c", "src/rules.c", "{runtime}/riskrated_trace.c"]
test = ["./build_t"]
```

C++ is the same with `cpp`, `[tracing.options.cpp]`, and two build steps (compile
`riskrated_trace.c` with `cc -c`, then link the object with `c++`). `--languages` beats
`[scan] languages`, which beats the default (`python`). `--config FILE` points `rr scan` at a
`riskrated.toml`; without it `rr scan` uses `riskrated.toml` in the scanned directory or the working
directory, if there is one.

Run on tiny projects in `/tmp` and passed: Python (pytest), Rust (cargo 1.89), TypeScript
(Node 23.11), C and C++ (Apple clang). Not run: Windows, projects with dependencies,
`--mutation`, a register-driven scope.

## Language table

| Language | Extra | Static | Traced | Test runner it needs | Not covered |
|---|---|---|---|---|---|
| Python | none (core) | yes (`--languages python`, the default) | yes, `--language python` (default) | `pytest` | custom truthiness in value contexts; subprocesses, forks |
| Rust | `[rust]` | yes | yes, `--language rust` | `cargo test --offline` | `let` chains, `&`/`\|`, doctests, `harness = false`, spawned threads |
| TypeScript | `[typescript]` | yes | yes, `--language typescript` | `node --test`, Node 23.6+ (built-in type stripping) | tests that import from `node_modules`; `.tsx` runs; logical assignment |
| C | `[c]` | yes | yes, `--language c` | your own build and test command | decisions with side effects are tainted; shipped binary |
| C++ | `[cpp]` | yes | yes, `--language cpp` | your own build and test command | same as C |
| Go | `[go]` | yes | yes, `--language go` | `go` on PATH, a `go.mod`; runs offline, one process per top-level test | package-level initialisers, `init` and `TestMain` are untraceable; build constraints are noted, not evaluated; one-line `var ( a = x && y; b = z )` is a parse failure |
| Java | `[java]` | yes | yes, `--language java` | a JDK, plus Maven or Gradle with JUnit 5 (JUnit 4 and TestNG are refused); the first build may need the network | pattern variables and constant initialisers are untraceable; `&` and `\|` count only when both sides are plainly boolean |
| Kotlin | `[kotlin]` | yes | yes, `--language kotlin` | a JDK and Gradle with JUnit 5 (Maven is not supported for Kotlin); the first build may need the network | `inline`, `suspend`, `tailrec`, `const val` and some smart-cast decisions are untraceable; `.kts` scripts are not read; some newer syntax fails to parse and is reported, not guessed |
| Anything else (Erlang, C#, SQL files, ...) | none | no (`rr draft` reads it as outline text only) | no: `no tracer for erlang ... this is not a pass` | none | all decision analysis |

**Languages with no analyzer are named, not analysed.** `rr scan decisions services/billing` on a
Erlang-only directory prints `0 compound decisions in 0 files (0 unanalyzable, 0 files failed to parse)`
and then `2 source files not analysed: erlang (2): no analyzer exists`, and exits 0 (run 2026-12-16). `--languages erlang`
does not help: it exits 2 with `unknown language 'erlang' (known: c, cpp, go, java, kotlin, python, rust, typescript)`. Erlang
is not a typo; it has no analyzer yet. C# is planned next. A language that has an analyzer but is not enabled (C without
`--languages c`) prints `language not enabled (add to --languages)` instead, and `rr scan --check`
fails on it with `[language-not-enabled]`. Check first with `rr draft languages .`: `decisions`
means rr scan reads it, `outline` means it does not. Languages with no tracer (Erlang, C#, SQL) have only the manifest path for run-time evidence in
[Polyglot and monorepo](#polyglot-and-monorepo).

One `rr trace run` traces **one language**: the CLI has a single `--language` (or
`[tracing] language`). A project with two languages needs one lock and one run per language
(see [Polyglot and monorepo](#polyglot-and-monorepo)). With one lock holding Python and TypeScript, a
Python run printed `PASS` for the Python decision and `FAIL ... not traced in this run ... this is
not a pass` for the TypeScript one, and the gate was red (run 2026-12-14).

How to tag a test with the requirement it serves, per language:

| Language | Tag |
|---|---|
| Python | `@pytest.mark.req("REQ-1")` |
| Rust, TypeScript | a comment line `// vv: req:REQ-1` directly above the test |
| C, C++ | `rr_trace_test_tag("REQ-1");` inside the test |

Requirement ids reach the lock only from a risk register (`rr scan --update --register FILE ...`).
Without a register, the tag check cannot pass. The recipes below turn it off with
`require_req_tag = false` (or `--allow-untagged-tests`). The report then says "Loosened run". A red
first run is normal: the report names the missing vectors.

## Pick your path

### 1. Static only

You get: the decisions in your code, their required vectors, and a lock that detects drift.
Costs: seconds, no model. Needs: Python 3.11+ and the extra for your language.

```
pip install "riskrated[rust]"                    # or typescript, c, cpp; Python needs nothing
rr scan decisions src --languages rust           # read the output
rr scan decisions src --languages rust --vectors # add the vector tables
rr scan --update . --include 'src/**/*.rs' --languages rust --reviewer you
rr scan --check . --languages rust               # exit 1 on drift
```

`rr scan` reads `riskrated.toml` from the scanned directory (else the working directory) when it
exists, so `[scan] languages` applies without a flag; `--config FILE` names another file. `.riskrated/`
and a Rust `target/` are skipped by default; see [folders.md](folders.md).

Output is one block per decision: the expression (`A and B`), the conditions, the minimum vector
set. Exit 0 is fine. `--update` writes the lock and a review record. The reviewer name is
self-declared.

Does not: run any test, or know whether a test covers a vector.

### 2. Static plus traced

You get: for each decision, PAIR or MISSING per condition, from your real passing tests.
Costs: your test suite, run at least 3 times (plain, instrumented, flake reruns). No model.

```
rr scan --update . --include 'src/**/*.py' --reviewer you     # the lock
rr trace run --language python --python .venv/bin/python --pythonpath src
rr trace check                                                # re-verify the stored run
rr trace report                                               # rewrite report.md
```

`--python` names the interpreter that runs your tests. Without it `rr` uses the `python` on `PATH`.
If `rr` is installed in a different venv from your test dependencies, the run fails because pytest
is missing from that interpreter. The output then shows only `pytest exit 1`, then
`the suite does not pass uninstrumented`, then `... was never loaded from the sandbox copy`. The real
cause (`No module named pytest`) is only in `.riskrated/evidence/<run>/logs/plain.log`; read that file
first whenever a run fails in the plain pass. This is a known gap: the message is not printed for you.

Swap `--language` and the `--include` glob for your language (`rust`, `typescript`, `c`, `cpp`).
For C and C++ also set the build and test command (the C harness is shown below, under "C note").

Read `.riskrated/evidence/<run>/report.md`. The summary table says PASS or FAIL per decision.
Each decision lists, per condition, the pair of vectors and the tests that supplied them, or
`MISSING` (the section "Required vectors" lists every vector the decision needs and whether a test
supplied it). `U` is a condition that was not evaluated in that vector:

```
| B | **MISSING** (no disposition record) | - | - | - |
| v2: A=T B=F -> F | feasible | missing | - |
```

| Exit | Meaning |
|---|---|
| 0 | gate passed |
| 1 | gate red: a condition has no pair, or the plain and instrumented runs disagree |
| 2 | error: no lock, bad config, no tracer, unusable evidence |

**A red gate is a check on your tests, not on your code.** It says "no passing test showed this
condition changing the outcome". Add a test with that vector. `rr trace check` is read-only: it
re-checks the stored run against the current tree and goes red if files changed.

Does not: show that a test asserts the result (the `--mutation` option checks that, off by default),
or measure the binary you ship (the copy is instrumented, source-level only).

Rust note: the run uses `cargo test --offline`, so dependencies must already be fetched
[UNVERIFIED: tested only on a crate with no dependencies]. A project without a `Cargo.lock` is fine.

Chained comparisons (Python): `0 <= x <= 100` means `0 <= x` and `x <= 100`, but `x` is looked at only
once. riskrated treats each link as its own condition and adds a temporary variable so `x` is still
evaluated once, in the original order, with the original short-circuit. A traced run of `0 <= x <= 100`,
a 4-link chain and a chain joined with `and` reached PAIR/PASS (run 2026-12-16). Where Python does not
allow the temporary (a comprehension's iterable, a class body, a lambda's default arguments,
annotations, f-strings, type aliases) the decision stays "not traceable" and the report names the place.
Other languages have no chained comparison. "No-waivers mode" in the gate output means a missing
pair or an untraceable decision always fails; no record can excuse it.

C note: a test marks itself with three calls (`RR_TRACE_TEST_BEGIN`, `rr_trace_test_tag`,
`rr_trace_test_end`), from `riskrated_trace.h`. A whole test program:

```c
#include "riskrated_trace.h"
#include "../src/rules.h"
int main(void) {
    if (RR_TRACE_TEST_BEGIN("pick_bc")) {   /* 0: this test is filtered out, skip it */
        rr_trace_test_tag("REQ-1");         /* requirement id; repeatable */
        int ok = pick(0, 1, 1) == 1;        /* run the test */
        rr_trace_test_end(ok);              /* nonzero: passed */
    }
    return 0;
}
```

Limits for C and C++ that decide whether the traced gate can ever go green:

* A decision inside a `#define` body, inside an `assert(...)` or other `ALL_CAPS(...)` macro call, or as an `ALL_CAPS(...)` operand is reported "not traceable" and fails. There is no waiver or disposition route for the trace gate (`--dispositions` only annotates). Firmware with many such decisions cannot reach a green traced gate. In a 4-decision test file, one decision in a macro body and one in `assert` stayed red; the plain `if (a && (b || c))` passed (run 2026-12-14).
* A boolean assigned and tested later (`ok = a && b` ... `if (ok)`) is traced at the assignment in Python, Rust, TypeScript, Go, Java, Kotlin, C and C++ (run 2026-12-16), but only when riskrated can prove from the source that the test is the very next thing that runs: a plain local used exactly twice (the assignment and that one test), the test is the whole condition of an `if`, `while`, `for`, ternary or `return` in the same block, and nothing that can raise, panic or leave sits in between (Rust: no statement at all; TypeScript and Python: only literal constants and declarations; C: nothing that can leave the block; C++: also no calls; Go, Java and Kotlin: adjacent only, see their sections in [languages.md](languages.md)). If `ok` is combined with another condition (`ok && c`), read inside a branch or loop, or reassigned, it stays "not traceable" with the reason. Tested on macOS only: Apple clang for C and C++, rustc 1.100.1, Node 23.11.1, CPython 3.12, Go 1.27.5, JDK 21 with Maven 3.9.9 and Gradle 8.14.3; other platforms `[UNVERIFIED]`.
* Host build only: the tracer builds and runs an instrumented copy on your build machine with POSIX and pthreads. It does not cover cross-compiled code, bare-metal or MCU targets, tests that run only on hardware (HIL), or the shipped binary.
* riskrated measures no statement or branch coverage; it measures only condition combinations in decisions.

### 3. Draft a risk register with a model

You get: your risks as **provisional** register rows in your project, plus a file that explains each
one. A person reviews them. They are not evidence and no gate counts them.
Costs: tokens. `rr draft plan --all` (no model call) shows the requests, characters and a token
estimate first; set `usd_per_mtok_in` and `usd_per_mtok_out` in `[draft]` to get a dollar figure.
Needs: the `claude` CLI logged in, or an API key (`ANTHROPIC_API_KEY`).

```
rr draft languages .                                         # what it sees, per language
rr draft plan --provider claude-cli --allow 'src/**' --all   # requests, size, what is left out; no model call
rr draft run  --provider claude-cli --allow 'src/**' --all --dry-run   # still no send: lists files, line ranges, counts
rr draft run  --provider claude-cli --allow 'src/**' --all             # sends source to the model: run only after the dry run
rr draft show                          # coverage first, then drafts that need a person, then each risk
rr draft list --needs-human            # the ids whose domain signals disagree
rr draft resolve DR-xxxx --domain SEC  # you settle a domain; the model's pick stays beside yours
rr draft apply --dry-run               # what would be written
rr draft apply                         # write provisional rows and the explained file
```

What you approve, in order:

1. **The send.** `--allow` names the files that may leave your machine. Run `--dry-run` first: it lists every file, line range and character count, not the text itself. To read the exact text, run `rr draft facts ... --out F`, then `rr draft prompt --facts F --component NAME --text`.
2. **Each risk.** Read it in `rr draft show`. Rate it yourself first, then `--reveal` shows the model's suggestion. Only you can say a risk is real.
3. **Each domain that needs a person** (optional). Where the model, the outcome hint and the optional TypedAsk check disagree, the draft is `needs-human`. `apply` uses your resolution if there is one, else the model's pick.
4. **Each promotion.** `apply` writes rows with `status: provisional` and no score. You promote one by setting `score` and removing `status: provisional`. Until then no gate, report or check counts it. To try the gates before promoting, run with `--provisional` (for example `rr --provisional check coverage`). The result is marked "not a verdict".

Limits. Code is cut into slices (a function, class or `impl` with its docs). Nothing is truncated:
each slice goes whole into exactly one request of at most 60,000 characters (`--max-input-chars`).
With `--all` every allowed non-test file is read. Without it a total budget applies (1.2 million
characters, 3 requests per component) and everything left out is listed. Either way `rr draft show`
prints a **coverage ledger** first: each file read, partial or not read, with the reason. A failed
run keeps its answers: `rr draft run --resume RUN_ID`. `--jobs N` runs components in parallel.

Never sent, whatever `--allow` says. A file is checked by name, then by content, and the maintainers set
the rules in `src/riskrated/llm/egress.py`, not your config:

* By name: `.env*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.keystore`, `id_rsa*`, `id_ed25519*`, `.netrc`,
  `.npmrc`, `.pypirc`, `.git/`, `.riskrated/`, `node_modules/`, `.venv/`; vendored, generated and build directories (`vendor/`, `third_party/`, `target/`, `obj/`, `bin/`, `Library/`, `dist/`, `build/`, `out/`, `.next/`, `__pycache__/`; the full list and why `rr draft` is stricter than `rr scan`: [folders.md](folders.md)), `*.min.js`, `*.min.css` and lock files; and `credentials*` or `secrets*`
  unless the suffix is source or docs (`credentials.json` is out, `credentials.rs` is read). The ledger
  shows these as `not-allowed`.
* By content: a file with a private key block, or mostly secret patterns, is withheld whole and shown in the
  ledger as `secret-content`. In any other file, likely secrets are replaced by `[REDACTED:kind]` before
  sending. This is a best-effort filter, not a guarantee; `--dry-run` shows the counts per file and kind.

Your `deny_paths` can only add to these rules.

Known limits of the send filter (code defects, not fixed):

* The scrubber replaces a date of birth, medical record number or health id only when a label word (`dob`, `mrn`, `nhs number`, ...) is directly in front of it. It does not remove names, addresses or diagnoses, or an unlabelled id. Do not run `rr draft` on code that holds them. `--dry-run` and `rr draft plan` list the redactions per file by kind.
* `rr draft` never reads the [data map](data-map.md); the vendor classes declared there do not limit what it sends.
* The generated report does not list provisional rows.

Output: `.riskrated/drafts/<run>/register-proposals.yaml`; then `apply` writes the register (`[register]
path`, or `risk-register.yaml` with no config) and `risk-register.explained.md` beside it. From then
on every `rr` command prints one line naming the provisional rows.

**What this was tested on.** The open-source [Trusted Autonomy](https://github.com/Trusted-Autonomy/TrustedAutonomy)
repository (Rust, 829 source files, 363,625 lines) was the test case. `rr draft run` was run on it for
real, with a model, in December 2026: 2,009 draft risks, 99% of the lines read. AI reviewers (not
people) then checked 846 of the drafts against the source; 391 held up. `rr draft groom` was run on
those drafts with a real local TypedAsk Decider ([groom.md](groom.md)). That is one project, in one
language, checked by AI only.

**Not run:** `--domain-check` against a real server beyond one choice question and one yes/no
question, and `rr draft` on a project that is not Trusted Autonomy **[UNVERIFIED]**.

`rr draft languages` marks each language `decisions` (Python, Rust, TypeScript, C, C++, Go, Java, Kotlin: guards
found by the engine) or `outline` (the model reads the text only).

### 4. Check against a standard (NIST SSDF, OWASP API Top 10, GDPR)

Applying a standard means riskrated takes each clause of it, runs the checks it has for that clause on your risk register, tests and decisions, proposes the register rows and test stubs that would fill the gaps, and reports per clause what evidence it found and what still needs a person, so you see where your code base has no evidence against the standard, never whether you comply. Step by step: [how-it-applies-a-standard.md](how-it-applies-a-standard.md).

You get: a plan of what to cover for a standard, and a report of the evidence riskrated found against
each clause of it. Costs: seconds, no model. It does not say you comply with anything; each clause is
marked `compiled` (a riskrated check gives partial evidence), `judgment` (a person decides) or
`out_of_scope`; `rr standard list` also says how many clauses are code-verifiable and how many depend on people, process or system behaviour. The packs are unreviewed drafts (details: [standards-and-choices.md](standards-and-choices.md)). The OWASP packs (`owasp-asvs`, `owasp-api-top10`) are a separate package under a different licence (CC BY-SA 4.0): `pip install "riskrated[owasp]"`.

```
rr standard list                              # shipped: nist-ssdf, soc2-tsc, gdpr; plus owasp-asvs and owasp-api-top10 once riskrated-owasp is installed
rr standard show nist-ssdf                    # one pack, clause by clause
rr plan recommend --standard nist-ssdf        # writes riskrated.plan.yaml
rr plan check ; rr plan apply                 # after you edit the plan: stubs and proposed register rows
rr report --standard nist-ssdf                # evidence against each clause
```

The GDPR pack goes with the personal-data checks in [privacy.md](privacy.md) (proof of concept).
**Add your own standard** (a YAML data pack, no code): [adding-a-standard.md](adding-a-standard.md); for
another privacy law, [adding-a-privacy-regime.md](adding-a-privacy-regime.md).

### 5. Review a change in a pull request

You get: what a change did to your decisions and to the evidence behind them. Costs: seconds for the
static checks; your test suite for the traced one. No model.

```
rr scan --check . --languages rust                                 # exit 1 if a decision was added, changed or removed without a reviewed lock update
rr scan --impact origin/main...HEAD src --register risk-register.yaml   # register rows the diff touched, and their stale evidence (Python only)
rr check routes --base-ref origin/main                             # every new route file has a security risk row
rr trace run --language rust ; rr trace check                      # on the PR branch: a condition without a pair is red
```

`--check` names each finding (`new-decision`, `changed-hash`, `removed-decision`, and others) and
prints `impact:` lines for the register rows and tests that depend on it. A change that alters no
decision (formatting, comments) is clean. The reviewer updates the lock with `rr scan --update
--reviewer NAME`, so the lock diff is part of the pull request. The traced run is on the whole configured
suite, not only the tests the diff touched **[INFERENCE: no changed-tests option found]**.

**Run all of this on every pull request with `rr ci`** (plain code, no model):

```
rr ci template github --out .github/workflows/riskrated.yml   # or gitlab, circleci, buildkite, azure, bitbucket, jenkins, codebuild, generic
rr ci pr                      # on a pull request: re-runs the configured checks, labels each finding touched or not touched by the diff, fails on touched ones
rr ci gate                    # before a release: the whole repository, fails on any finding the ratchet has not accepted
rr ci publish github --comment   # annotations, job summary and one pull request comment
```

Each step is an `rr` command you can run by hand; which steps run depends on which tables your
`riskrated.toml` has (`[routes]`, `[authz]`, `[mutation]`, `[data]`, `[ci.scan]`, `[vv]`). The
checkout needs `fetch-depth: 0`. Start with `[mode] stage = "report-only"` or a ratchet so existing
gaps do not block the first pull requests. Setup, options and output files: [ci/rr-ci.md](ci/rr-ci.md)
and section 6 of the [usage guide](usage-guide.md).

License: Apache-2.0.

Known limits of `rr ci` (code defects, not fixed):

* The `[ci.scan]` drift step needs `root` to be the directory that holds `riskrated.decisions.lock.json`. For a lock at the project root use `root = "."`; `root = "src"` exits 2 with `no lockfile`.
* `rr check all` under report-only prints `GREEN` beside `FAIL` lines. The report is titled "Risk-register coverage report"; a row that cites a layer `rr run` only lists says `covered (cited, not executed)`, not `CLOSED`. The report says `Working Tree State: DIRTY` after `rr matrix` writes its own output.
* `rr ci` traces the whole configured suite, not only the tests the change touched, so a large suite costs its full run time (at least three runs) on every pull request.

Not built: the pull request reviewer that uses a model. The comment is a deterministic summary. The
GitHub workflow has not run on GitHub, and the other platforms' files are untested **[UNVERIFIED]**.

## Polyglot and monorepo

Read this if your repository has more than one language, or more than one package. All results below
are from a scratch repository run on 2026-12-14 (Python, TypeScript, Go and C packages, one 3-condition
decision each). `rr ci` with several configs was not run **[UNVERIFIED]**.

**1. Check what is read, first.** `rr draft languages .` splits the tree into `decisions` (Python,
Rust, TypeScript, C, C++, Go, Java, Kotlin: rr scan reads it) and `outline` (Erlang, C#, SQL files: only a model reads the
text, nothing is derived). A language that is not enabled, or has no analyzer, is not read by
`rr scan`; it prints `N source files not analysed: ...` after the summary line. Pass `--languages` for the languages you use.

**2. Languages with no tracer (Erlang, C#) have only the manifest layer for run-time evidence.** Go, Java and Kotlin now have tracers (`rr trace run --language go|java|kotlin`); Erlang and C# have neither analyzer nor tracer. The one
path is a `kind = "manifest"` layer in the register checks ([usage guide](usage-guide.md)): a command
(for example `go test -list . ./...`) prints scenario names and the coverage check confirms each cited
scenario is listed. It checks the scenario is listed, not that it ran or passed: `rr run` records
`not-run`, and a Go test that failed still left `rr check coverage` printing `PASS` (reviewer run,
2026-12-13). Treat it as a name check.

**3. One lock and one run per language.** A single lock holding several languages leaves every
single-language `rr trace run` red for the other languages' decisions. Write one lock per language
with `--lock` and `--include`, then trace each with its own `--lock`:

```
rr scan --update . --lock py.lock.json --include 'py/src/**/*.py' --languages python --reviewer you
rr scan --update . --lock ts.lock.json --include 'ts/src/**/*.ts' --languages typescript --reviewer you
rr trace run --lock py.lock.json --python .venv/bin/python --pythonpath py/src -- py/tests
rr trace run --language typescript --lock ts.lock.json -- 'ts/tests/**/*.test.ts'
```

Both locks were written, and the Python run gave `PASS` and `gate: PASS`. The TypeScript run in my
scratch repo went red only because I had written one test for a 3-condition decision.

**4. One `riskrated.toml` per package, or one at the root.** Both worked for `rr trace`:

* One per package: `cd py`, put `riskrated.toml` there (`[scan] languages`, `[tracing] pythonpath = ["src"]`), then `rr scan --update . --include 'src/**/*.py' --config riskrated.toml --reviewer you` and `rr trace run`. Lock, evidence and review records stay inside the package.
* One at the root: `[tracing] lock`, `python`, `pythonpath` and `test_args` hold paths relative to the root (`pythonpath = ["py/src"]`, `test_args = ["py/tests"]`). `[tracing] lock` takes a single value, so one root file serves one language; for the second language use `--lock` and `--language` on the command line, or a second config passed with `--config`.
* `[ci.scan]` takes a single `root`, so one `rr ci` config covers one lock. For several packages, use one config per package.

**5. Generated, vendored and build directories.** `rr scan`, `rr plan` and `rr draft` share one
folder policy: [folders.md](folders.md). `.git`, `.venv`, `node_modules`, `.riskrated/` and tool caches
are always skipped; `target`, `build`, `dist`, `vendor` and the like are skipped when a build file
(`Cargo.toml`, `package.json`, `go.mod` ...) is beside them. `rr scan` prints what it skipped by
default. Narrow or extend the list with `[scan] include` and `exclude`. A C or C++ evidence copy inside
the project can still be picked up if you name it with `include`; keeping the evidence outside the
project (`rr trace run --evidence-dir ../rr-evidence`) is the cleaner setup. `rr draft` never sends
those names to a model, with or without a build file.
[UNVERIFIED]: the C and C++ evidence case was not re-run after the policy change.

**6. SQL.** SQL is read only inside Python code (a SQLAlchemy `where`), not as `.sql` files.
A `.sql` migration is outline text only.

**7. Cost per pull request.** `rr ci` traces the whole configured suite, not only the tests the diff
touched **[INFERENCE: no changed-tests option found]**. A trace runs the suite at least three times
(plain, instrumented, flake reruns), so budget for that on every pull request, per language. Split
packages into separate jobs to run only the ones whose paths changed.

## If something goes wrong

| You see | Cause | Fix |
|---|---|---|
| `isolation: sitecustomize was loaded from ...` | the interpreter loads a `sitecustomize` (stock Ubuntu and Debian Python does) | read the file; add the printed `allowed_sitecustomize` line, or use another interpreter; see [how-it-traces.md](how-it-traces.md#a-sitecustomize-in-the-traced-interpreter) |
| `schema_version is missing`, `[register] needs path`, `at least one [[layers]] table is required` | the minimal config is incomplete | the message prints the lines to add; or `rr init` writes a working one |
| `cannot read Rust files: the optional grammar packages (tree-sitter, tree-sitter-rust) are not installed` | the extra is missing | reinstall with the extra, for example `pip install "riskrated[rust]"` (same for `typescript`, `c`, `cpp`) |
| `rr trace: error: no tracer for go: ... this is not a pass` | that language has no tracer | trace one of `c, cpp, go, java, kotlin, python, rust, typescript`, or stay static (Erlang and C# have no tracer) |
| `rr scan: unknown language 'erlang' (known: c, cpp, go, java, kotlin, python, rust, typescript)` | Erlang (and C#, for now) has no analyzer; it is not a typo | do not pass `erlang` to `--languages`; see [Polyglot and monorepo](#polyglot-and-monorepo) |
| `0 compound decisions in 0 files`, then `N source files not analysed: ...` | the language is not enabled or has no analyzer; the line names it | `rr draft languages .`, then `--languages` |
| trace output `the suite does not pass uninstrumented`, `was never loaded from the sandbox copy` | the plain test run failed: often pytest missing from the interpreter `rr` uses, or tests that read git state (the sandbox copy has no `.git`; the finding names the failing tests) | read `.riskrated/evidence/<run>/logs/plain.log`; pass `--python PATH_TO_VENV_PYTHON`; or set `[tracing] copy_git = true` |
| `rr scan --check` reports `new-decision` or `parse-failure` under `.riskrated/` or `target/` | scan does not skip those directories | pass `--include 'src/**/*.ext'` (C and C++: also `rr trace run --evidence-dir ../rr-evidence`, see Polyglot) |
| trace finding `trace file process-...jsonl has no end line` | a test starts an instrumented process and kills it, so the process could not close its file | let the process exit normally, or list it: `[tracing] force_terminated = [{ process = "NAME", reason = "..." }]` (see [how-it-traces.md](how-it-traces.md), "A test that kills a process it started") |
| trace finding `stale-force-terminated` | a `force_terminated` entry matched no cut-short trace file in the run | remove the entry, or fix its pattern |
| `[tracing.options.c]: build is required` | C and C++ need your build command | add `build` and `test` as above |
| TypeScript run fails in the plain run | Node older than 23.6 cannot run `.ts` | install Node 23.6+ or set `[tracing.options.typescript] node = "/path/node"`. Error text not captured [UNVERIFIED]; see `.riskrated/evidence/<run>/logs` |
| `cargo` cannot fetch a dependency | the run is `cargo test --offline` | `cargo fetch` or vendor first |
| `rr scan --check` says `config-changed` | the lock was built with other languages | pass the same `--languages`, or `rr scan --update` again |
| gate red with `the decision has no requirement link` | no register gave the lock a requirement id | set `require_req_tag = false`, or scope from a register |

## Where to read next

| Doc | One line |
|---|---|
| [usage-guide.md](usage-guide.md) | Install, write a register, gate CI. |
| [what-is-riskrated.md](what-is-riskrated.md) | The longer explainer: why it exists and how to use it. |
| [languages.md](languages.md) | Per language: what is a decision, limits, tracing setup. |
| [how-it-scans.md](how-it-scans.md) | Static scan, vectors, lock, drift. |
| [folders.md](folders.md) | Which folders are skipped, how to allow-list or exclude, why `rr draft` is stricter. |
| [how-it-traces.md](how-it-traces.md) | Traced runs, what "covered" means, what it cannot see. |
| [tracing-a-new-language.md](tracing-a-new-language.md) | Add a tracer for another language. |
| [how-it-drafts.md](how-it-drafts.md) | `rr draft` in full: what is sent, providers, checks. |
| [how-it-checks-coverage.md](how-it-checks-coverage.md) | The coverage gate: what counts as covered. |
| [how-it-maps-tests.md](how-it-maps-tests.md) | `rr map`: your existing tests to risks and decisions. |
| [how-it-maps-routes.md](how-it-maps-routes.md) | Every route file has a security risk row. |
| [how-it-checks-authz.md](how-it-checks-authz.md) | Authorization decisions and their vectors. |
| [how-it-mutates-security-decisions.md](how-it-mutates-security-decisions.md) | Mutation checks on security decisions. |
| [how-it-handles-scans.md](how-it-handles-scans.md) | SARIF, bandit, pip-audit and other scans as evidence; `rr scans propose`. |
| [how-to-baseline-three-ways.md](how-to-baseline-three-ways.md) | Find gaps with tests, scanners and standards; which to require. |
| [ci/scanners.md](ci/scanners.md) | CI steps for Semgrep, osv-scanner, Bandit, pip-audit, gitleaks, gosec, Trivy. |
| [how-it-handles-findings.md](how-it-handles-findings.md) | External-review findings and fixes. |
| [how-it-generates-patterns.md](how-it-generates-patterns.md) | Test-scaffold pattern packs. |
| [scoring-and-baseline.md](scoring-and-baseline.md) | Scores, bands, requirements, baseline. |
| [how-it-applies-a-standard.md](how-it-applies-a-standard.md) | `rr plan` and `rr report --standard`: apply a standard, clause by clause. |
| [standards-and-choices.md](standards-and-choices.md) | NIST SSDF and OWASP plan loop; what to run for automotive (ISO 26262). |
| [adding-a-standard.md](adding-a-standard.md) | Add a standard pack. |
| [data-map.md](data-map.md) | Data classes and AI-vendor register. |
| [privacy.md](privacy.md) | Personal-data labels and rule checks in the data map; GDPR first, other laws as regime files. Proof of concept, untested beyond invented examples. |
| [adding-a-privacy-regime.md](adding-a-privacy-regime.md) | Add another privacy law as data (a regime YAML, a standards pack, pattern parameters). |
| [how-it-finds-personal-data.md](how-it-finds-personal-data.md) | `rr privacy candidates`: code names that look personal, for a person to classify. |
| [how-it-tests-data-subject-rights.md](how-it-tests-data-subject-rights.md) | Test-scaffold packs for data subject rights and privacy controls. |
| [review.md](review.md) | Advisory model review of test quality. |
| [vv-tags.md](vv-tags.md), [vv-check.md](vv-check.md), [vv-compare.md](vv-compare.md) | `vv:` tags and their cross-checks. |
| [migrating-a-legacy-vv-setup.md](migrating-a-legacy-vv-setup.md) | Move your own V&V scripts onto `rr`. |
| [ci/github-actions-drift-scan.md](ci/github-actions-drift-scan.md) | Run the static scan in CI. |
| [ci/rr-ci.md](ci/rr-ci.md) | Run the checks in any pipeline: a pull request report and a publish gate. |
| [validation/README.md](validation/README.md) | Which validation records are public. |
| [../examples/seatwise/README.md](../examples/seatwise/README.md) | A small invented project wired to every command. |
