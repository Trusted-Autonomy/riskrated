# Languages: what RiskRated can read and trace

riskrated finds the decisions in your source (`if (a && b)`) in six languages and, for five of them,
records which tests exercised them. Use this page if your code is not only Python. It says, per language, what is
read, what is refused, what the tracer needs, and what has really been run.

**What to run:**

```bash
rr scan decisions DIR --languages python,rust,typescript,c,cpp,go   # find decisions (default: python only)
rr trace run --language rust                                      # trace one language per run
```

**What it does not do:** none of these languages has a measured miss rate or independent labelling.
The author of the analyzers labelled all corpora.

riskrated reports evidence against checks you state. It is not a compliance or certification tool.
Status: alpha. No language has a measured miss rate or labelling by anyone but the author, and v1.0 claims are withheld for all of them. What differs is how much real code each has met:

| Language | State today | In one line |
|---|---|---|
| Python | **Reference.** Scan, lock, gate, tracer and mutation check run on this repository and on a real non-public service. | Start here. |
| TypeScript | **Scanned on real projects** (open-source libraries and two non-public web projects). Tracer run only on an invented project. | Reads and gates well; tracing real code is untried. |
| Rust | **Scanned on real projects** (two open-source tools and several non-public ones); traced on a real non-public project: its suite passes plain and traced once `[tracing] copy_git = true` is set, and the gate still fails on real evidence gaps (see the table in section 7). | Reads real code; tracing needs care (macros, tests that read git state, processes a test kills). |
| Go, Java, Kotlin, C, C++ | **Built and tested on small invented examples only.** Java and Kotlin tracing could not be run again after the latest changes (no Java runtime on the test machine). | Try it on a small project first and tell us what breaks. |
| Shell, PowerShell, C#, Swift, Erlang, SQL files | **Not read.** The scan lists them as "not analysed". | |

Known limits that decide whether a language works for you:

* A language that is not enabled, or has no analyzer (Erlang, C#, SQL files), is not read, and `rr scan` says so: after the summary line it prints `N source files not analysed: erlang (2): no analyzer exists` (or `...: language not enabled (add to --languages)`). `rr scan --check` fails with `[language-not-enabled]` for the second kind. Run `rr draft languages .` first and pass `--languages`.
* C and C++ decisions inside a macro (`#define` body), an `assert(...)`, an `ALL_CAPS(...)` operand, or a merged boolean whose read is not the next thing to run after the assignment (`int ok = a && b; ... if (ok && c)`, a read inside a branch, a `continue` or `return` in between) stay red in a traced run ("not traceable") and have no waiver route. Firmware with heavy macros cannot reach a green traced gate (section 4).
* Install: `pip install "riskrated[c]"` and the other extras (see [start-here.md](start-here.md#install)). To work on riskrated itself, from a checkout: `pip install '.[c]'`.

Technical detail below.

| Language | Static analysis (`--languages`, analyzer id) | Tracing (`--language`, tracer id) | Extra to install | Status |
|---|---|---|---|---|
| Python | `python` (default), `python-ast-v3` | pytest | none | built, the reference |
| Rust | `rust`, `rust-ts-v1` | `cargo test`, `rust-cargo-v1` | `riskrated[rust]` | built; author-labelled; tracer run on one dependency-free crate |
| TypeScript | `typescript`, `typescript-ts-v1` | `node --test`, `typescript-node-test-v1` | `riskrated[typescript]` | built; author-labelled; tracer run on one fixture project |
| C | `c`, `c-ts-v1` | source probes, `c-probe-v1` | `riskrated[c]` | built; author-labelled; tracer run on small fixtures |
| C++ | `cpp`, `cpp-ts-v1` | source probes, `cpp-probe-v1` | `riskrated[cpp]` | built; author-labelled; tracer run on small fixtures |
| Go | `go`, `go-ts-v1` | `go test`, `go-test-v1` | `riskrated[go]` | built; author-labelled; tracer run on one invented module, section 5 |
| Java | `java`, `java-ts-v1` | Maven or Gradle with JUnit 5, `java-junit5-v1` | `riskrated[java]` | built; author-labelled; corpus compiles (JDK 21); tracer run on small invented Maven projects (section 4b) |
| Kotlin | `kotlin`, `kotlin-ts-v1` | Gradle with JUnit 5, `kotlin-junit5-v1` | `riskrated[kotlin]` | built; author-labelled; corpus compiles except one file `kotlinc` rejects; tracer run on one invented Gradle fixture (section 5b) |
| JavaScript, Erlang, C#, Swift | not built | none | none | section 6 |

A decision whose language has no tracer gets "no tracer for erlang: structural coverage evidence cannot be
produced; this is not a pass". It is never counted as covered. A language with no analyzer at all (`--languages erlang`)
is not accepted (`unknown language 'erlang' (known: c, cpp, go, java, kotlin, python, rust, typescript)`, exit 2).
See section 6.

## 1. The registry and how to add a language

Every caller (scan, lockfile, drift, impact, decision map, tracer, register scope) asks
`riskrated.decisions.languages` for the analyzer that owns a file's suffix. A language is a frozen
`LanguageSupport` record:

| field | meaning |
|---|---|
| `language`, `extensions` | name (`rust`) and lower-case suffixes with a dot (`.rs`) |
| `analyzer_id` | recorded in the lock; changing it is a `config-changed` finding |
| `semantics` | the `EvalModel` the solver uses (`SHORT_CIRCUIT` for every language so far) |
| `extract(source, path, *, condition_cap)` | the decisions of one file |
| `parse_failure` | exception class `extract` raises; becomes a per-file `parse-failure` finding |
| `grammar` | grammar provenance for the lock (`tree-sitter-rust 0.24.2`), or `None` |
| `separator` | joins nested names in decision ids (`.` Python, TypeScript and Java, `::` Rust) |
| `scope_note(path)` | optional: a sentence when a file with a matching suffix is deliberately not analyzed (TypeScript `.d.ts`, Java test and generated sources), else `None` |

Tracing is not a field: a language is traceable when `riskrated/tracing/langs/<language>.py` defines a
tracer (`tracers.get(language)`). See `docs/tracing-a-new-language.md`.

### Enabling a language

```bash
rr scan decisions DIR --languages python,rust,typescript
```

```toml
[scan]
languages = ["python", "rust", "typescript"]
```

* Default is `python` only, so existing scans, locks and reports do not change.
* `--languages` works on `rr scan decisions`, `scaffold`, `scope`, `--check` and `--update`. Not on `--impact`, `gaps` or `--stale-status`.
* Precedence: `--languages`, then `[scan]` in the `--config` file, then the default.
* `[scan]` is strict: an unknown key, an empty or duplicated list or an unknown language name is exit 2. `rr scan` finds `riskrated.toml` in the scanned directory without `--config`. `[scan]` also takes `include` and `exclude` (folders, and files by path glob such as `**/build.rs`): [folders.md](folders.md).
* A file in a registered but not enabled language is never analyzed. If a register row in scope points at one, the exclusion log lists it as `language-not-enabled` (with the flag to add).

### Lockfile

* Python-only scan: exactly the bytes it always wrote (one `config.analyzer`). An old lock with that key is read as Python only.
* More than one language: `config.analyzers` (id per language) and `config.grammars` (package and version per language that has one).
* Drift compares per language. A different analyzer id or grammar version, a language enabled now but not locked, or locked but not enabled now, is the existing `config-changed` finding.

### Scope notes

A file in an enabled language that `scope_note` declines (a `.d.ts`, a Java test source) is not analyzed and is not a parse
failure. `rr scan decisions` prints `NOTE: <sentence>` on stderr and adds a `scope_notes` list to
`--format json` and `--summary` output only when there is at least one. The file is not counted in `files`.

### Tracing is per language

* A tracer is one module in `riskrated/tracing/langs/` implementing `TracerSupport`. Runner, gate, report and mutation check do not change.
* A run traces one language (`[tracing].language` or `--language`). Decisions of another language in the same lock are reported not traced in this run. That is not a pass. With one lock for Python and TypeScript, a Python run printed `PASS` for the Python decision, `FAIL ... not traced in this run` for the TypeScript one and `gate: FAIL` (run 2026-12-14).
* Fix: one lock per language. `rr scan --update . --lock py.lock.json --include 'py/src/**/*.py' --languages python --reviewer you`, then `rr trace run --lock py.lock.json ...`; the same with `ts.lock.json` and `--language typescript`. Both locks were written and the Python run passed (run 2026-12-14). Layouts for a monorepo: [start-here.md](start-here.md#polyglot-and-monorepo).

### Python: a boolean assigned, then tested

`ok = a and b` followed by `if ok:` is one merged decision (`merged_from` set). The Python tracer puts the probes on the right-hand side and records the truthiness of the value assigned, which is what the read tests. It does not trust the analyzer: from the AST it proves that

* the decision is the whole value of `ok = ...` (or `ok: T = ...`) directly in a function, not a module, class or lambda;
* `ok` occurs exactly twice in the function, nested scopes included (the assignment and the read): never rebound, augmented, deleted, `global`, `nonlocal`, a walrus target, an `except ... as` or `import ... as` name, a parameter, a loop variable or captured by a lambda, inner `def` or comprehension;
* the read is the whole test of the next statement of the same block (`if`, `assert`, a ternary that is the whole value of a `return`, an expression or an assignment) or the whole value of the next `return`, under any number of `not`;
* nothing sits between them except `pass`, a bare constant or a constant stored to a name (no call, attribute, subscript, `await`, `yield`, `with`, `try`, `raise`, `return`, `continue`).

An odd number of `not`s is recorded by a new runtime probe, `ovn`, which returns the stored object unchanged and records the negated truthiness; wrapping the value in `not` in the source would call a custom `__bool__` at the assignment and hide it from the taint check. A custom-truthiness operand stays tainted, as before. Chained comparisons compose (`ok = 0 <= x <= 100; if ok:`). Not traceable, each with its own reason: `ok and c`, a chain of such assignments, a `while` test, `elif`, a read in a branch or loop body, a comprehension filter, a `match` guard, any other use of the read. The runtime hash pin was updated for `ovn` (`PINNED_HOOK_DIGEST` in `tracing/hookpin.py`).

Run 2026-12-16 (macOS arm64, CPython 3.12, pytest 9.1): `tests/tracing/test_py_merged.py` rewrites 23 traceable and 22 refused shapes (reason asserted for each), 15 forged merge claims and the wrong-parity claim, and compares results and `__bool__` call order against the original; `tests/tracing/test_e2e_py_merged.py` runs real pytest and the real gate: PASS with every condition PAIR for `if ok`, `if not ok`, `return ok`, `return not ok`, `assert ok`, `return ... if not ok else ...` and a chained comparison, MISSING for a dropped test, mutation killed, a custom `__bool__` operand not PASS ("tainted"), `ok and c`, a call between and a `while` test still red. Not run: Python 3.11, Linux, free-threaded builds.

### Add-a-language checklist

1. `decisions/analyzer_<lang>.py` with `LANGUAGE`, `SEMANTICS`, `ANALYZER_ID`, `extract(...)`, a `ParseFailure` class and, for grammar languages, `grammar_version()`. Raise `GrammarMissingError` (naming the install command) when the extra is absent; never skip the file. Languages sharing a tree walk (C and C++: `analyzer_cfamily.py`) each keep a thin module with its own `_parser`.
2. One `register(LanguageSupport(...))` call at the bottom of `decisions/languages.py`.
3. An optional extra in `pyproject.toml` (core dependency stays `pyyaml`). Run `uv lock`.
4. A hand-labelled corpus `tests/decisions/<lang>_corpus/` with an expected-decisions table per file, and a go/no-go note here.
5. A scaffold generator if the language gets failing test stubs (`decisions/scaffold.py`).
6. A section here with the same sub-headings as sections 2 to 4.
7. Optional: a tracer, per `docs/tracing-a-new-language.md`. Until it exists the language reports "no tracer" (as Erlang does).

No other file changes: scan, lock, drift, scope, impact and the map dispatch on the registry.

## 2. Rust

Analyzer `rust-ts-v1`, grammar `tree-sitter-rust` (0.24.2 used). Tracer `rust-cargo-v1`.

### Install

```bash
pip install "riskrated[rust]"      # to work on riskrated itself, from a checkout: pip install '.[rust]' or uv sync --extra rust
```

The extra allows `tree-sitter>=0.25,<0.27` and `tree-sitter-rust>=0.24,<0.25`. (`[rust]` is the extra name; see
[start-here.md](start-here.md#install).)

| Case | What happens |
|---|---|
| Rust files in an enabled scan, extra missing | exit 2, message names the install command; never skipped |
| any `ERROR` or `MISSING` node | per-file `ParseFailure` with line and column of the first error; exit 1 from `--check` |
| expression nesting deeper than 250 | per-file failure, not a traceback |

### Static analysis: what it finds and what it refuses

`&&` and `||` are lazy and cannot be overloaded in Rust (`a && b` on a user type with `BitAnd`/`BitOr` is
`E0308 expected bool`, checked with rustc 1.97.1). Model: `SHORT_CIRCUIT`, as Python.

#### What is a decision

| form | example |
|---|---|
| `if` | `if a && b { }`, each `else if` |
| `while` | `while !v.is_empty() && n < max { }` |
| `ternary` | `let v = if a && b { x } else { y };`, a tail `if/else` chain |
| `match-guard` | `x if x > 10 && strict => ...` |
| `return` | `return a \|\| b`, a closure body, the tail expression of a function or closure |
| `assign` | `let ok = a && b;`, `*out = a && !b`, `const X: bool = A && B;` |
| `let-else` | `let true = (a && b) else { return };` |
| `assert` | `assert!(a && b)`, `debug_assert!(...)` condition |
| `argument` | `f(a \|\| b)`, `Some(a? && b?)`, extra `assert!` message arguments |
| `expression-statement` | `a && bump(h);` |
| `other` | struct fields, array elements, a tail `unsafe` block, anything else |
| `bit` (id kind) | non-short-circuit `&` / `\|` |

| Construct | What happens | Why |
|---|---|---|
| `!(a && b)` | `not (A and B)` | `!` is a tree node |
| lone `!x`, lone comparison | not a decision | not compound |
| `a < b` | one condition | comparisons are leaves |
| `if let P = e && cond`, edition 2024 let chains | one opaque condition per `let` (text is the whole `let P = e`) plus the other operands; every such decision has a note | bindings and fallibility are not modelled |
| `if let`, `while let`, `let ... else` alone | not a decision | no binary operator |
| `&` / `\|` with boolean-by-syntax operands (comparison, `&&`/`\|\|`, `!`, `true`/`false`, `matches!(...)`, nested such) | decision, id kind `bit` (`bits::bit1`); note: all operands always run, so `U` means "cannot change the outcome", not "skipped" | both sides evaluate |
| `flags & MASK`, `x.is_some() & y.is_some()`, `n & m \| 1` | not decisions | no types |
| code in `tests/` or `#[cfg(test)]` | analyzed like any other; decisions in `#[cfg(test)]` or a `#[test]` fn carry a note | not special-cased |

#### Macros

The analyzer reads written source, not macro expansion. Token trees are re-parsed as expressions for
these macros only:

| Macro | What is read |
|---|---|
| `assert!`, `debug_assert!` | first argument is the condition (`assert`); message arguments scanned (`argument`) |
| `assert_eq!`, `assert_ne!`, `debug_assert_eq!`, `debug_assert_ne!` | the equality is a leaf; each operand and message argument is analyzed only if it has `&&`/`\|\|` |
| `matches!(e, P if guard)` | the guard is a decision (`match-guard`); the pattern is not. As an operand of `&&`/`\|\|`/strict `&`/`\|` it is a leaf |

Any other macro invocation with `&&` or `||` anywhere in its token tree (`println!`, `format!`, `vec!`,
`write!`, `log::info!`, user macros) gets one **unanalyzable** decision "inside macro name!" (per
outermost invocation). A `macro_rules!` body with `&&`/`||` is one unanalyzable decision "inside
macro_rules! name". Listed-macro arguments that do not parse as expressions: unanalyzable with that
reason. `&&x` (reference) and `|| 1` (closure) are told from operators by the preceding token.

#### What it refuses (unanalyzable; `unanalyzable-in-scope` when in scope)

| Construct | Why |
|---|---|
| anything in a macro other than the three above | no expansion |
| a boolean assigned to a `const`/`static`, a place (`*out = ...`, `s.f = ...`), through destructuring, or in a closure body assignment | consumers are outside the data flow |
| an assigned boolean that breaks the single-assignment rule | below |

**Assigned booleans.** `let ok = a && b || c;` merges into the decision that reads `ok` only if `ok` is
bound once in the function, read once, not re-bound between, not captured by a nested function or
closure, and not escaped (passed to a call, stored, used in a format string like `{ok}`). Shadowing
(`let ok = !ok;`) is a re-bind. Otherwise it stays its own decision, unanalyzable, with the reason
(for example "is bound 2 times").

#### Ids

`path::function::ordinal`, kind counters as in Python.

| item | function part |
|---|---|
| free fn | `name` |
| inherent method | `Type::name` (generics stripped) |
| trait impl method | `Type::Trait::name` |
| trait default method | `Trait::name` |
| `impl Trait for &u8` | `&u8::Trait::name` |
| module | `outer::inner::f` |
| closure | enclosing function, ordinal part `closure<k>` (`filt::closure2`) |
| nested `fn` item | `outer::inner` (its own scope) |
| outside any function | `<module>` |

`vvtags` names only the bare function a `// vv:` tag is on; decision ids qualify it so two `new`
methods in different impls do not collide. The last `::` segment of the decision function equals the
vvtags name (`tests/decisions/test_analyzer_rust.py` checks this on the tagged corpus files).

#### Known gaps

| Gap | Effect |
|---|---|
| no miss rate; corpus labelled by the analyzer's author | v1.0 claim **withheld**; labelling by someone else **still open** |
| `!x` is boolean not or bitwise not; no types | inside a strict `&`/`\|` it is read as boolean and the note says so |
| `&` / `\|` between method calls or overloaded types | not decisions |
| tail `if/else` of a unit-returning function | `ternary`; a tail `unsafe` block is `other` |
| mutation through method calls (`flag.set(...)`) | invisible; calls assumed pure and deterministic |
| a stateful call repeated in one decision (`it.next() == 1 && it.next() == 2`) | in Go, Java, Kotlin, C and Python (`r.Next() == 1 && r.Next() == 2`, `getchar()`, `next(it)`) the two calls read as one value, so `TT` is dropped as `infeasible-by-coupling` and no test is required for it. Documented, not fixed; see [how-it-scans.md](how-it-scans.md) section 7 |
| `let` pattern bindings | not modelled |
| `#[cfg(...)]` | not evaluated; every branch read as written |
| `macro_rules!` expansions, procedural macros | unanalyzable or invisible |
| `sample`, `census`, `--impact`, `--stale-status` | Python only; **[UNVERIFIED]** for Rust |
| pinned grammar commit and hash | not done; only the package version is recorded |

### Tracing

`rr trace run --language rust` (or `[tracing] language = "rust"`). It copies the project, wraps each
in-scope condition and decision in a pass-through call, adds a tiny pinned runtime crate to the copy's
`Cargo.toml`, runs `cargo test --offline` there and once on an untouched copy, and requires the same
tests to pass in both. The original tree is never changed and no `target/` appears in it. A trace is
evidence against a decision, never a pass.

**Needs:** `cargo`, `rustc` (and `rustdoc` for doctests), usable offline: dependencies must already be in
the cargo cache or vendored. The crate this was tested on has none, so building a project with
dependencies offline is **[UNVERIFIED]**.

```toml
[tracing]
language = "rust"
test_args = ["--workspace", "--", "--test-threads=1"]

[tracing.options.rust]
cargo = "/path/to/cargo"      # optional: another cargo
```

* `test_args` goes to `cargo test`. Before `--`: cargo arguments (`--workspace`, `-p NAME`, `--features X`, `--release`). After it: test-harness arguments (`--test-threads=1`, a name filter).
* `-q`, `--nocapture` and `--format` change harness output; the run is refused when results no longer add up.

#### How it works

* **Rewrite** (`langs/_rust_rewrite.py`). Conditions become `::rr_trace_rt::cond(k, pos, <condition>)` (`cond_t` when side-effecting), decisions `::rr_trace_rt::end(::rr_trace_rt::begin(k), <decision>)`. Calls, not blocks: value unchanged, condition runs once, order and temporaries as before, no newline added.
* **Assigned booleans.** `let ok = a && b;` then `if ok {..}` is one merged decision. The probes go on the initializer and the outcome probe records the value assigned, which is what the read sees; for `!ok` the lock holds the negation and the initializer becomes `let ok = !::rr_trace_rt::end(::rr_trace_rt::begin(k), !(<decision>));` (recorded outcome negated, stored value unchanged; the runtime and its pin are not touched). The tracer does not trust the analyzer's merge: it re-derives from the source that the `let` is plain (not `mut`, no pattern, no `else`) in a function block outside any closure, that the read is the very next statement (comments aside) and the whole condition of an `if`/`while` or the whole value of a `return` or of the function's last expression (under parentheses and `!`), and that the name occurs exactly twice in the function (macro tokens, struct shorthand and `{ok}` in format strings counted). Adjacency, not "nothing that can leave in between", because indexing, arithmetic, calls and `assert!` can all panic and an unread recorded vector is not evidence.
* **Self-check.** Re-parse, strip the probes: the flat token tree must equal the original (macro arguments such as `assert!` included) and the probes found must be exactly the planned ones; else the file is untraceable.
* **Runtime** (`tracing/rust_runtime/`, no dependencies, pinned by SHA-256, installed from the run directory, never copied into the sandbox tree). Inert unless `RR_TRACE_MODE=trace`. Per-thread frame stack; observations filed under `<test binary>::<thread name>`; each probe's `Location::caller()` checked against the planned sites. Anomalies: `probe-from-unexpected-site`, `probe-without-start`, `outcome-without-start`, `interrupted-evaluation`. A `?`, `return`, `break`, `continue` or panic inside a decision drops that evaluation.
* **Results** come from cargo's `test NAME ... ok|FAILED|ignored` lines up to each binary's `failures:` line (output cannot forge one), checked against the `test result:` summary. Tags: `// vv: req:ID` before the `#[test]`, matched by function name and module path; an ambiguous match gives no tag. The evidence file also records files rustc loaded (dep-info) and whether an instrumented file was modified. An `#[ignore]`d test is skipped, never a pass. A scaffold stub (`find_unfilled_rust_stubs`) fails.
* **Reruns and mutants:** `cargo test ... -- --exact NAME...`. The mutation check negates one leaf (`!(leaf)`) in a plain copy without runtime; test failure = kill, compile error = error.
* **Environment scrubbed:** `RUSTFLAGS`, `RUSTC*`, `CARGO_BUILD_*`, `CARGO_TARGET_*`, `CARGO_PROFILE_*`, `CARGO_TARGET_DIR`, inherited `RR_TRACE_*`. The copy builds into its own `target/`.
* **Cargo.lock.** The copy's `Cargo.lock` is put back after each run. A lock the project had stays bound as a test input (a change after the run makes the evidence stale). A lock cargo made up in the copy (project without one) is removed, so `rr trace check` does not see a file the tree never had.

#### What fails closed (reason in the report)

| Construct | What happens |
|---|---|
| decision in a `const fn`, `const`/`static` item, const block, enum discriminant, array length | untraceable |
| `let` chains; non-short-circuit `&`/`\|`; `.await` inside the decision | untraceable |
| macros other than `assert!`, `debug_assert!`, `assert_eq!`/`assert_ne!`, `matches!` | untraceable |
| assigned boolean `let ok = a && b;` read by the very next statement (`if ok`, `while ok`, `return ok`, a tail `ok`, also `!ok`) | traced at the assignment |
| assigned boolean with a statement between assignment and read, `ok && c`, a chain, a read in a branch, `else`, loop body, closure, match guard or `assert!`, `let mut`, a name used more than twice | untraceable |
| a file already using the name `rr_trace_rt` | untraceable |
| instrumented `build.rs`; a package on edition 2015; a dependency already named `rr_trace_rt` | whole run refused. The message for `build.rs` gives the fix: `[scan] exclude = ["**/build.rs"]`, then `rr scan --update` |
| a struct-pattern field with an attribute (`Ev::Job { id, #[cfg(windows)] handle, .. }`) | untraceable: the scan reads the file with the attribute blanked (grammar gap, [how-it-scans.md](how-it-scans.md#7-what-it-cannot-see)); rewriting it would drop the attribute |

#### Limits

| Limit | Effect |
|---|---|
| source level only | the instrumented debug build, not the shipped binary |
| `#[cfg]` not evaluated | a decision in a disabled `cfg` block shows as never reached |
| side effects guessed from syntax (assignment, `&mut`, `unsafe`, block with statements, loops, unknown macros, method names such as `next`, `pop`, `push`, `fetch_add`, `store`) | a call to an ordinary function that mutates state is not detected. A tainted observation is never evidence |
| threads | a spawned thread (`std::thread::spawn`, multi-thread `tokio`) has no thread name: filed `<outside-test>`, no evidence. `current_thread` async tests work. A test named `main` is not attributed |
| doctests; `harness = false` targets | doctests give no evidence; `harness = false` not read |
| same-named test in two binaries of one package | counts as one test |
| closures, generics, `impl` blocks | not restricted by the rewrite; the fixture does not exercise closures or generics, so **[UNVERIFIED]** end to end |
| `deny(warnings)` | a probe can trip a lint such as `unreachable_code`; shows as a failed traced run, never as evidence |
| `.cargo/config.toml` | not scrubbed (`runner`, `rustflags`, wrapper apply) |
| proc-macro crates, `#![no_std]`, Windows | **[UNVERIFIED]** (only macOS run) |
| hostile test | not defended: a test can write the evidence directory; the `Location::caller()` check matches by path suffix and does not stop a test calling the probes itself |

Scaffold: `rr scan scaffold FILE.rs --decision ID` writes one failing `#[test]` stub per vector
(panics with the scaffold sentinel, tagged `// mcdc:` and `// vv:`). Unfilled stubs never satisfy a gate.

### What was and was not run

* Corpus `tests/decisions/rust_corpus/`: 57 files with `// expect:` lines derived by reading the Rust. `test_rust_corpus.py` compares them and compiles every file with `rustc --edition 2024 --crate-type lib` (skipped if `rustc` is absent). Run (rustc 1.97.1): all 57 compile, all tables match. A statement about these 57 files only. Six hand mutations of the analyzer were each caught.
* Spike: `tree-sitter 0.26.0` and `tree-sitter-rust 0.24.2` install from wheels and parse on macOS arm64, CPython 3.13.
* Tracer, run (macOS, rustc 1.89; dependency-free crate; 24 tests in `tests/tracing/test_rust_tracer.py`): green suite and gate on covered and uncovered pairs; failing test gives no evidence; tainted condition; `const fn`, `.await` and macro-argument decisions fail closed; drop order and `?` identical with and without probes; `--exact` reruns; mutation check; workspace member; modified runtime refused; edition 2015 refused.
* Merged booleans (`let ok = a && b; if ok {..}`), tracer, run (macOS arm64, rustc and cargo 1.100.1): `tests/tracing/test_rust_merged.py` rewrites 20 traceable and 21 untraceable shapes (reason text asserted for each), refuses 12 wrong merge claims from a deliberately forged analyzer, refuses a lock/source disagreement and a stale negation, and runs an invented crate through the real `cargo test` and the real gate: PASS with every condition PAIR for `if ok`, `if !ok`, a tail `ok` and `!ok`, `let r = if !ok ..` on a `!(a && b)` initializer and an assignment repeated in a `while` body; `ok && c` and a panicking statement between stay red; a dropped test gives a missing pair (plain and negated read); mutation killed. Dropping the negation, the adjacency proof or the occurrence count (deliberate breaks, then reverted) failed 10, 8 and 6 tests.
* **[UNVERIFIED]** (not run): a real Rust repository whose trace gate passes (a real non-public project was traced and its suite passes under `copy_git`, but the gate fails; see section 7, so the "real Rust sample" acceptance is **not met**); a project whose dependencies are not already in the cargo cache (the real project's were); a `tokio` test; a proc-macro crate; Python 3.11 and Linux wheels (checked only through `uv lock`); Windows; other grammar versions; the Rust MC/DC toolchain spike (not done).

## 3. TypeScript

Analyzer `typescript-ts-v1`, grammar `tree-sitter-typescript` (lock records the installed version; 0.23.2
used). Tracer `typescript-node-test-v1`.

### Install

```bash
pip install "riskrated[typescript]"      # from a checkout, to work on riskrated itself: pip install '.[typescript]' or uv sync --extra typescript
```

The extra allows `tree-sitter>=0.25,<0.27` and `tree-sitter-typescript>=0.23,<0.24`. Extra missing with
TypeScript files in an enabled scan: exit 2 naming that command; never skipped. An `ERROR` or `MISSING`
node is a per-file `ParseFailure` (line, column). Nesting deeper than 250 is a per-file failure.

| suffix | grammar |
|---|---|
| `.ts`, `.mts`, `.cts` | TypeScript |
| `.tsx` | TSX (`<T>x` casts are a parse failure there; JSX is valid, including a bare `&` in JSX text or an attribute string such as `Terms & Conditions`, which the grammar cannot read and `rr scan` works around) |
| `.d.ts`, `.d.mts`, `.d.cts` | skipped with a scope note: no executable code |
| `.js`, `.jsx`, `.mjs`, `.cjs` | **not analyzed.** JavaScript is not claimed |

**Grammar defect, handled by failing closed.** tree-sitter-typescript 0.23.2 attaches a postfix non-null
`!` to the whole unparenthesized logical expression before it: `a && b!.length > 0` reads as
`(a && b)!.length > 0`, which changes the conditions.

| Case | What happens |
|---|---|
| the wrapper is an operand (of a member access, call, subscript, binary or unary expression) | `ParseFailure`: parenthesize, `a && (b!.length > 0)` |
| the wrapper is consumed whole (`return a! && b!`) | same structure as intended; `!` peeled, left out of the hash |

Other grammar defects, if any, are unknown.

### Static analysis: what it finds and what it refuses

`&&` and `||` short-circuit: model `SHORT_CIRCUIT`. JavaScript `&&` / `||` return an operand, not a
boolean (see "Value semantics").

#### What is a decision

| form | example |
|---|---|
| `if` | `if (a && b) {}`, each `else if` |
| `while` | `while (!done && i < n)`, `do {} while (a \|\| b)`, `for (;a && b;)` |
| `ternary` | `a && b ? x : y` (the test only) |
| `return` | `return a \|\| b`, an arrow function body |
| `assign` | `const ok = a && b;`, `x = a \|\| b`, `x \|\|= y`, a class field initializer |
| `argument` | `f(a && b)`, `expect(a && b)` |
| `template` | `` `${a \|\| b}` `` |
| `jsx-child`, `jsx-attribute` | `{p.user && p.admin && <b/>}`, `title={a && b}` (TSX) |
| `expression-statement` | `a && cb();` |
| `switch` | `switch (true) { case a && b: ... }` (one decision, unanalyzable by design) |
| `other` | any other position (object field, operand of `>`, ...) |

| Construct | What happens | Why |
|---|---|---|
| `!(a && b)`, `!a && !b`, `!!a` | `not (A and B)`, `not A and not B`, collapses | `!` is a tree node |
| lone `!x`; `switch` without `true` | not a decision | |
| comparisons, `instanceof`, `in`, `typeof x === "s"` | leaves | value-coupling reads `===`, `==`, orderings, `typeof` and truthiness of one operand against literals, with JavaScript semantics; `in` and `instanceof` stay opaque ([how-it-scans.md](how-it-scans.md) section 4) |
| `&` and `\|` | not decisions; never visited in types | bitwise; TypeScript rejects them on booleans |
| optional chaining `a?.b` | never a decision, even when it guards a call; `o?.a?.b` is one condition | the planned "only when it guards a consequence" rule is **not built** |
| `a ?? b` | decision `A or B`, `value_select`; tests null and undefined. Never merged into a `&&`/`\|\|` table: in `(a ?? b) \|\| c` it is one opaque condition of the outer decision and its own decision. Operand text is normalized to `<operand> != null` so hashes cannot collide with `\|\|` | different family |
| `x \|\|= y`, `x &&= y`, `x ??= y` | two-condition decision `x \|\| y` (`&&`, `??`), always `value_select`; note: left side is also the target | |
| callback in `describe` / `it` / `test` (also `.only`, `.skip`, `.each`) | analyzed; note `inside test code: describe("x") > it("y")` | not special-cased |
| parentheses, `x as T`, `x satisfies T`, `<T>x`, `x!` at the edge of a condition | peeled | type-only syntax |

#### Value semantics

When `&&` / `||` is not a branch test (`if`, `while`, `for`, ternary test) and its last operand is
clearly a value (string, number, template, array, object, `null`, `undefined`, regex, function, `new`,
JSX), the decision is `value_select`: `const list = a || [];`, `return b || "none"`, `{p.user && <b/>}`.

* It is listed (the control flow is real) and is not subject to the assigned-boolean rule.
* Its note: a condition is true when its operand is truthy (not false, `0`, `-0`, `0n`, `""`, `null`, `undefined`, `NaN`).
* A *literal* last operand (`a ?? ''`, `a || 0`, `a || []`) is folded out of the decision instead of kept as a condition that can never be false; see [how-it-scans.md](how-it-scans.md) section 4.1. A name, call or member access as last operand stays a condition.
* Truthiness is not modelled beyond that note; no types.

#### Assigned booleans

`const ok = a && b; if (ok) {}` merges when `ok` is bound once (a reassigned `let`, `ok++`, `ok += x` are more
bindings), read once in a later statement of the same block, not in a nested function or closure, and no
name in the expression is re-bound between. `if (!ok)` merges as `not (A and B)`. Otherwise it stays its
own decision, unanalyzable with the reason. An anonymous arrow or function expression is its own
data-flow scope.

#### What it refuses (unanalyzable; `unanalyzable-in-scope` when in scope)

| Construct | Why |
|---|---|
| `switch (true)` with `&&`, `\|\|` or `??` in guards | a list of guards evaluated in order. One decision for the head; guard text is in the hash, so a changed guard shows as drift |
| assigned booleans breaking the rule above | |
| assignment to a class field, an existing variable or property with `=`, a destructuring pattern, or outside any function | "consumers are outside this expression's data flow" |
| more conditions than the configured cap | cap exceeded |

#### Ids

`path::function::ordinal`, kind counters as in Python. Names are made safe for `dec:` tags: whitespace,
`,`, `@`, `#` become `_`.

| item | function part |
|---|---|
| function declaration | `name` |
| method | `Class.name`; getter `Class.get:name`; setter `Class.set:name`; private `Class.private:name` |
| arrow or function expression assigned to a const, let, var, property or field | that name (`pick`, `Btn.onClick`) |
| object literal member | `obj.name`; unnamed object `<anonymous>.name` |
| `export default function () {}` | `default` |
| namespace | `Util.both` |
| nested named function | `outer.inner` (its own scope) |
| static block | `Class.<static>` |
| class field initializer | `Class.field` |
| anonymous callback | enclosing function, ordinal part `closure<k>` (`run::closure1`) |
| outside any function | `<module>` |

Anonymous callbacks use Rust's `closure<k>` series, so adding a callback never renumbers existing ids.
`functions()` still reports each callback as `<anonymous>`.

**vvtags.** The scanner attaches a `// vv:` tag only to an `it(`, `test(` or `it.each` call, named by the
callee. So `functions()` also returns each `describe` / `it` / `test` call as an item (`kind` `suite` or
`test`, `qualified` `it(title)`). `tests/decisions/test_analyzer_typescript.py` checks, for every tagged
corpus file, that the nearest named item after each tag is a `test` item with the scanner's name.

#### Known gaps

| Gap | Effect |
|---|---|
| no miss rate; corpus labelled by the analyzer's author | v1.0 claim **withheld**; labelling by someone else **still open** |
| no real-world TypeScript sample | **partly met**: scanned, not labelled by anyone else, and traced on one real file (see section 7, "Real-project runs") |
| no types | `!x` is boolean not; `&&` on non-booleans read as short-circuit control flow; getters, setters, Proxy and `valueOf` can make evaluation side-effectful; calls assumed pure |
| conditional types, `enum` / `declare` / `import` forms; overload signatures and abstract methods | not decisions, not visited |
| non-null grammar defect | handled by refusing the file, not repairing the tree |
| pinned grammar commit and hash | not done; only the package version is recorded |
| rewriting spike | not done as a separate study; the rewriter checks itself on every file it rewrites |
| `sample`, `census`, `--impact`, `--stale-status` | Python only |

### Tracing

`rr trace run --language typescript`. It copies your project, adds probe calls around every condition of
every locked TypeScript decision, runs your `node --test` suite there, and records which conditions were
true or false per test. The Python gate then asks whether each condition has an independence pair among
passing tests. A probe hands back the value it was given, and a run without probes must agree test by
test. Evidence against the stated criterion for the tests that ran, not a pass.

**Needs:** Node 23.6 or newer (runs `.ts` itself by removing type annotations) and `node:test` tests that
import your `.ts` files and nothing from `node_modules`. Tag each test with a comment directly above its
`it(` or `test(`:

```ts
// vv: req:REQ-1
it("rejects a missing admin", () => { /* ... */ });
```

```toml
[tracing]
language = "typescript"
test_args = ["tests/**/*.test.ts"]      # default when empty: **/*.test.ts

[tracing.options.typescript]            # optional
node = "node"                           # or a path to a node binary
node_args = []                          # extra node flags, for example a loader
```

#### How it works

* **Rewrite.** The tracer finds each expression by the lock's span, re-reads its operand tree on its own and requires the lock's `source_hash`, else the decision is untraceable. It inserts text at tree-sitter byte offsets (comments, formatting, line numbers untouched). `x` becomes `__rr.c(__rr_h, POS, (x))`; the expression becomes `__rr.s(K, FAM, (__rr_h) => (EXPR))`. `&&`, `||`, `!` are one family (truthiness); a `??` chain is its own. With `await` in the operands: `(await __rr.a(K, FAM, async (__rr_h) => [(EXPR)]))[0]` (the array stops a promise result being unwrapped).
* **Self-check.** Re-parse, replace every probe and thunk by what it wraps; the token stream must equal the original's, comments included. Any difference (an automatic-semicolon-insertion change, say) makes the file untraceable. The original tree is never written.
* **Run.** `node --import=<runtime> --test --test-reporter=<reporter> ...` in the copy, every `NODE_*` variable but `NODE_ENV` removed. The runtime (three `.mjs` files, standard library only, pinned by SHA-256) is preloaded into every test-file process; it freezes `globalThis.__rr`, checks the plan hash and each loaded file's hash against the manifest, and refuses a probe whose call site is not the decision's own file and line range. The reporter writes results and the `// vv:`, `// mcdc:` and scaffold tags in `rr-trace-jsonl-v1`.
* **Attribution.** Root-level `beforeEach` / `afterEach` hooks name the running test; observations are filed under `<file>::<describe > it>`. Work outside a test is `<outside-test>`; overlapping tests `<ambiguous>`. Neither counts.
* **Evidence rules (as Python).** A failing test supplies no vector; witnesses rerun by exact name (`--test-name-pattern`); plain and traced runs agree per test; scaffold stubs never satisfy; the mutation check (`mutation = "listed"` or `"all"`) negates one condition at a time without probes and needs a test to fail. An endless-loop mutant dies by `timeout_seconds`.
* **Taint.** Truthiness and `!= null` run no user code and probes observe the value the program used, so a side-effecting condition (a call, `x++`) is evaluated once and observed exactly; the runtime never marks taint. Exception: legacy `document.all`. A getter or `Proxy` behind a condition runs once, as in the original.

#### Runners and files

| Item | Status |
|---|---|
| `node --test`, Node 23.6+, `.ts` tests | supported |
| `.mts`, `.cts` tests | **[UNVERIFIED]**; the default glob finds only `*.test.ts` |
| vitest, jest, mocha, `tsx`, `ts-node`, bundlers, `--test-isolation=none` | not supported; the settings check refuses isolation, reporter, preload and loader flags in `test_args` and `node_args` |
| `.tsx` | rewritten and self-checked, but Node does not run them; needs a loader in `node_args`, **[UNVERIFIED]** end to end |

#### What fails closed and what it cannot see

| Case | What happens |
|---|---|
| `a \|\|= b`, `&&=`, `??=` | untraceable with a reason |
| `yield` in a condition | untraceable with a reason |
| `switch (true)`; unanalyzable decisions | untraceable, analyzer's reason |
| assigned boolean tested in a later statement (`const ok = a && b; ... if (ok)`) | traced at the assignment when the tracer proves from the source that the read is the next thing that runs: a `const` or `let` declared by that one initializer directly in a function's block, a name that occurs only twice in the function, the read the whole test of an `if`, `while`, `for` or ternary or a `return` value in the same block, and between them only declarations of literals and functions (JavaScript can throw from a call, a property access, `await`, `new` or any operator, so anything else between is refused). A negated read (`if (!ok)`) records the negated outcome and stores `Boolean(value)`; a value read (`return ok`) stores the value unchanged. Untraceable, each with its own reason: `ok && c` or a chain, `var`, a name used a third time (closure, callback, second read, reassignment), a read inside a branch, `else`, loop body or callback, a `do`-`while`, anything but a literal declaration between the two, a `??` initializer, `yield`, a function using `eval` or `with` |
| a source file that mentions `__rr` | untraceable; run fails closed |
| `await` in a condition | traced, but the thunk adds microtask ticks; a test depending on exact tick order can differ between runs, which the gate reports |
| setup and teardown hooks | credited to that test (not distinguishable from the body) |
| overlapping tests (`concurrency`); timers outliving a test | filed under a pseudo test; evidence lost, never misattributed |
| two tests with one full name in one file | one test to the gate |
| decorators, enums, namespaces with values, parameter properties | not handled; Node's type stripping rejects most, so such projects cannot be traced |
| child process, worker thread, other runtime | not traced |
| `node_modules` | not copied: tests may use only Node built-ins and project files |
| call-site check | file and line range, not column |
| helper test modules | not individually hashed (only test files named in results, and `package.json` / `tsconfig.json`) |
| `// vv:` tags | read only from comment lines directly above `it(` / `test(` |
| scaffold generator | `rr scan scaffold FILE.ts --decision ID` writes failing vitest stubs (sentinel `riskrated scaffold: not satisfying`, tagged `// mcdc:` and `// vv:`) that this runner cannot run; port to `node:test` by hand. Unfilled stubs (`find_unfilled_typescript_stubs`) never satisfy a gate |

### What was and was not run

* Corpus `tests/decisions/typescript_corpus/`: 52 files (`.ts`, `.tsx`, `.mts`, `.cts`, one `.d.ts`), `// expect:` lines written before running the analyzer. The comparison found two label mistakes and the grammar defect.
* `test_typescript_corpus.py` compares the tables and, when `tsc` is on `PATH`, compiles every file with `tsc --noEmit --strict --target es2022 --module esnext --moduleResolution bundler --jsx preserve` (skipped when absent; `npx tsc` is not used because without the package it resolves to a placeholder). Run: all 52 compile under TypeScript 5.9.3, all tables match. Five hand mutations were each caught.
* Tracer, run (macOS arm64, Node 23.11.1): `tests/tracing/test_typescript_tracer.py` rewrites and self-checks every corpus file (including `.tsx`), compares output with and without probes, and runs a fixture project through real `node --test` and the real gate (green, deleted, failing, flaky, scaffold and mistagged tests, untraceable decisions, mutation kills and survivors, overlapping tests).
* The generated vitest stubs were type-checked against a stand-in `vitest` declaration; **not run under vitest**.
* Merged booleans (`const ok = a && b; ... if (ok)`), tracer, run (macOS arm64, Node 23.11.1): `tests/tracing/test_typescript_merged.py` rewrites 28 traceable and 29 untraceable shapes (the reason text is asserted for each), refuses 16 forged merge claims the analyzer would not produce, checks that the rewritten program prints byte-identical output to the original over 14 values per operand (a value read, a negated read, `!!`, ternary, `while`, per-iteration assignment, `await`), and runs a project through real `node --test` and the real gate: PASS with every condition PAIR (`if (ok)`, `if (!bad)`, a ternary, `return r` where the value must survive, `return !r`, an assignment repeated in a `for` body, a negated read of an `await` initializer), MISSING for a dropped test (plain and negated read), mutation killed, and `ok || c` and a call between the two still red. Three deliberate breaks, then reverted (drop the negation from the recorded outcome; drop the outer `!`; drop the in-between or name-twice proof) were each caught by the tests that cover them.
* **[UNVERIFIED]** (not run): Linux and Windows; Node versions other than 23.11.1; `.tsx` under a loader; real TypeScript repositories; Python 3.11 and Linux wheels (checked only through `uv lock`).

## 4. C and C++

riskrated reads C and C++ for `&&`, `||` and `!` decisions without running the compiler. Both analyzers
read the text as written, before the preprocessor, so they say where the logic is and say plainly where
they cannot (macros, `#if` branches). It is not a MISRA check and has no types: it cannot tell a `bool`
from an `int`, or a built-in `&&` from an overloaded one.

**Read this before choosing riskrated for C or C++ firmware.**

* **Macro-heavy code cannot go green in a traced run.** A decision in a `#define` body, in an `assert(...)` or other `ALL_CAPS(...)` call, or as an `ALL_CAPS(...)` operand is "FAIL ... not traceable". So is a merged boolean the tracer cannot prove safe (see "What fails closed"). The trace gate has no waivers: `--dispositions` only annotates a gap and never turns the decision green. Run 2026-12-14 on a four-decision file: the macro-body, `assert` and merged-assignment decisions stayed red; the plain `if (a && (b || c))` passed. (Since then the simple merged shape, `int ok = a && b; if (ok)`, is traced: see "How it works".) A code base with many macro decisions can never reach a green traced gate. (Static `rr scan --check` can answer an unanalyzable decision with a gap-disposition record; the trace gate cannot.)
* **No statement or branch coverage.** riskrated measures condition combinations in decisions only. A single-condition `if (x)` is not a decision, so it produces no evidence.
* **Host build only.** Out of scope: MCU and cross-compiled targets, bare-metal, RTOS tasks, tests that run only on hardware (HIL), object-code or on-target coverage, and a link between source MC/DC and the shipped binary.
* **A `make` or CMake build** is your own `build` command; it was not run (see "What was and was not run").

| | C | C++ |
|---|---|---|
| analyzer id | `c-ts-v1` | `cpp-ts-v1` |
| grammar | `tree-sitter-c` (0.24.2 used) | `tree-sitter-cpp` (0.23.4 used) |
| extra | `pip install "riskrated[c]"` | `pip install "riskrated[cpp]"` |
| suffixes | `.c`, `.h` | `.cc`, `.cpp`, `.cxx`, `.hpp`, `.hh`, `.hxx` |
| id separator | bare function name | `::` |
| semantics | short circuit | short circuit |
| tracing | `c-probe-v1` | `cpp-probe-v1` |

### Install

Each extra allows `tree-sitter>=0.25,<0.27` and its grammar (`>=0.24,<0.25` C, `>=0.23,<0.24` C++).
Enable with `--languages c`, `--languages cpp` or `[scan] languages = ["c", "cpp"]`.

| Case | What happens |
|---|---|
| files in an enabled scan, extra missing | exit 2 naming the install command (its text says `pip install 'riskrated[c]'`; run that command); never skipped |
| `ERROR` or `MISSING` node | per-file `ParseFailure` (line, column) |
| nesting deeper than 250 | per-file failure |
| BOM | ignored |
| a `.h` that is really C++ (`class`, template, `namespace`) | `.h` always goes to the C analyzer, so: `parse-failure`; the message says to rename it `.hpp`, `.hh` or `.hxx` and enable `cpp`. Never read as C++ silently, never skipped. `rr draft` reports it in its notes |
| a C++ file named `.C` | read as C (suffix matching is lower-case) |

### Static analysis: what it finds and what it refuses

#### Code the grammar cannot read (fails closed)

Nothing is preprocessed, so source valid only after macro expansion can be a parse failure.

| Case | What happens |
|---|---|
| statement macro taking a block, `FOR_EACH(it, head) { ... }` | file fails; no fix short of expanding the macro |
| preprocessor conditional cutting through an expression (`a` / `#ifdef X` / `&& b` / `#endif`) | file fails |
| `#ifdef __cplusplus` / `extern "C" {` / `#endif` pair and its closing twin around headers | handled: overwritten with same-length spaces before the C grammar reads the file, so lines, columns and hashes stay true. The C compiler never sees that region |
| include guard (`#ifndef X` / `#define X` around a file) | not noted as a conditional region |

#### What is a decision

At least one of `&&`, `||`, `!` over one of those. A lone `if (x)` is not one.

| form | where |
|---|---|
| `if` | the condition, including `else if` (C++ `if (init; cond)`, `if (T x = e)`) |
| `while`, `do-while`, `for` | the condition (not init or update; C++ range-`for` has none) |
| `ternary` | the `?:` test when compound |
| `switch` | the head, when compound (`switch (a && b)`); `case` labels are constants |
| `return` | the returned expression (also `co_return`) |
| `assign` | initializer or right-hand side of `=` |
| `argument` | a compound passed to a call or an initializer list |
| `expression-statement` | `a && f();` as control flow |
| `other` | anything else (struct initializer, operand of `+`, default argument, member initializer) |

* Comparisons are leaves. Leaf text is the source tokens, comments dropped, string and character literals whole.
* C++ `and`, `or`, `not` are the same operators as `&&`, `||`, `!` and hash the same.
* **Non-short-circuit `&` and `|`**: `(x < 1) & (y > 2)` runs both sides. It is logic only when both operands are boolean by syntax (comparison, `&&`, `||`, `!`, `true`/`false`, nested such). It carries a note and uses the `bit<k>` counter. `flags & MASK`, `(a & m) | 1` and anything with a plain operand are integer maths. Without types, `&` of two `int` values that happen to be 0 or 1 is invisible.

**Not decisions even though they contain `&&`** (the walk still enters them for lambdas): `if constexpr`
conditions, `constexpr` / `consteval` / `constinit` declarations, `static_assert`, `_Static_assert`,
template arguments and parameters, `requires` clauses and concepts, `noexcept(...)`, `sizeof` /
`alignof` / `decltype` operands, enumerator values, array sizes, bit-field widths, `case` labels,
attribute arguments, `#if` conditions. Both branches of `if constexpr` are read normally.

#### The preprocessor and macros

The analyzer does not run the preprocessor. `#include` is not followed, so a decision never depends on a
header's contents.

| Construct | What happens | Why |
|---|---|---|
| `#if` / `#ifdef` / `#elif` / `#else` regions (including `#if 0`) | every branch read as written; each decision inside gets a note naming the directive (`#else`/`#elif` also name the opening `#if`): "preprocessor conditionals are not evaluated; this code may not be compiled". Directive conditions are never decisions | no preprocessor |
| `#define` body with `&&` / `\|\|` (outside strings and comments) | one unanalyzable decision per macro, "inside #define NAME" | evaluation depends on each use |
| `#define` body without them | ignored | |
| macro-like call (ALL_CAPS name, `assert`, `likely`, `unlikely`) with `&&` / `\|\|` in its arguments | ONE unanalyzable decision for the whole call, reason names the macro; for `assert` it adds that it compiles to nothing under `NDEBUG` | tree-sitter cannot tell macro from function call; guessed from the name |
| a macro-like call as an operand (`CHECK(a) && b`) | that decision is unanalyzable | |
| `static_assert` | compile-time, ignored | |
| lower-case function-like macro (`list_empty(x)`); ALL_CAPS function; ALL_CAPS object-like macro | read as the name looks | invisible |
| macro expanding to logic with no `&&` in its arguments; macros from other files | cannot be seen | |

#### C++ specifics

| Topic | What happens |
|---|---|
| overloaded operators | `&&` / `\|\|` can be overloaded and then do not short circuit; no types. If the same file declares `operator&&` or `operator\|\|`, every decision in that file carries a note. An overload in another file is read as built-in (known gap) |
| templates | body analyzed once, as written. `static_assert` and `if constexpr` conditions depending on a template parameter are not decisions. A fold expression over a pack (`(xs && ...)`) has an unknown operand count: one unanalyzable decision |
| lambdas | decisions belong to the enclosing function on the `closure<k>` counter (`f::closure1`), in source order, including lambdas in compile-time contexts. A lambda outside any function is `<module>` |
| coroutines | `co_return a && b;` is a `return` decision |
| declarations in conditions | `if (bool ok = a && b)` is an `if` decision; `while (T* p = next())` has none |
| out-of-class definitions | `int Svc::run(...)` is `Svc::run`; `Box<T>::ok` is `Box::ok`; a conversion operator is `W::operator bool` |

#### Assigned booleans

`int ok = a && b;` then `if (ok)` is one `if` decision `a && b`, both spans in `merged_from`, when `ok`:

* is a plain local declared directly in a block;
* is bound once (a declaration, `=`, `++` / `--` or `&ok` each count);
* is read once, in a later statement of the same block, not in a lambda or nested function;
* sits in a function with no labels (`goto`);
* and no name in `a && b` is re-bound between assignment and read.

A single read inside another decision (`ok && c`) merges into it. Otherwise the assignment is its own
`assign` decision, unanalyzable with the reason: assigned twice, read twice, never read, passed to a call,
`static` or file-scope, assigned in a lambda, a member initializer, or a function with `goto`.

#### Ids

`<path>::<function>::<ordinal>`. Ordinals count per function and kind in source order, so adding a
decision above shifts the ones below, and overloads of one name share the counter.

* C: the bare function name.
* C++: qualified, `ns::Class::method`, `<anonymous>` for an unnamed namespace, template arguments removed.
* Outside any function (global initializers, `#define` bodies, default arguments, member initializers): `<module>`.

#### Reported but not analyzed

The single leaf is the whole expression and no vectors are derived when the decision: exceeds the
condition cap; sits in a `#define`; is inside or contains a macro-like call; has a preprocessor directive
inside the expression; is a fold expression; or is an assigned boolean that cannot be merged.

#### Known gaps

| Gap | Effect |
|---|---|
| no preprocessor, types or name resolution | overloads in other files, lower-case macros, macros from other files, user-defined conversions and implicit integer-to-bool conversions are invisible |
| leaf conditions compared as text | the value-coupling check reads them as a Python-like model with unbounded integers: C overflow, wrap-around and unsigned arithmetic are not modelled. Which variables two conditions share is read from the C parse tree; a leaf the reader cannot read makes the decision's coupling `unknown` (docs/how-it-scans.md, section 4), and aliasing (`q = p`) is not modelled |
| `.h` is always C | rename a C++ header |
| a `#ifdef` that cuts through an expression | the file fails with only `PARSE FAILURE: FILE: syntax error near line N, column 1`; the message does not name the preprocessor, which is the cause (run 2026-12-14) |
| conditions repeated in one decision | identical text is one condition. `(a&&b)||(!a&&c)` has 3 conditions. `(STATUS & 1u) && (STATUS & 1u)` on a `volatile` register became `A and A` with no volatile warning; for a repeated call such as `g(b) && g(b)` the note says it assumes the call gives the same answer twice. The vector count can differ from a tool that counts every occurrence |
| side-effecting conditions | `a-- > 0` in a condition got no note from the static scan (observed 2026-12-14); only the tracer taints it. `(b = c)` inside `&&` likewise |
| mutation report wording | for a decision no test executed, the mutation line says "no test exercised this decision" but the "why this decision fails" text says "executed but not asserted" (reviewer 2026-12-13, not re-run); for such a decision read "not executed" |
| statement macros with a block body | file fails closed |
| `?:` | read for its test only. GNU statement expressions `({ ... })` parse and are read as ordinary code (one example checked); GNU `a ?: b` was not tried |
| comma expressions, argument evaluation order | not modelled |
| scaffold generator | none (`rr scan scaffold` is Python, Rust, TypeScript only) |
| `-fcoverage-mcdc` (LLVM), `-fcondition-coverage` (GCC) | the tracer does not use them; compiler support here is **UNVERIFIED** (not run with those flags) |
| independent labelling; real-repository sample | none; v1.0 claims **withheld** |

### Tracing

`rr trace run --language c` (or `cpp`). It copies the project, wraps every condition of every locked
decision in a call that reports true or false, builds the copy with your own build command, runs your own
test command, and gives the recording to the same gate as Python. Evidence against the MC/DC criterion for
decisions the tests reached. The independence rule (masking by default, or unique-cause) comes from the
lock; the tracer neither chooses nor changes it.

Why source probes: Apple clang here has no `-fcoverage-mcdc`, and a source rewrite behaves the same under
any compiler. The cost: the traced binary is built from rewritten source, not the one you ship.

#### Config

After a trace, run `rr scan --check` with the evidence outside the project (`rr trace run
--evidence-dir ../rr-evidence`). With the default `.riskrated/` inside the project, `--check` reported
`[parse-failure] .riskrated/evidence/.../riskrated_probe.h` even with `--include 'src/**/*.c'`
(run 2026-12-14). `rr scan --check` also goes red on each unanalyzable macro decision.

```toml
[tracing]
language = "c"
lock = "src/riskrated.decisions.lock.json"

[tracing.options.c]
# One argv, or a list of argv lists run in order, in the sandbox copy of the project.
# {runtime} is the directory holding the pinned runtime (riskrated_trace.h, riskrated_probe.h,
# riskrated_trace.c). Compile and link riskrated_trace.c into the test program.
build = ["cc", "-pthread", "-I", "{runtime}", "-o", "build_t",
         "tests/test_rules.c", "src/rules.c", "{runtime}/riskrated_trace.c"]
test = ["./build_t"]              # the harness (harness mode); or `executables` (adapter mode)
```

| Key | Meaning |
|---|---|
| `build` | required |
| `test` or `executables` | exactly one |
| `requirements` | optional, adapter mode |
| `test_files` | optional, extra source files to bind into the record |
| `[tracing] test_args` | appended to the test command |
| `[tracing] copy_exclude` | list an existing build directory here |

* Paths in `test`, `executables`, `test_files` must be project-relative; an absolute local path is refused so records stay portable.
* C++: use `[tracing.options.cpp]`; compile `riskrated_trace.c` with `cc -c` and link the object, or with `c++ -x c++`. Both work.
* The build runs on every call (plain, traced, each flake rerun, each mutant) and must rebuild from source each time. A build reusing a stale object defeats the check.

#### Telling the tracer which test is running (harness mode)

Include `riskrated_trace.h` and call:

```c
if (RR_TRACE_TEST_BEGIN("pick_bc")) {     /* 0: this test is filtered out, skip it */
    rr_trace_test_tag("REQ-1");           /* requirement id; repeatable */
    int ok = pick(0, 1, 1) == 1;          /* run the test */
    rr_trace_test_end(ok);                /* nonzero: passed */
}
```

* A test passes when `rr_trace_test_end` got nonzero and the process then exits normally.
* Probes before `begin` or after `end` are filed `<outside-test>` and prove nothing.
* Outside a RiskRated run the calls do nothing and `begin` returns 1.
* Flake reruns and the mutation check run a subset: `begin` returns 0 for the others.
* The complete program that this snippet sits in (run 2026-12-14): `#include "riskrated_trace.h"`, `#include` your header, then `int main(void) { if (RR_TRACE_TEST_BEGIN("name")) { rr_trace_test_tag("REQ-1"); int ok = f(1,1,0)==1 && f(0,1,0)==0; rr_trace_test_end(ok); } return 0; }`. The three calls are `RR_TRACE_TEST_BEGIN`, `rr_trace_test_tag` and `rr_trace_test_end`.

**Adapter mode** (an executable you cannot edit). List it in `executables`. Each runs alone with
`RR_TRACE_TEST_NAME` set; the whole process is one test, named by the path you listed, and passes on exit
status 0. Requirement tags come from the `requirements` table (executable to ids). A test needing several
executables, or reporting several cases in one process, needs harness mode.

#### How it works

* **Rewrite.** The tracer re-reads the source (not the analyzer's tree) and requires the rebuilt condition tree's hash to equal the locked `source_hash`, else untraceable. It splices `RRP_C(k, pos, line, (cond))` around each condition and `(RRP_BEGIN(k), RRP_END(k, line, (decision)))` around the decision (no operator change, no new line break) and a six-line preamble before the file ending in `#line 1`. Order, single evaluation and short-circuit are unchanged.
* **Truth value.** A probe returns `!!(x)` in C, `static_cast<bool>(x)` in C++ (so `explicit operator bool`, a pointer, a float or a 64-bit integer keeps its truth value). A condition with an assignment, `++`, `--`, `new` or `delete` uses `RRP_T` and is tainted (not evidence).
* **Assigned booleans.** `int ok = a && b;` ... `if (ok)` is one merged decision. It is traced at the assignment: the probes go on the initializer and the outcome probe records the value assigned, which is the vector and outcome the later read tests. When the read is negated (`if (!ok)`), the lock holds `!(a && b)`, so the initializer becomes `!(RRP_BEGIN(k), RRP_END(k, line, (!(a && b))))`: the recorded outcome is the negation and the stored value is unchanged. The runtime and its pin are not touched. The tracer does not trust the analyzer here; it proves from the source that (1) `ok` is a plain local of a built-in scalar type (in C++ also `auto`), declared directly in a block by this initializer, not `static`, `volatile` or class-typed, and the name occurs only in that declaration and one read in the function; (2) the read is the test of an `if`, `while` or `for`, a ternary that is the whole value of a statement, or a `return` (also through parentheses and `!`), in a later statement of the same block, not a `do`-`while` and not an `if` with an initializer; (3) nothing between the assignment and the read can leave the block: no `return`, `goto`, `throw`, `co_await`, `exit`/`longjmp`-family call, or `break`/`continue` aimed outside the statement (in C++ also no call, `new`, `delete`, range-`for` or class-type declaration, which can throw); and (4) the function has no `setjmp`/`getcontext`. Without (3) an assignment could run (again, in a loop) without its read and record a vector no test saw. The same assignment repeated by a loop, each time followed by its read, is traced.
* **Self-check.** Re-parse; with probes removed the token stream must equal the original's (comments aside) and the preamble must be the exact expected text. Otherwise every decision in that file is untraceable and nothing is written.
* **Runtime** (`runtime_c/`: a public test header, a probe header, one C source), pinned by SHA-256 in `langs/_cfamily.py`, checked on install and before every build. libc and pthreads only; compiles as C11 and C++11 to C++20. One JSON-lines file per process (`process-<role>-<worker>-<pid>.jsonl`, format in `docs/tracing-a-new-language.md`), aggregated in memory, appended under a mutex. A `fork` child opens its own file. A per-thread stack pairs nested decisions and recursion; in C++ a destructor closes an evaluation an exception leaves (`interrupted-evaluation`, not evidence).
* **Sites.** The decision table (`k`, file, first and last line) goes to `c-sites.tsv`; a probe outside the decision's span is rejected (`probe-from-unexpected-site`, fails the run).
* **Same checks as Python.** Plain and instrumented runs must agree per test; exit statuses recorded; witnesses rerun for flake control; a test qualifies only if it passed in both runs and has a requirement tag.
* **Mutation** (`[tracing] mutation`). Rebuilds the plain copy with one condition negated (`(!(cond))`, no probes) and runs the tests that exercised it. A passing mutant: "executed but not asserted". A mutant that does not build is an error, not a kill; a timeout counts as killed.
* **Failure.** A build or test-command failure leaves no evidence file, so every decision fails closed. A failing test supplies no evidence.

#### What fails closed (reason in the report)

| Construct | What happens |
|---|---|
| condition in a `#define` body, or an operand that is a macro-like call (`CHECK(a && b)`) | not analyzable; no probes |
| `#if` / `#else` branches | traced as written; a branch the build does not compile gives no evidence, so its decisions fail |
| a lower-case function-like macro given a decision as argument | looks like a call; if the macro stringizes or drops it the probes go too (undetectable) |
| `static` / `extern` / `thread_local` initializer in C; designator index in C | untraceable: needs a constant expression, a probe is a call |
| `constexpr` / `consteval` function or lambda | untraceable |
| `sizeof`, `_Static_assert`, `static_assert`, array bounds, `noexcept(...)`, `requires` | not decisions |
| decision outside any function body (global or namespace initializer, default argument) | untraceable |
| default member initializer, template, lambda, constructor initializer list | traced; a template or inline function is one source decision whatever its instantiations, observations merge under one id |
| bit-wise `&` / `\|` between boolean operands | untraceable: both operands always run |
| comma operator | one condition, wrapped as a unit |
| C++ file declaring `operator&&`, `operator\|\|` or `operator!` | every decision in the file untraceable (overloads in other files are not detectable) |
| condition calling `setjmp`, `longjmp`, `exit`, `abort`, `vfork` or a context-switch function; GNU statement expression; `co_await` / `co_yield` | untraceable: control can leave or re-enter the evaluation |
| assigned boolean tested in a later statement (merged) | traced at the assignment when the tracer proves the read is the next thing that runs (see "How it works"). Untraceable, with its own reason: the boolean combined with other conditions (`ok && c`, a chain `ok2 = ok && c`), a read inside a branch, `else` or loop body, a `do`-`while`, a `return`/`break`/`continue`/`goto`/`throw`, `exit`/`longjmp`-family call (in C++ any call) between assignment and read, a `static`, `volatile` or class-typed variable (including a C++ `std::optional<bool>`), a name used more than once, a function with `setjmp` |
| names starting `RRP_` or `rrp_` in the file | untraceable: reserved |

#### Hazards not detected

* a `goto`, `longjmp` or signal handler that leaves an evaluation in C;
* `noreturn` functions called from a condition (only the list above is recognised);
* `atexit` and signal handlers (the runtime is not async-signal-safe);
* a child calling `_exit` without `rr_trace_finish()`, a process killed or replaced by `exec`, or a crashing test: each leaves a file without its end line, which the gate rejects;
* tests running several processes: each writes its own file, and one test's setup is filed under whatever test is current;
* threads share the process-wide current test;
* recursion deeper than 64 loses the deeper evidence (counted).

#### Limits

| Limit | Detail |
|---|---|
| source level only | the build is the project's own and must be deterministic |
| compiles uninstrumented but not instrumented | fails the whole traced build. No `-Werror`: probes cause harmless warnings |
| side-effecting calls inside conditions | not tainted (only assignments, `++`, `--`, `new`, `delete` are) |
| tainted-observation message | worded for Python, applies as written. The "was never loaded from the sandbox copy (not imported by any test ...)" message is also Python wording; for C read it as "the file was not compiled into the test program" |
| forged evidence | the runtime version reaches the runtime through an environment variable the tracer sets; a test that forges evidence is caught only by the replay check |
| environment | build and test commands run with `LD_PRELOAD`, `DYLD_*`, include and library search variables, `MAKEFLAGS` and inherited `RR_TRACE_*` scrubbed |
| platform | POSIX only (pthreads, `fork`); GCC or Clang; no MSVC |
| `.h` shared by C and C++ | read as C |

### What was and was not run

* Corpora `tests/decisions/c_corpus/` (43 files) and `cpp_corpus/` (44): `// expect:` lines written by reading the code, not pasting analyzer output. Every file is also compiled with `clang -std=c11` (`clang++ -std=c++20`); skipped without clang. Author-labelled: it shows the analyzer matches the author's reading, not that the miss rate is low.
* Differential test `test_cfamily_short_circuit.py`: random `&&` / `||` / `!` expressions over recording leaf calls, compiled and run with clang for every leaf assignment, compared with the solver's vectors. It checks the short-circuit model only, not types, overloads or macros.
* Tracer, run (macOS arm64, Apple clang 16, `cc` and `c++`): runtime compiles with `-Wall -Wextra -pedantic -Werror` as C11, C++11, C++20. End-to-end traces of a small C and a small C++ project (templates, an exception through a decision, explicit `operator bool`); harness and adapter mode; a forked child; four threads; a header decision included from two files; pointer, float and 64-bit conditions; failing test; missing pair; side-effecting and macro conditions; failed build; modified runtime; mutation check (`tests/tracing/test_trace_c.py`, `test_c_rewrite.py`, `test_c_runtime.py`). A C and C++ lock was updated and checked through the CLI by a test.
* Merged booleans (`int ok = a && b; ... if (ok)`), tracer, run (macOS arm64, Apple clang 16, `cc` and `c++`): `tests/tracing/test_c_merged.py` rewrites 25 traceable and 36 untraceable shapes (the reason text is asserted for each), checks that the tracer refuses a forged merge the analyzer would not produce, and runs a C and a C++ project through the real build and the real gate: PASS with every condition PAIR (`bool`, `int`, `auto`, `if (!ok)`, `return ok ? x : y`, an assignment repeated in a `while` body), MISSING for a dropped test (plain and negated read), mutation killed, and `ok || c` still red. Recording a negated read without the negation (a deliberate break, then reverted) failed the rewrite, self-check and end-to-end tests that cover it.
* **[UNVERIFIED]** (not run): GCC (the `gcc` here is Apple's clang driver); Linux; glibc; `make` or CMake builds; any real C or C++ project; multi-process tests beyond one fork; signal and `longjmp` hazards; a merged boolean inside a real code base; a C++ overloaded `operator!` or throwing conversion reached through a merged boolean in another file; MSVC; independent labelling; a real-repository sample.

## 4b. Java

riskrated reads Java for `&&`, `||` and `!` decisions without compiling. The analyzer has no types and
no build tool: it reads each `.java` file on its own with tree-sitter. The tracer (`rr trace run
--language java`, tracer id `java-junit5-v1`) runs the project's own Maven or Gradle build with JUnit 5
and shows each condition independently toggled by a test (section "Tracing" below). Status: built;
author-labelled analyzer (54 files); tracer run on small invented Maven projects.

The corpus compiles: `test_java_corpus.py` runs `javac --release 21` on every file (JDK 21.0.13.1,
macOS arm64: 109 tests in the two Java corpus files pass). The rewritten corpus is compiled too (see
"What was and was not run").

### Install

```bash
pip install "riskrated[java]"               # adds tree-sitter-java 0.23.x (from a checkout: '.[java]')
rr scan decisions DIR --languages java
```

Without the extra, `--languages java` stops with a message naming `riskrated[java]`; the files are never
skipped silently.

### Static analysis: what it finds and what it refuses

Short-circuit semantics (`SHORT_CIRCUIT`). Leaves are comparisons, calls, names, `instanceof` and
anything that is not `&&`, `||`, `!`. Leaf text is the source text with whitespace collapsed.

| Form | Where |
|---|---|
| `if`, `while`, `do-while`, `for` | the condition |
| `ternary` | the condition of `c ? x : y` only |
| `match-guard` | `case ... when <guard>` in a switch statement or expression |
| `return` | `return`, and the body of an expression lambda |
| `assign` | `x = a && b;`, a declarator initializer, a field initializer |
| `assert` | `assert cond : msg`; the note says it runs only under `-ea` |
| `argument` | argument of a call or `new` |
| `other` | anything else (switch arm, `assert` message) |

* `&`, `|` are decisions only when both operands are boolean by syntax (comparison, `&&`, `||`, `!`, `true`/`false`, `instanceof`, nested such). Id kind `bit<k>`, with a note that both sides always run. `a.isX() & b.isY()` and `flag1 & flag2` have no visible type and are **not** decisions.
* Boolean `^` between such operands is a decision marked **unanalyzable** ("boolean ^ (xor) is not And / Or / Not").
* `instanceof` is a leaf. When it binds a name (`o instanceof String s`, record patterns) the decision gets a note: the binding is not modelled.
* A boolean local assigned once and read once (`boolean ok = a && b; if (ok)`) is merged into the consuming decision (same rule as Rust). A field, an element, a reassigned local, one read twice, one read inside a lambda or never read: the assignment stays a separate decision, **unanalyzable**.
* The condition cap applies as for the other languages.

### Ids

`file.java::Class.method::1`. Nested: `Outer.Inner.m`. Constructors and instance initializers and instance field initializers: `Class.<init>`. Static initializers, static fields, interface constants, enum constant arguments: `Class.<clinit>`. Enum constant body: `Enum.CONSTANT.m`. Anonymous class: `Outer.method.<anon1>.g` (numbered in source order). Local class: `Outer.method.Local.m`. Record compact constructor: `Record.<init>`. A lambda's decisions belong to the enclosing function with the `closure<k>` kind.

### Scope notes

A scope note (the file is not analysed, `NOTE:` on stderr, not a failure) is printed for:

* test sources: a path under `src/test/`, or a file named `*Test`, `*Tests`, `*TestCase`, `*IT`, `*ITCase`, `IT`, `IT*`;
* generated code: a directory named `target`, `build` or `generated`.

### Limits

* Method calls are assumed to have no side effects and to return the same value twice. Mutation through a call is invisible.
* Boxed `Boolean` null-unboxing (`NullPointerException` in `a && b`) is not modelled.
* Overloaded methods share a name, so their decisions share one id series (`m::1`, `m::2`): reordering overloads renumbers them.
* No types: `int & int` and `boolean & boolean` through method calls cannot be told apart (see above).
* Switch exhaustiveness and `case` constants are not modelled; only `when` guards are read.
* No Java scaffold generator (`rr draft`). Requirement tags are `// vv: req:ID` comments above the test method, as in the other languages.
* A build-time source generator (annotation processor, Lombok) is invisible; its output is not read.

### Tracing

`rr trace run --language java` runs the project's own build in a copy of the project and records every
evaluation of every condition of a decision. The Maven or Gradle build, JUnit 5 and the JDK are the
project's own; riskrated installs nothing but its runtime.

**How it works.**

* **Runtime injection.** The tracer copies one class, `rrtrace.Rr` (about 800 lines of plain Java, pinned
  by SHA-256 like the other runtimes), into `src/main/java/rrtrace/` of every module of the *copy*,
  and a JUnit extension into `src/test/java/rrtrace/` of every module that has tests, registered by
  `META-INF/services` and switched on with `-Djunit.jupiter.extensions.autodetection.enabled=true` in
  `JAVA_TOOL_OPTIONS`. The same files are present in the plain run, so plain and traced runs differ
  only in the probes. Nothing is added to your tree, your `pom.xml` or your `build.gradle`.
* **Probes.** A condition `x` becomes `rrtrace.Rr.c(k, pos, x)`, which returns its argument unchanged
  (`boolean`, and the unboxed value of a `Boolean`, as Java would unbox it); the decision becomes
  `rrtrace.Rr.e(rrtrace.Rr.s(k), <decision>)`. Short-circuit order, the number of evaluations of each
  condition and line numbers are unchanged. `!x` stays `!rrtrace.Rr.c(..x..)` and the recorded outcome
  is negated where the lock says so. `&&`, `||`, `!`, `?:`, `if`, `while`, `do-while`, `for`, `switch` guards,
  `return`, lambdas (expression bodies), field initializers (not `final`), arguments of `this(...)`
  and `super(...)` are all traced, as is a boxed `Boolean` operand.
* **The current test.** The extension keeps a `ThreadLocal` set in `beforeEach` and cleared in
  `afterEach`, and reports each test's result per phase. An evaluation on any other thread, or in
  `@BeforeAll` / `@AfterAll`, is recorded under `<outside-test>` and never counts. Tests run in
  parallel (JUnit's own parallel execution) are attributed to the thread that runs them. Test ids
  are `pkg.Class$Nested::method(paramTypes)`, with `::#n` for the n-th invocation of a repeated or
  parameterized test.
* **Interleaving.** Each evaluation is one record, keyed by the thread and the call stack at the
  start probe. Recursion, lambdas called inside the decision and nested decisions therefore never
  merge: the end and condition probes find their start by the stack depth. A decision that recursion nests
  more than about 1000 frames inside itself fails the gate (a probe whose frame cannot be told apart is
  an anomaly, never merged). The exact depth is **[UNVERIFIED]**.
* **Transport and flush.** Probes write JSON lines (the shared format) to a file per JVM, named by the
  process id. The extension writes each test's observations when the test ends, and the runtime
  writes the end line from a shutdown hook, so the forked Surefire JVM and the Gradle test worker
  both deliver (the Maven JVM was run; the Gradle worker through the Kotlin fixture). Several modules and several
  JVMs give several files, all checked by the gate. A JVM killed before its end line leaves a file
  the gate refuses ("no end line") unless `[tracing] force_terminated` names it (see
  [how-it-traces.md](how-it-traces.md)).
* **Merged assigned booleans.** `boolean ok = a && b;` followed directly by `if (ok)`, `while (ok)` or
  `return ok` is traced at the assignment, by the adjacency rule of the Rust and TypeScript tracers:
  only declarations of literal-initialised locals may sit between, the name appears nowhere else in
  the method, `!ok` records the negated outcome (`Rr.n`). A read in a branch or a loop body, a read
  twice, a call between, a chain (`y = x && c`) and `do-while` are refused with a reason.
* **Behavior preservation.** (1) The rewritten file is parsed again and the probes are removed
  structurally; the syntax-tree token stream must equal the original's and the probe census must equal
  the plan, else the decision is untraceable. (2) The rewriter only inserts text: line numbers do not
  move, comments, text blocks, BOMs, CRLF and non-ASCII text are untouched. (3) The plain run and the
  traced run must both exit 0 with identical per-test phases (setup, call, teardown), else the gate
  fails and names the test. (4) A mutant carries no probes.
* **Mutation check.** A mutant negates one condition (`!(x)`) in a copy; only the tests that exercised the
  decision are rerun (`-Dtest=Class#method` for Maven, `--tests Class.method` for Gradle).

**What fails closed (each with its own reason in the gate output).**

| Shape | Why |
|---|---|
| a leaf that binds a pattern variable (`o instanceof String s && s.isEmpty()`) | a call around `o instanceof String s` would hide the binding from the rest of the expression |
| a decision in the initializer of a `final` field, an interface constant or an enum constant argument | a probe call would turn a possible compile-time constant into a run-time value |
| non-short-circuit `&` / `\|` between booleans, `^` | both operands always run, which the gate's short-circuit replay would reject (`^` has no and/or form) |
| `do-while` consumer, a read in a branch or loop body, a read twice, a statement with a call between the assignment and its read, a chain of assigned booleans | the merge rule above |
| JUnit 4 (`org.junit.*`), TestNG, `@TestFactory` dynamic tests | tests that would run without being attributed to a test (a source scan, and a cross-check of the tests that ran against the tests found) |
| source that already uses the name `rrtrace` | the reserved name |
| a build that does not compile, or runs no test | `RunnerError` with the build's own output tail: never a pass |
| no JDK (`JAVA_HOME` unset and no `java` on PATH), no `mvn` / `gradle` / wrapper | `rr trace` stops before running anything and says what to set (`[tracing.options.java]` `build`, `executable`, `offline`, `args`) |

**Needs at trace time.** A JDK to run Maven or Gradle (JDK 21 was run; the runtime compiles with
`--release 17`; older source levels are **[UNVERIFIED]**), `mvn` or `./mvnw`, or `gradle` or `./gradlew`, and JUnit Jupiter 5.5 or newer in the
project's own dependencies. The build uses the project's own configuration and caches: dependencies
come from the project's repositories, so a cold cache needs the network and a warm one does not
(`offline = true` passes `-o` / `--offline`). The tracer never reaches the network itself. The
sandbox is a copy of the project: it isolates *your tree* (nothing is written to it), not the
network or the machine. JVM stderr carries one extra line (`Picked up JAVA_TOOL_OPTIONS`).

**Limits.**

* JUnit Jupiter only (5.5 or newer: older releases are **[UNVERIFIED]** and are not refused by version).
* Only the test thread is attributed; code run on another thread is `<outside-test>`.
* The same-named methods of a top-level class and its nested classes share one entry in the method-to-tags table (a tag on one counts for both): **[UNVERIFIED]**, not exercised.
* Each evaluation costs a stack capture: expect a slow-down on hot loops.
* A decision whose probe changes a compile-time constant into a run-time value (`while (CONST && CONST)`) fails to compile and is reported as a build error.
* Gradle for a *Java* project was not run (the Gradle path was run through the Kotlin fixture, section 5b). Maven, including a two-module reactor, was.
* Android, Kotlin-in-Java mixes, annotation processors that generate decisions: not covered.

### What was and was not run

* Corpus `tests/decisions/java_corpus/` (54 files): `// expect:` lines written by reading the Java, then compared with the analyzer. Author-labelled: it shows the analyzer matches the author's reading, not that the miss rate is low. No miss rate is claimed; independent labelling is open.
* Every file parses with no tree-sitter error node (checked), and compiles with `javac --release 21`. Run on macOS arm64, tree-sitter-java 0.23.5, JDK 21.0.13.1.
* Tracer, run (macOS arm64, JDK 21.0.13.1, Maven 3.9.9, JUnit Jupiter 5.11.4, Surefire 3.5.2): `tests/tracing/test_java_tracer.py` rewrites and self-checks every corpus file, compiles every rewritten file against a stub runtime, compares a program's output with and without probes against a stub runtime, and runs invented Maven projects through the real `mvn test`, the real extension and the real gate: PASS with every condition PAIR for each shape (ternary, `while`, `do-while`, `for`, boxed `Boolean`, a side-effecting call, an assigned boolean, a lambda in a stream, recursion, a multi-line decision, a `this(...)` argument); a dropped test gives MISSING; a failing, flaky, scaffold-marked or mistagged test supplies no vector; a test that behaves differently under instrumentation fails the gate; every refused shape asserts its reason; mutation killed (every traceable decision) and survives when the tests do not assert; JUnit 4 refused; a compile error is a `RunnerError`; a decision shared by two modules gets vectors from tests in both and goes MISSING when one test is dropped; tests running in parallel never merge. `tests/tracing/test_jvm_runtime.py` (31 tests) runs the runtime on its own, and `test_jvm_contract.py` is the seam contract. Sabotage, each broken then restored: flipping the negation in the rewriter failed the shape test; removing the structural self-check failed its four tests; making the runtime probe return `!v` (and re-pinning) failed the run tests.
* **[UNVERIFIED]** (not run): Gradle with a Java project, JDK other than 21, Linux, Windows, JUnit Jupiter below 5.11, any real Java project, Android, independent labelling, a real-repository sample.

## 5. Go

Static analysis (`rr scan`) and a tracer (`rr trace run --language go`, `go test`, section "Tracing"
below).

### Install

```bash
pip install "riskrated[go]"                 # tree-sitter + tree-sitter-go (from a checkout: '.[go]')
rr scan decisions DIR --languages go
```

Without the extra, a scan that enables Go exits 2 naming `riskrated[go]`; a Go file is never skipped
silently. Analyzer id `go-ts-v1`; the grammar version is recorded in the lock.

### Static analysis: what it finds and what it refuses

`&&` and `||` short-circuit: model `SHORT_CIRCUIT`. `&` and `|` are integer operators in Go, so they
are never decisions. There is no ternary and no truthiness: every operand is a `bool`.

A decision root is a `&&` / `||` expression, or `!` over one.

| form | example |
|---|---|
| `if` | `if a && b {}`, each `else if`, `if ok := a && b; ok {}` |
| `while` | `for a && b {}`, `for i := 0; i < n && ok; i++ {}` (a `for` condition uses this form) |
| `match-guard` | `switch { case a && b: }`, `switch true { ... }`; `case a, b:` in a tagless switch is one implicit-`\|\|` decision, noted |
| `return` | `return a \|\| b`, one decision per value |
| `assign` | `ok := a && b`, `var ok = a \|\| b` |
| `argument` | `f(a && b)`, `defer f(!a \|\| b)`, `go f(a && b)` |
| `other` | a send `ch <- a && b`, a composite literal value `T{F: a && b}`, an operand of `==`, a tagged-switch case |

A decision in a function literal gets id `Func::closure<k>`; a method is `Type.Method` (pointer and type
arguments dropped); a package-level `var f = func(...)` or `var c = a && b` is `<module>`.
Negation is normalised (`!(a && b)` is `not (A and B)`).

Not decisions: `select`, type switches, tagged-switch `case 1, 2:` (these are value lists, not
booleans), a lone `!a`.

Merge of an assigned boolean (`ok := a && b; if ok {...}`) is modelled as in Rust: when the variable is
bound once, read once, and the read is an `if`/`while`/`match-guard`/`return` condition, the assignment
and the use are one decision. Otherwise the assignment stays a decision marked unanalyzable with the
reason, never a guess. Reasons include: bound more than once (shadowing counts), read more than once,
read in a function literal, read in a loop that follows the assignment, re-bound between assignment
and read, assigned by `=` or a compound assignment to an existing place, bound by a multi-value
assignment, assigned at package level or to a constant, the function uses `goto`, the single read
escapes (passed, stored, returned in a tuple), more than 12 conditions.

Refused (the file fails to parse, exit 1, per-file): any syntax error or missing node in the grammar's
tree; nesting deeper than 250.

Read as written, with a semantic note on each decision (nothing is skipped by path):

* a `_test.go` file: "inside a _test.go file"
* a path with a `vendor` directory component
* a `//go:build` or `// +build` line before the `package` clause, and a `_linux.go` / `_amd64.go`
  style file name: the constraint is quoted, not evaluated, so a decision may not be built on your
  platform.

### Limits

* Author-labelled corpus only (`tests/decisions/go_corpus/`, 63 files); no miss rate, no independent
  labelling, no real-repository sample.
* Types are not resolved. A `&&` is a decision even if a defined type's method is the operand; a call
  such as `f(x)` is one opaque condition. Side effects in operands are not detected.
* Build constraints, `cgo` and generated files are read as written.
* tree-sitter-go 0.25.0 reports a parse error for a one-line `var ( p = a && b; q = c )`. That file
  fails to parse (fail closed); gofmt-style multi-line `var (` is read.
* Not extended for Go: `rr draft` slicing falls back to line segments, `rr scan scaffold` raises "no
  scaffold style" for a Go decision, and `rr scan` does not read vv tags from Go files (the tracer
  reads the `// vv: req:ID` lines above top-level tests itself).

### Tracing

`rr trace run --language go` (or `[tracing] language = "go"`). It copies the project, wraps each in-scope
decision in a closure with a pass-through probe around each condition, points a copy of each module at a
tiny pinned runtime module, builds each package's test binary there and runs it, and runs the same tests on
an untouched copy; the same tests must pass in both. The original tree is never changed. A trace is
evidence against a decision, never a pass.

**Needs:** `go` 1.16 or newer on `PATH` (or `[tracing.options.go].go`), a module (`go.mod`) or a `go.work`.
No network: the run sets `GOPROXY=off` and `GOTOOLCHAIN=local`, so every dependency must already be in the
module cache or a `vendor/` directory, and a `go.mod` that asks for a newer Go than the local one fails
loudly. `go vet` is not run.

```toml
[tracing]
language = "go"
test_args = ["-tags=integration", "--", "-short", "-timeout=2m"]

[tracing.options.go]
go = "/path/to/go"             # optional: another go
dir = "services/api"           # optional: the module to test when the project has several
packages = ["./cmd/...", "./internal/..."]   # optional: default ./... (a go.work: its modules)
```

* `test_args` before `--`: `go` build flags, written `-flag=value` (`-tags=x`, `-race`, `-mod=vendor`).
  After `--`: test-binary flags (`-short`, `-timeout=2m`). `-run`, `-list`, `-count`, `-v`, `-json`,
  `-bench`, `-fuzz`, `-skip`, `-shuffle`, `-toolexec`, `-overlay`, `-modfile` and `-exec` are refused.
* Evidence is per top-level test (`<package dir>::TestName`, `.::TestName` at the module root).

#### How it works

* **Rewrite** (`langs/_go_rewrite.py`). A decision becomes `rr_trace_rt.E(k, func(rr_f *rr_trace_rt.F) bool
  { return rr_trace_rt.C(rr_f, 0, a) && rr_trace_rt.C(rr_f, 1, b) })` (`CT` for a condition that looks
  side-effecting). The closure keeps `&&`/`||` short-circuit, each condition runs once, and the probes return
  the value unchanged. The probe state is the closure's own parameter: no goroutine-local state, so
  goroutines and `t.Parallel()` subtests cannot merge two evaluations. The import shares the `package` line
  and the registration is appended at the end: no line moves. A `case a, b:` list becomes one `||` decision.
* **Assigned booleans.** `ok := a && b` followed by `if ok {..}`, `return ok`, `!ok`, `var ok = ...` or
  `if ok := a && b; ok {..}` is one decision traced at the assignment. For `!ok` the closure returns the
  negation and the assignment negates it back, so the stored value is unchanged. The tracer re-derives this
  from the source (see Limits in the section above) and does not trust the analyzer's merge.
* **Self-check.** Re-parse, strip the probes: the syntax tree must equal the original and the probes found
  must be exactly the planned ones; else that decision is untraceable. Then the traced and the plain suite
  must give the same result for every test.
* **Runtime** (`tracing/go_runtime/`, one file, no dependencies, pinned by SHA-256 and compared to the
  runtime's own digest, installed from the run directory, never copied into the sandbox tree). Inert unless
  `RR_TRACE_MODE=trace`. One test binary process per top-level test, so the current test is the environment
  variable `RR_GO_TEST` and subtests and parallel subtests belong to it. Anomalies: `probe-without-start`,
  `outcome-without-start`, `probe-from-unexpected-site`.
* **Results** come from each test process's exit status and its `--- PASS|FAIL|SKIP: Name` line. A test that
  is skipped is never a pass. Tags: the contiguous `// vv: req:ID` comment lines directly above a top-level
  `Test`, `Example` or `Fuzz` function in a `_test.go` file; a name defined twice gives no tag.
* **Reruns and mutants:** the same binary with `-test.run=^Name$`. The mutation check negates one leaf in a
  plain copy without the runtime; a failing test is a kill, a compile error is an error, all tests passing
  is a survivor.
* **Environment scrubbed:** `GOFLAGS`, `GOENV`, `GOROOT`, `GOWORK`, `GOCACHEPROG`, `GOTOOLCHAIN`, `GOPROXY`,
  `GOTMPDIR`, `GOEXPERIMENT`, inherited `RR_TRACE_*` and `RR_GO_*`. The module and build caches are the ones
  `go env` reports. Test binaries are built in a temporary directory outside the copy.
* **Layouts.** A module, a `go.work` workspace, a module in a subdirectory (the only `go.mod`, or
  `options.go.dir`), and a `vendor/` directory (the runtime is added to the copy's `vendor/` and
  `modules.txt`). A vendored module that is also in a `go.work` is refused.

#### What fails closed (reason in the report)

| Construct | What happens |
|---|---|
| decision in a package-level initialiser (`var X = a && b`), an `init` function, a constant | untraceable (runs before any test is named / not analysed) |
| decision in `TestMain` | untraceable |
| `recover()` inside the decision | untraceable (the closure adds a stack frame) |
| `case a, b:` list with a compound item | untraceable |
| assigned boolean read by the very next statement (`if ok`, `return ok`, also `!ok`) | traced at the assignment |
| `ok && c` or a chain, a statement between, a read in `else if`, a branch, a loop, a case guard, a func literal, a name bound twice, a grouped `var (...)` | untraceable |
| a file already using the name `rr_trace_rt` or `rr_f` | untraceable |
| the decision's source no longer matches the lock | untraceable |
| a decision evaluated before the flags are parsed (package initialisation) | filed under `<outside-test>`, no evidence |
| a probe that does not compile (a `type Flag bool` condition, an untyped constant) | the traced build fails: a finding for the run, never evidence |
| a module already requiring `rr.invalid/rt`; a `go` directive older than 1.16; vendor plus `go.work` | whole run refused |

#### Limits

| Limit | Effect |
|---|---|
| one process per top-level test | a suite that needs an earlier test's state fails in the plain run too, so the run fails closed. `TestMain` runs once per test |
| evidence per top-level test | subtests are not separate tests; two subtests of one test are one test for pairs |
| evidence counts | lower bounds (within 2x); the verdict never depends on them |
| side effects guessed from syntax (receive, func literal with statements, method names such as `Next`, `Pop`, `Add*`, `Store*`) | a call to an ordinary function that changes state is not detected. A tainted observation is never evidence |
| defined boolean types, untyped constants | can break the instrumented build; shows as a failed traced run |
| `runtime.Caller` / stack depth | sees the closure's frame |
| build tags, `cgo`, generated files | as the environment and flags have them; `CGO_ENABLED` is not forced |
| results parsed from the test binary's output | a test that prints `--- PASS: Name` itself is not defended against; hostile tests are not defended (a test can write the evidence directory) |
| benchmarks, fuzz targets | run only as seeds; not evidence |
| Linux, Windows, real third-party dependencies, other Go versions | **[UNVERIFIED]** |


### What was and was not run

* Corpus `tests/decisions/go_corpus/`: 63 files with `// expect:` lines written by reading the Go. A
  test builds a temporary module and runs `gofmt -e` and `go vet -assign` on every file (skipped, with
  the reason, when `go` is missing). Run with `go` 1.27.5, macOS arm64, 2026-12-14.
* Tracer, run (macOS arm64, `go` 1.27.5, one invented dependency-free module, plus a workspace, a
  subdirectory module and a vendored module with a sibling dependency through a local `replace`; offline):
  `tests/tracing/test_go_rewrite.py` and `tests/tracing/test_go_tracer.py` run the real `go test` and the
  real gate. PASS with every condition PAIR for an `if`, a table-driven test with `t.Parallel()` subtests,
  a tagless `switch` with a case list, and a merged boolean read as `!ok`; a side-effecting condition keeps
  its short circuit under the probes and is never counted as evidence; a dropped test gives a MISSING pair;
  a failing test supplies no evidence; the mutation check kills a negated leaf in each traceable decision
  and a survivor is reported; a source-reading test that behaves differently under instrumentation is
  caught; a probe that does not compile is a finding; package-level, `init`, `TestMain`, `recover()` and
  `ok && c` decisions are untraceable with their own reasons; forged, truncated, foreign-run and
  wrong-tracer evidence and a modified runtime are refused. Sabotage, each seen to fail the tests and then
  restored: a probe returning `!v`; the outer `!` of the negated merged read dropped (caught by the
  self-check; with the self-check also disabled, caught by the plain-versus-traced result comparison).
* **[UNVERIFIED]**: Linux and Windows; any real Go repository; generics-heavy code beyond the corpus
  (the rewrite is exercised on a generic function, not run end to end); a project with third-party
  dependencies; `-mod=vendor` given explicitly; `-race`; `cgo`; Go versions other than 1.27.5 (the module
  directives 1.18 and 1.22 were run on that toolchain).

## 5b. Kotlin

Static analysis (`rr scan decisions --languages kotlin`) and a tracer (`rr trace run --language
kotlin`, tracer id `kotlin-junit5-v1`) for Gradle projects with the Kotlin JVM plugin and JUnit 5; see
"Tracing" below. Status: built; author-labelled (58 files); 57 of the 58 corpus files compile with
`kotlinc` 2.1.21 (the one that does not is a corpus error, see "What was and was not run"); the tracer
was run on one small invented Gradle project.

### Install

```bash
pip install "riskrated[kotlin]"       # from a checkout: uv sync --extra kotlin
rr scan decisions src --languages kotlin
```

Grammar: `tree-sitter-kotlin` (1.1.0 was used). Without it, a Kotlin file in an enabled scan is an
error (exit 2), never a skipped file. Without `--languages kotlin`, `.kt` files are counted in the
"not analysed: kotlin (N): language not enabled" notice.

### Files read

* `.kt` is read. `.kts` (Gradle and other scripts) is not: it is listed as `kotlin (N): no analyzer
  exists`.
* A path with a `build` or `generated` directory is skipped with a scope note (not a failure).
* Test sources (`src/test/`, any `src/<x>Test/` source set, `*Test.kt`, `*Tests.kt`, and functions
  annotated `@Test`, `@ParameterizedTest`, `@RepeatedTest`, `@TestFactory`, `@TestTemplate`) are read.
  Their decisions carry a note and are not special-cased.

### What is a decision

A boolean expression with `&&`, `||`, or `!` around one of them, wherever it is written:
`if` / `else if`, `while`, `do ... while`, an `if` used as a value (form `ternary`), the branches of
a `when` without a subject (form `if`), `return` (also `return@label` and a lambda's last
expression), expression bodies, getters and setters, initializers, assignments, call arguments,
`"${a && b}"` (form `template`), and the first argument of `require`, `check`, `assert` (form
`assert`, a guard).

* `when { a, b -> ... }` is one decision, `a` or `b`. `when { a && b -> ...}` is one per branch.
* `a and b` / `a or b` (infix) are Boolean logic with no short circuit: both operands always run.
  They are modelled as and / or, carry a note, and use ids `f::bit1`. They are read as Boolean only
  when sure: an operand is a comparison, `&&`, `||`, `!`, `true`, `false`, `is` or `in`, or the call
  is a branch test or an operand of `&&`, `||`, `!`. `flags and MASK` is not a decision.
* `a xor b` as a branch test is listed and marked unanalyzable (no xor node); inside a larger
  decision it is one opaque condition.
* Not decisions: `a ?: b` (operands are still searched), `a?.b`, comparisons, `is`, `in`, `for`, and
  `when (x) { 1, 2 -> ...; in 3..9 -> ...; is T -> ... }` (with a subject, entries are matches; `&&`
  inside them is found as usual). `kotlin.contracts` effect expressions are listed, unanalyzable.
* Smart casts: conditions are kept as written, so `x != null && x.y` is two conditions, the second
  relying on the first (class `shared-variable`).

### Assigned booleans

`val ok = a && b` followed by `if (ok)` merges into one decision, by the Rust and TypeScript rule
(bound once, read once, read in a later statement of the same block, not in a nested function or
lambda, nothing in the expression re-bound in between). Otherwise the decision stays and is
unanalyzable: escapes, rebound, read in a lambda, assigned with `=`, destructured, a class or
top-level property.

### Ids

`path::function::ordinal`. `f`, `Class.f`, `Outer.Inner.f`, `Class.Companion.f`, `Object.f`,
`Receiver.f` (extension; type arguments dropped), `Class.get:prop` / `Class.set:prop`,
`Class.<init>` (constructors, `init` blocks, primary-constructor defaults), `Class.prop` (member
property initializer), `<module>` (top level), `outer.inner` (local function), `val f = { }` is
`f`. Other lambdas count under the enclosing function as `closure1`, `closure2`.

### Known gaps (a file fails closed, "PARSE FAILURE", exit 1)

Any ERROR or MISSING node in the tree fails the whole file. Gaps found in `tree-sitter-kotlin` 1.1.0
with valid Kotlin:

* A class, object, companion, interface or anonymous object body written on one line whose last
  member is an untyped property or an expression-bodied function: `object O { fun f() = a && b }`.
  Write the body over several lines.
* Two members on one line separated by `;` in an interface body.
* `when` guards (`is Int if cond ->`, Kotlin 2.1).
* Not an error but a different reading: a `-` or `+` that starts a line after a call (`foo()` then
  `-a`) is joined by the grammar to the line before as a binary operator. Kotlin reads a new
  statement. Such a file fails closed with its own message.

Not detected, no failure: `a.and(b)` / `a.or(b)` (method call form); `and` / `or` on plain names in a
value position (no types: could be bit masks); a user-defined `require` / `check` / `assert` is read
as the standard one; an operator-overloaded `!`; `.kts` files; code generated by annotation
processors. Compile-time constant conditions are listed like any other.

### Tracing

`rr trace run --language kotlin` works as the Java tracer (section 4b, "Tracing"), and shares its
runtime, build runner and gate. Only what differs is listed here.

* **Runtime injection.** The runtime is Java: `rrtrace.Rr` goes into `src/main/java/rrtrace/` of the *copy*
  (the Kotlin Gradle plugin compiles Java and Kotlin together), the JUnit extension into `src/test/java/rrtrace/`.
  The build runs as `gradle --no-daemon cleanTest test` (or `./gradlew`); a reduced run for reruns and
  mutants uses `--tests Class.method` and a small init script that sets `failOnNoMatchingTests = false`.
  The project is Gradle only: Kotlin built by Maven is **[UNVERIFIED]** and not covered.
* **Probes.** A condition `x` becomes `rrtrace.Rr.c(k, pos, x)`, a decision `rrtrace.Rr.e(rrtrace.Rr.s(k), <decision>)`.
  `!x` is written `!(rrtrace.Rr.c(..))` (`!rrtrace..` would be read by the grammar as the negation of
  a package name), and a mutant of a negated condition is `!(!(x))`, never `!!x` (that is a token).
  Traced: `if`, `else if`, `while`, `do-while`, `if` as a value, `when { a && b -> .. }` branches, expression
  bodies, getters, lambdas (including a lambda passed to an inline library function such as
  `list.filter { it > lo && it < hi }`, which keeps its source lines), secondary-constructor
  `this(...)` arguments, string templates (`"${a && b}"`), and an operand whose value comes from `?:` or `?.`.
  Recursion keeps its evaluations apart.
* **Smart casts.** A call around a condition ends the compiler's smart cast, so the rewritten code could
  stop compiling. A decision with a leaf that may smart-cast a name (`x is T`, `x != null`, `x == null`
  and `?.` against a literal, `isNullOrEmpty()`, `this is T`) is traced only when that name is not
  mentioned anywhere else in the enclosing function, accessor, constructor, initializer or class body; otherwise it is refused ("may
  smart-cast it (it is used again at line N)"). That refuses some decisions that would have compiled. A
  smart cast the tracer does not recognise (a user-written `contract`) makes the instrumented copy fail
  to compile: the run stops with the compiler's message, never a pass.
* **Not traced, with a reason.** A decision inside an `inline`, `suspend` or `tailrec` function or an
  `inline` property accessor (a body copied into callers has no line numbers of its own; a coroutine
  may resume on another thread; a probe call around the recursive call ends its tail position), a `const val`
  initializer, an annotation argument, infix `a and b` / `a or b` (both operands always run), `xor`, a
  boolean joined from several assignments, and an assigned boolean whose read is not the next thing
  evaluated. Merged booleans follow the Java rule (`val ok = a && b` then `if (ok)`; a `when` entry
  or a destructuring is refused).
* **Threads and coroutines.** Only the thread that runs the test is attributed. A coroutine that runs a decision on
  another dispatcher records `<outside-test>`, which never counts (a decision exercised only that way
  stays MISSING). Coroutine builders were not run: **[UNVERIFIED]**.
* **Behavior preservation.** As for Java: probes are removed structurally and the Kotlin syntax tree
  must equal the original's (a probe around a single token operand written `!(x)` is read as `!x`
  in both streams); the census must equal the plan; line numbers do not move; plain and traced runs
  must have identical per-test phases.
* **Test sources.** Tests are plain JUnit 5 Kotlin classes; `kotlin.test` assertions were not used in the
  fixture (the `kotlin("test")` Gradle capability was not run: **[UNVERIFIED]**). JUnit 4 and TestNG are refused.

**Needs at trace time.** A JDK, `gradle` or `./gradlew`, the Kotlin Gradle plugin and JUnit Jupiter
from the project's own repositories. A cold Gradle build of the fixture took 2 min 19 s and needed
the network (plugin portal and Maven Central); a warm one about 30 s, and every traced or mutant run
compiles again from scratch (the copy has no `build` directory), so expect about 30 s per run on a
small project. `offline = true` in `[tracing.options.kotlin]` passes `--offline`. The sandbox is a copy of the
project: it isolates your tree, not the network.

**Limits.** Gradle with the Kotlin JVM plugin only. Kotlin Multiplatform, Android, Kotlin in Maven,
Kotlin script (`.kts`) and Java/Kotlin mixed modules: not covered. Everything in the Java limits
applies (Jupiter only, test thread only, one stack capture per evaluation).

### What was and was not run

* Corpus `tests/decisions/kotlin_corpus/` (58 files): `// expect:` lines written by reading the
  Kotlin, not pasting analyzer output; all 58 parse with no error node. Author-labelled: it shows the
  analyzer matches the author's reading, not that the miss rate is low. No miss rate is claimed;
  independent labelling is open.
* Compile: `kotlinc` 2.1.21 (macOS arm64, JDK 21.0.13.1) compiles 57 of the 58 files. `06_when_comma.kt`
  is rejected in every language mode ("use '||' instead of commas in conditions of 'when' without a
  subject"): the construct is not valid Kotlin 2 (the analyzer's reading of it is unaffected, and the
  compile test skips that file with this reason). Every rewritten file and every mutant produced by the
  tracer from the corpus also compiles (114 files: 52 rewritten, 62 mutants, against the real `rrtrace.Rr`), except the
  rewritten and mutated `06_when_comma.kt`, which fail for the same reason as the original.
* Tracer, run (macOS arm64, JDK 21.0.13.1, Gradle 8.14.3, Kotlin plugin 2.1.21, JUnit Jupiter 5.11.4):
  `tests/tracing/test_kotlin_tracer.py` rewrites and self-checks every corpus file, asserts the reason for
  every refused shape, breaks the rewriter's negation, operator and probes on purpose (the self-check
  catches each), and runs an invented Gradle project through the real `gradle test`, the real extension and the real gate: PASS with every condition PAIR for
  `if` as a value, an expression body, `when` without a subject, `while`, `do-while`, a `?.` and an `?:` operand, a negated call
  leaf, a lambda called inside the decision, a merged boolean, an inline library lambda (`filter`), recursion, a multi-line
  decision, a string template and a secondary constructor; a dropped test gives MISSING; a test that
  behaves differently under instrumentation fails the gate; each refused shape asserts its reason;
  mutation killed (and a survivor reported when the tests do not assert); JUnit 4 refused; a compile
  error and an unrecognised smart cast are `RunnerError`s with the compiler's words.
  `test_jvm_contract.py` runs the seam contract for Kotlin as for Java.
* **[UNVERIFIED]** (not run): Kotlin in Maven, Multiplatform, Android, coroutine builders, `kotlin.test`,
  a real Kotlin project, Linux, Windows, other Kotlin or Gradle versions, independent labelling.
* Not built: `rr draft` test-stub segments for Kotlin, privacy rules for Kotlin names.

## 6. Other languages (not built)

Nothing here is built. Each would be one tree-sitter grammar as an optional extra, one extractor module,
a hand-labelled corpus and a go/no-go. Wheel availability was checked with `uv pip install --dry-run
--only-binary :all:` (CPython 3.13, macOS arm64 only); nothing was added to the project. A resolvable
wheel says nothing about grammar quality: each needs its own parse spike. Other platforms and Python
versions are untested.

| Language | Grammar (wheel resolves) | Points to settle |
|---|---|---|
| C# | `tree-sitter-c-sharp` 0.23.5 (yes) | `??`, `??=`, `?.` (a decision only when it guards a consequence), `is` pattern combinators; `operator true/false` make `&&`/`\|\|` overloadable: needs a spike |
| Swift | `tree-sitter-swift` 0.7.4 (yes) | comma-separated conditions are an implicit AND, mixed with `if let` / `guard let`; `??` |

**Extraction is separate from tracing.** C and C++ could also feed LLVM `-fcoverage-mcdc` or GCC
`-fcondition-coverage`. Which compiler versions support each is **UNVERIFIED**: this machine has Apple
clang 16.0.0 and an Apple `gcc` that is the same driver; neither was run with those flags. C# tracing is
"unknown, needs a spike". The Swift tracer is not studied; Go, Java and Kotlin have analyzers and tracers (sections 5, 4b and 5b).

**The coverage and trace gates do not depend on the language.** A `kind = "manifest"` layer (`config.py:40`,
`config.py:178`) needs only a `command`. `resolvers/manifest.py` runs it, reads scenario names from its
output and resolves citations against them without importing code; its `run` reports `not-run`. So a
non-Python suite can be cited by name today and the gate checks the name exists. It does not execute
those tests.

For languages with no tracer (no analyzer either: Erlang, C#) this is the only run-time path. It checks that the scenario is listed, not that it ran or passed:
with `command = ["go","test","-list",".","./..."]` and a Go test that failed, `rr run` printed `not-run`
and `rr check coverage` printed `PASS -- every HIGH/CRITICAL risk has verification and validation
coverage` (reviewer run, 2026-12-13). It now prints `PASS (listed, not executed: validation) -- ...`, and
`[gate] require_executed = true` makes it fail. It still does not run the test. C# and `.sql` files are not read by `rr scan`, which
prints `N source files not analysed: ... no analyzer exists`; check with `rr draft languages .`. SQL is read only inside
Python code.

## 7. Status

| Item | Status |
|---|---|
| Language registry | built; Python behavior and Python-only lock bytes unchanged (checked once by hand on the pre-change `src` tree: byte-identical `rr scan decisions --vectors` output and lock files; no test pins it) |
| Kotlin analyzer and tracer | built; author-labelled (58 files, 57 compile with `kotlinc` 2.1.21); tracer `kotlin-junit5-v1` run on one invented Gradle project; no miss rate (section 5b) |
| Java analyzer and tracer | built; author-labelled (54 files, all compile with JDK 21); tracer `java-junit5-v1` run on invented Maven projects; no miss rate (section 4b) |
| Rust, TypeScript, C, C++ analyzers | built; author-labelled (57, 52, 43, 44 files); no miss rate, no independent labelling; Rust and TypeScript also scanned on real projects (below), C and C++ not; v1.0 claims withheld |
| Go analyzer | built; author-labelled (63 files); no miss rate, no independent labelling, no real-repository sample (section 5) |
| Rust, TypeScript, C, C++, Go, Java, Kotlin tracers | built (sections 2 to 5b, "Tracing"); small fixtures on one machine only |

Verified by running: the new tests; the Rust, TypeScript, C, C++ and Go corpora (with `rustc`, `tsc` 5.9.3, `go` 1.27.5 and
`clang`) and the differential test against compiled clang programs; `rr scan decisions` on all corpora and
on this repository's `src`; a Python, Rust and TypeScript lock updated and checked through the CLI.

Not verified: Python 3.11 and Linux behavior with the grammar installed; vitest execution of the
generated TypeScript stubs; tests that need `git init` (`tests/decisions/test_impact.py`, 15 errors)
could not run in the build sandbox.

### Real-project runs (what each language has really met)

Scans ran on real projects in 2026-12; a decision was read against its source by the author (a sample of 8 to 26 per project; one reader, not independent labelling). None is a miss rate.

| Language | Real code it has met | What was run | What is still missing |
|---|---|---|---|
| Python | this repository and one non-public service (413 files, Python and TypeScript); `click` and `requests` for the graph only | scan, lock, check, `rr run`, tracer on one real file (119 decisions: 75 instrumented, 44 untraceable, of which 25 are SQL `where` decisions) | independent labelling; Linux and Windows |
| TypeScript | `zod` and `class-validator` (scan), `hono` and `zx` (graph), two non-public web projects (scan) | scan, graph; the tracer on one invented project only | tracer on real code; type-aware reading (no types: value-coupling treats every operand as any JavaScript value, so an `x: number` constraint such as "integer" or "not NaN" is not used); independent labelling |
| Rust | `fd`, `ripgrep`, three non-public projects (up to 809 files) | scan on all; full Rust traces of one project (about 16 minutes each, 545 to 576 decisions, 1,304 tests, 20 to 21 untraceable). Without `.git` in the sandbox the plain suite failed (exit 101: 4 tests read a commit stamp that a build script takes from `git rev-parse`) and the tracer refused. With `[tracing] copy_git = true` the 4 tests pass, the plain and traced suites both exit 0 (one plain run of three failed on 1 test that passed in the traced run and in 15 of 15 isolated reruns; that test is timing-dependent on a loaded machine), and the gate still fails: 405 to 454 decisions have no independence pair (the suite was traced with `--allow-untagged-tests` and no requirement tags), 20 or 21 are untraceable, and 21 trace files of instrumented processes the tests kill have no end line (3 when `src/bin/**` is left out of the lock with `[scan] exclude`). One machine, one project. | a trace on a second project; a gate that passes on real code; macros are not expanded; macros are not expanded; one grammar gap (attribute in a struct pattern) is repaired and reported, not fixed; independent labelling |
| Go | invented module only | corpus and one tracer run | any real project |
| Java | invented Maven projects only | corpus (compiles with JDK 21) | any real project; no JRE on the machine that ran the later changes, so the constant-folding tracer path is unit-tested only |
| Kotlin | one invented Gradle project | corpus (57 of 58 compile) | any real project; same JRE gap |
| C, C++ | small fixtures | corpus; differential test against compiled clang programs | any real project; macro-heavy code stays red in a trace |
| Shell, PowerShell, C#, Swift, Erlang, SQL files | none | none (no analyzer: the files are listed as not analysed) | an analyzer each (section 6) |

Why the whole tool is alpha rather than only some languages: the gates and the lock are language-independent, but every analyzer and tracer is a separate piece of code with its own failure modes (grammar gaps, macros, generated code, test runners), and only Python has met enough real code and tests to be treated as the reference.
