"""The Rust tracer: `cargo test`, probe calls spliced by text, and a std-only runtime crate.

What is Rust-specific lives here and in `_rust_rewrite.py`:

* the rewriter (`_rust_rewrite.py`): probe calls spliced around each condition and each decision of
  the sandbox copy, a self-check that removing them gives back the original syntax tree;
* the runtime (`riskrated/tracing/rust_runtime/`, a tiny crate with no dependencies, pinned by
  SHA-256 below): added to every package that has an instrumented file as a path dependency,
  never to the original tree. It files each observation under the libtest test that was running
  (libtest runs every test on a thread named after the test) and writes the observations;
* the launch: `cargo test --offline` in a scrubbed environment, then the results are read from
  cargo's own output (`test NAME ... ok|FAILED|ignored`) and written next to the runtime's files in
  the shared JSON-lines format (`riskrated.tracing.jsonl`).

See docs/how-it-traces.md and docs/languages.md (section "Rust").
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from riskrated.decisions import scaffold
from riskrated.decisions.ir import Decision
from riskrated.errors import ConfigError
from riskrated.tracing import evidence as ev
from riskrated.tracing import jsonl
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.hookpin import RuntimeArtifact
from riskrated.tracing.langs import _rust_rewrite as rw
from riskrated.tracing.plan import RewriteResult
from riskrated.tracing.proc import RunnerError, run_process
from riskrated.tracing.seam import (
    MODE_TRACE,
    MUTANT_ERROR,
    MUTANT_KILLED,
    MUTANT_SURVIVED,
    MutantOutcome,
    MutantRequest,
    RunOutcome,
    RunRequest,
    TracerBase,
    trace_env,
)
from riskrated.vvtags import grammar

TRACER_ID = "rust-cargo-v1"  # must equal TRACER_ID in rust_runtime/rr_trace_rt.rs

RUNTIME_DIR = Path(__file__).resolve().parent.parent / "rust_runtime"
RUNTIME_FILES = ("Cargo.toml", "rr_trace_rt.rs")
# SHA-256 over, for each file in RUNTIME_FILES: name, NUL, bytes, NUL (the runtime computes the same
# value itself and writes it into every header).
PINNED_RUNTIME_DIGEST = "6cb815e472219172046045e1d3e104f02aaa8e2d14e25e967f0629be2423f7ec"
RUST_RUNTIME = RuntimeArtifact(RUNTIME_DIR, RUNTIME_FILES, PINNED_RUNTIME_DIGEST)

OUTSIDE_TEST = "<outside-test>"
DOCTEST = "doctest"
ALLOWED_OPTIONS = frozenset({"cargo"})

HOW_TRACED = """\
1. **Instrument a copy.** The target tree is copied to a temporary directory. In that copy, each
   in-scope decision (from the decisions lockfile) gets a call wrapped around each condition and
   around the whole decision: `::rr_trace_rt::cond(k, pos, <condition>)` returns the condition's
   value unchanged, and `::rr_trace_rt::end(::rr_trace_rt::begin(k), <decision>)` returns the
   decision's value unchanged. They are calls, not blocks, so the temporaries of a condition live
   exactly as long as before. No newline is added. A tiny runtime crate (standard library only,
   pinned by SHA-256) is added to the copy's `Cargo.toml` files as a path dependency; the original
   tree is never touched.
2. **Tag every observation with its test.** libtest runs each test on a thread named after the
   test, and the runtime files each observation under `<test binary>::<thread name>`. A thread a
   test spawned has no name, so what it records is filed under `<outside-test>` and never counts.
3. **Read the results from cargo.** After `cargo test --offline` ends, the per-test results come
   from cargo's own `test NAME ... ok|FAILED|ignored` lines, checked against each binary's summary
   line. The uninstrumented run uses the same command on a second copy.
"""

LIMITS = """\
- **Source-level only.** What is traced is the Rust source of the instrumented copy in a debug
  build (or whatever profile `test_args` selects), not the shipped binary.
- **Not traceable (fail closed, with a reason):** decisions in a `const fn`, `const`, `static`,
  const block, enum discriminant or array length (a probe call is not const); `let` chains (a
  binding cannot be wrapped); non-short-circuit `&` / `|` decisions; decisions with an `.await`
  inside them (the evaluation would span a suspension point); anything inside a macro other than
  `assert!`, `debug_assert!`, the `assert_eq!` family and `matches!` (the analyzer cannot read it);
  a file that already uses the name `rr_trace_rt`. The run is refused for an instrumented
  `build.rs`, a package on edition 2015, and a package that already depends on something named
  `rr_trace_rt`.
- **A boolean assigned, then tested.** `let ok = a && b;` followed directly by `if ok {..}`,
  `while ok {..}`, `return ok` or a function's last expression `ok` (also `!ok`, parentheses, and an
  `if`/`else` used as the value of a `let` or `return`) is one merged decision. It is traced at the
  assignment: the conditions' vector and the value assigned are what the read sees (for `!ok` the
  recorded outcome is negated and the stored value is unchanged). The tracer proves this from the
  source alone: a plain `let` (not `mut`, no pattern, no `else`) in a block of a function, outside
  any closure; the read is the very next statement and the whole condition or value; the name is
  used exactly twice in the function (macro tokens, struct shorthand and `{ok}` in format strings
  count). Adjacency is required because almost anything between (indexing, arithmetic, a call,
  `assert!`) can panic, and a panic before the read would leave a recorded vector nobody tested.
  Anything else stays not traceable with its reason: `ok && c` or a chain of such booleans, a read
  in a branch, `else`, loop body, closure, match guard or `assert!`, a statement in between. Not
  detected: a `Drop` that panics when a temporary of the initializer is released at the end of the
  `let`.
- **Early exits.** A `?`, `return`, `break`, `continue` or panic inside a decision discards that
  evaluation (it is counted as `interrupted-evaluation` and records nothing).
- **Side effects are guessed from syntax.** A condition is marked tainted when it contains an
  assignment, a `&mut`, an `unsafe` block, a block with statements, a macro that is not known to be
  pure, a loop, or a call to one of a list of state-changing method names (`next`, `pop`, `push`,
  `fetch_add`, `store`, ...). A call to an ordinary function that changes state is not detected.
- **Threads.** libtest names the thread of a test; code that runs on a thread the test spawned (or
  on a runtime's worker thread, for example a multi-thread `tokio` runtime) is filed under
  `<outside-test>` and gives no evidence. `current_thread` async tests work. A test named `main`
  is not attributed. Two test binaries of one package that hold a test with the same name are one
  test to the evidence.
- **Doctests** run in separate processes whose observations are never attributed to a test: they
  give no evidence.
- **Runner.** Only the libtest harness is read. A test target with `harness = false`, a
  `--nocapture` / `--format` / `-q` option that changes libtest's output (the run is refused when
  the results do not add up), and a project `.cargo/config.toml` that sets a runner, `rustflags` or
  a wrapper (not scrubbed) are not supported.
- **Probes can trip lints.** A crate that turns warnings into errors may fail to build the
  instrumented copy (for example `unreachable_code` on a condition that diverges); that shows up as
  a failed traced run, never as evidence.
"""

_SCRUB = frozenset(
    {
        "RUSTFLAGS",
        "RUSTDOCFLAGS",
        "RUSTC",
        "RUSTDOC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_ENCODED_RUSTDOCFLAGS",
        "CARGO_TARGET_DIR",
        "CARGO_INCREMENTAL",
    }
)
_SCRUB_PREFIXES = ("CARGO_BUILD_", "CARGO_TARGET_", "CARGO_PROFILE_", "RR_TRACE_")

_RUNNING = re.compile(r"^\s+Running (?:unittests )?(.+?) \((.+)\)\s*$")
_DOCTESTS = re.compile(r"^\s+Doc-tests (\S+)\s*$")
_TEST_LINE = re.compile(r"^test (.*?) \.\.\. (ok|FAILED|ignored)(?:, .*)?$")
_SUMMARY = re.compile(
    r"^test result: (?:ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured;"
)
_HASH_SUFFIX = re.compile(r"-[0-9a-f]{16}$")
_SHOULD_PANIC = " - should panic"
_SKIP_DIRS = grammar.SKIP_DIRS | {".rr_trace_rt"}
_TEST_INPUT_NAMES = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain",
    "rust-toolchain.toml",
    ".cargo/config",
    ".cargo/config.toml",
    "build.rs",
)


# ---------------------------------------------------------------- reading cargo's output


@dataclass(slots=True)
class _Block:
    label: str  # test binary stem, or "doctest"
    results: list[tuple[str, str]] = field(default_factory=list)  # (libtest name, outcome)
    in_results: bool = False
    summary: tuple[int, int, int] | None = None  # passed, failed, ignored


@dataclass(slots=True)
class ParsedLog:
    blocks: list[_Block]

    def tests(self) -> list[tuple[str, str]]:
        """(test id, outcome) for every `test NAME ...` line, in order of appearance."""
        return [(f"{b.label}::{name}", outcome) for b in self.blocks for name, outcome in b.results]

    def problems(self) -> list[str]:
        out: list[str] = []
        for b in self.blocks:
            if b.summary is None:
                continue  # the binary died before its summary; the run's exit status says so
            expected = sum(b.summary)
            if expected != len(b.results):
                out.append(
                    f"{b.label}: cargo's summary counts {expected} test(s) but {len(b.results)} "
                    "result line(s) were read (output format changed by a test option, or test "
                    "output mixed into the results?)"
                )
        return out

    def counts(self) -> tuple[int, int]:
        """(passed, failed) from the summaries."""
        passed = sum(b.summary[0] for b in self.blocks if b.summary)
        failed = sum(b.summary[1] for b in self.blocks if b.summary)
        return passed, failed


def _stem(exe: str) -> str:
    name = re.split(r"[\\/]", exe.strip())[-1]
    if name.endswith(".exe"):
        name = name[: -len(".exe")]
    return _HASH_SUFFIX.sub("", name)


def parse_cargo_log(text: str) -> ParsedLog:
    """Read `cargo test`'s output: the `Running` / `Doc-tests` headers, the per-test lines up to the
    first `failures:` line of each binary, and its `test result:` summary."""
    blocks: list[_Block] = []
    current: _Block | None = None
    for raw in text.splitlines():
        line = raw.rstrip()
        m = _RUNNING.match(line)
        if m:
            current = _Block(_stem(m.group(2)))
            blocks.append(current)
            continue
        m = _DOCTESTS.match(line)
        if m:
            current = _Block(DOCTEST)
            blocks.append(current)
            continue
        if current is None:
            continue
        if line.startswith("running ") and line.endswith(("test", "tests")):
            current.in_results = True
        elif line == "failures:":
            current.in_results = False
        elif line.startswith("test result:"):
            s = _SUMMARY.match(line)
            if s is not None:
                current.summary = (int(s.group(1)), int(s.group(2)), int(s.group(3)))
            current.in_results = False
        elif current.in_results:
            t = _TEST_LINE.match(line)
            if t is not None:
                name = t.group(1)
                if current.label != DOCTEST:
                    name = name.removesuffix(_SHOULD_PANIC)
                current.results.append((name, t.group(2)))
    return ParsedLog(blocks)


def _libtest_name(test_id: str) -> str:
    """The name libtest knows a test by: the id without the leading `<binary stem>::`."""
    return test_id.split("::", 1)[1] if "::" in test_id else test_id


# ---------------------------------------------------------------- environment and command


def _base_env() -> dict[str, str]:
    return {
        k: v for k, v in os.environ.items() if k not in _SCRUB and not k.startswith(_SCRUB_PREFIXES)
    }


def _options(settings: TraceSettings) -> Mapping[str, Any]:
    return settings.options.get("rust", {})


def _cargo(settings: TraceSettings, executable: str | None) -> str:
    return executable or str(_options(settings).get("cargo") or "cargo")


def _split_args(args: Sequence[str]) -> tuple[list[str], list[str]]:
    """`test_args` as (cargo arguments, test-harness arguments): split at the first `--`."""
    items = list(args)
    if "--" in items:
        at = items.index("--")
        return items[:at], items[at + 1 :]
    return items, []


def _command(cargo: str, test_args: Sequence[str], exact: Sequence[str] | None) -> list[str]:
    """`cargo test` with the user's arguments; `exact` (a rerun or a mutant run) adds
    `--exact <names>` to the harness arguments."""
    cargo_args, harness_args = _split_args(test_args)
    return [
        cargo,
        "test",
        "--offline",
        "--color",
        "never",
        "--no-fail-fast",
        *cargo_args,
        "--",
        *harness_args,
        *(["--exact", *exact] if exact is not None else []),
    ]


def _run_env(sandbox: Path) -> dict[str, str]:
    env = _base_env()
    env["CARGO_TARGET_DIR"] = str(sandbox / "target")
    env["CARGO_TERM_COLOR"] = "never"
    return env


# ---------------------------------------------------------------- the traced copy's manifests


def _owning_manifest(sandbox: Path, rel: str) -> Path:
    here = (sandbox / rel).parent
    while True:
        cand = here / "Cargo.toml"
        if cand.is_file():
            try:
                if "package" in tomllib.loads(cand.read_text(encoding="utf-8")):
                    return cand
            except (OSError, tomllib.TOMLDecodeError) as exc:
                raise RunnerError(f"cannot read {cand}: {exc}") from exc
        if here == sandbox or here.parent == here:
            raise RunnerError(f"no Cargo.toml with a [package] table above {rel}")
        here = here.parent


def _add_dependency(manifest: Path, runtime: Path) -> None:
    text = manifest.read_text(encoding="utf-8")
    data = tomllib.loads(text)
    edition = data["package"].get("edition")
    if edition is None or edition == "2015":
        raise RunnerError(
            f"{manifest.name} is on edition 2015 (no `edition` key): the probes need edition 2018 "
            "or later (`::rr_trace_rt::` paths)"
        )
    want = runtime.as_posix()
    have = data.get("dependencies", {}).get(rw.CRATE)
    if have is not None:
        if isinstance(have, dict) and have.get("path") == want:
            return  # a rerun in the same copy
        raise RunnerError(f"the package already has a dependency named {rw.CRATE}")
    new = (
        text
        + ("" if text.endswith("\n") else "\n")
        + f"\n[dependencies.{rw.CRATE}]\npath = {json.dumps(want)}\n"
    )
    try:
        tomllib.loads(new)
    except tomllib.TOMLDecodeError as exc:
        raise RunnerError(
            f"cannot add the trace runtime to {manifest.name} (is `dependencies` an inline "
            f"table?): {exc}"
        ) from exc
    manifest.write_text(new, encoding="utf-8")


def _prepare_traced(request: RunRequest) -> Path:
    """Add the runtime to the packages of the instrumented files; write the probe-site list.
    Returns the site list's path."""
    if request.manifest_path is None or request.plan_path is None:
        raise RunnerError("a traced run needs the manifest and the plan")
    files = sorted(json.loads(request.manifest_path.read_text(encoding="utf-8"))["files"])
    runtime = request.runtime_dir.resolve()
    owners: dict[Path, None] = {}
    for rel in files:
        if Path(rel).name == "build.rs":
            raise RunnerError(
                f"{rel} is a build script: its decisions cannot be traced (a build script cannot "
                "use the package's normal dependencies). Leave build scripts out of the scan: add "
                'this to riskrated.toml (or add "**/build.rs" to your existing exclude list):\n'
                '    [scan]\n    exclude = ["**/build.rs"]\n'
                "then run `rr scan --update --reviewer NAME` so the lock no longer lists their "
                f'decisions, and rerun the trace. To leave out only this one, use "{rel}".'
            )
        owners[_owning_manifest(request.sandbox, rel)] = None
    for manifest in owners:
        _add_dependency(manifest, runtime)
    plan = json.loads(request.plan_path.read_text(encoding="utf-8"))
    sites = request.run_dir / f"sites-{request.role}.tsv"
    sites.write_text(
        "".join(
            f"{d['k']}\t{d['file']}\t{d['line_start']}\t{d['line_end']}\n"
            for d in plan["decisions"]
        ),
        encoding="utf-8",
    )
    return sites


# ---------------------------------------------------------------- tags and test files


@dataclass(slots=True)
class _Tagged:
    rel: str
    reqs: list[str]
    sentinel: bool


def _walk_rs(root: Path) -> list[str]:
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for name in sorted(filenames):
            if name.endswith(".rs"):
                out.append((Path(dirpath) / name).relative_to(root).as_posix())
    return out


def _module_path(rel: str) -> list[str]:
    parts = rel.removesuffix(".rs").split("/")
    if "src" in parts:
        parts = parts[len(parts) - parts[::-1].index("src") :]
    elif parts and parts[0] == "tests":
        return []
    if parts and parts[-1] in ("lib", "main", "mod"):
        parts = parts[:-1]
    return parts


def _scan_tests(sandbox: Path) -> dict[str, list[_Tagged]]:
    """Test function name -> the files that tag it (`// vv: req:...`) or hold a scaffold stub."""
    found: dict[str, list[_Tagged]] = {}
    for rel in _walk_rs(sandbox):
        try:
            text = (sandbox / rel).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        stubs = set(scaffold.find_unfilled_rust_stubs(text))
        tagged: dict[str, list[str]] = {}
        for tag in grammar.scan_text(text, rel, grammar.RUST).tags:
            if tag.attached.kind == "test":
                tagged.setdefault(tag.attached.name, []).extend(
                    r.name for r in tag.refs if r.kind == grammar.KIND_REQ
                )
        for name in sorted(set(tagged) | stubs):
            found.setdefault(name, []).append(
                _Tagged(rel, sorted(set(tagged.get(name, ()))), name in stubs)
            )
    return found


def _meta_for(test_id: str, tags: Mapping[str, list[_Tagged]]) -> dict[str, Any]:
    """The `test` line fields for one test id; fail closed (no file, no tag) if it is ambiguous."""
    name = _libtest_name(test_id)
    segments = name.split("::")
    unknown: dict[str, Any] = {
        "file": "",
        "req": [],
        "mcdc": [],
        "scaffold_marker": False,
        "scaffold_sentinel": False,
    }
    if test_id.startswith(f"{DOCTEST}::"):
        return unknown
    fits = [
        t
        for t in tags.get(segments[-1], [])
        if segments[:-1][: len(_module_path(t.rel))] == _module_path(t.rel)
    ]
    if len(fits) != 1:
        return unknown
    t = fits[0]
    return {**unknown, "file": t.rel, "req": t.reqs, "scaffold_sentinel": t.sentinel}


# ---------------------------------------------------------------- writing the results file


def _loaded(sandbox: Path, manifest: Sequence[str]) -> list[str]:
    """Manifest files that rustc listed as inputs of a build in this copy (dep-info `.d` files).

    Two cargo layouts: `target/<profile>/deps/*.d` (older) and, with cargo's build-dir layout v2
    (Homebrew cargo 1.100.1), `target/<profile>/build/<crate>/<hash>/out/*.d`."""
    listed: set[str] = set()
    root = sandbox.resolve()
    target = sandbox / "target"
    for d in sorted([*target.glob("*/deps/*.d"), *target.glob("*/build/*/*/out/*.d")]):
        try:
            text = d.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if line.endswith(".rs:"):
                path = line[:-1].replace("\\ ", " ").replace("\\", "/")
                if os.path.isabs(path):
                    try:
                        path = Path(path).resolve().relative_to(root).as_posix()
                    except ValueError:
                        continue
                listed.add(path.removeprefix("./"))
    return sorted(
        rel for rel in manifest if rel in listed or any(rel.endswith("/" + p) for p in listed)
    )


def _write_results(
    request: RunRequest, runtime_version: str, parsed: ParsedLog, exit_code: int
) -> None:
    lines: list[dict[str, Any]] = [
        {
            "t": "header",
            "schema": jsonl.SCHEMA,
            "run_id": request.run_id,
            "role": request.role,
            "tracer_id": TRACER_ID,
            "runtime_version": runtime_version,
            "plan_hash": request.plan_hash if request.mode == MODE_TRACE else "",
            "worker": "cargo",
            "pid": os.getpid(),
        }
    ]
    manifest: dict[str, str] = {}
    if request.manifest_path is not None:
        manifest = json.loads(request.manifest_path.read_text(encoding="utf-8"))["files"]
        lines.append({"t": "loaded", "files": _loaded(request.sandbox, sorted(manifest))})
    tags = _scan_tests(request.sandbox)
    seen: set[str] = set()
    for test_id, _outcome in parsed.tests():
        if test_id in seen:
            continue
        seen.add(test_id)
        lines.append({"t": "test", "test": test_id, **_meta_for(test_id, tags)})
    for test_id, outcome in parsed.tests():
        call = {"ok": "passed", "FAILED": "failed", "ignored": "skipped"}[outcome]
        lines.append(
            {
                "t": "result",
                "test": test_id,
                "phases": {"setup": "passed", "call": call, "teardown": "passed"},
                "xfail": False,
            }
        )
    changed = sorted(
        rel
        for rel, digest in manifest.items()
        if not (request.sandbox / rel).is_file() or ev.sha256_file(request.sandbox / rel) != digest
    )
    if changed:
        lines.append({"t": "modified", "files": changed})
    body = b"".join((json.dumps(rec, sort_keys=True) + "\n").encode() for rec in lines)
    end = {
        "t": "end",
        "exit_status": exit_code,
        "lines": len(lines),
        "digest": ev.sha256_bytes(body),
    }
    name = f"process-{request.role}-cargo-{os.getpid()}{jsonl.SUFFIX}"
    path = request.trace_dir / name
    path.write_bytes(body + (json.dumps(end, sort_keys=True) + "\n").encode())


# ---------------------------------------------------------------- the tracer


class RustTracer(TracerBase):
    language = "rust"
    tracer_id = TRACER_ID
    runtime = RUST_RUNTIME
    runner_label = "cargo test"
    copy_exclude = ("target",)
    how_traced = HOW_TRACED
    limits = LIMITS

    def validate_settings(self, settings: TraceSettings) -> None:
        options = _options(settings)
        unknown = sorted(set(options) - ALLOWED_OPTIONS)
        if unknown:
            raise ConfigError(
                f"[tracing.options.rust]: unknown option(s) {', '.join(unknown)} "
                f"(known: {', '.join(sorted(ALLOWED_OPTIONS))})"
            )
        cargo = options.get("cargo", "")
        if not isinstance(cargo, str):
            raise ConfigError("[tracing.options.rust].cargo must be a string")

    def rewrite(
        self, source: str, decisions: Sequence[Decision], k_of: Mapping[str, int]
    ) -> RewriteResult:
        return rw.rewrite_source(source, decisions, k_of)

    def mutate(self, source: str, decision: Decision, condition: str) -> str:
        return rw.mutate_source(source, decision, condition)

    def run_tests(self, request: RunRequest) -> RunOutcome:
        env = _run_env(request.sandbox)
        if request.mode == MODE_TRACE:
            sites = _prepare_traced(request)
            env.update(trace_env(request))
            env["RR_TRACE_SITES"] = str(sites)
        exact = None
        if request.role.startswith("rerun"):
            exact = [_libtest_name(t) for t in request.args]
        command = _command(
            _cargo(request.settings, request.executable), request.settings.test_args, exact
        )
        (request.run_dir / ev.LOGS_DIR).mkdir(exist_ok=True)
        log = request.run_dir / ev.LOGS_DIR / f"{request.role}.log"
        lock = request.sandbox / "Cargo.lock"
        lock_before = lock.read_bytes() if lock.is_file() else None
        try:
            done = run_process(command, request.sandbox, env, request.settings.timeout_seconds, log)
        finally:
            # cargo writes (or updates) Cargo.lock in the copy. The lock the project had is the
            # test input the evidence is bound to; one cargo made up is not part of the project.
            if lock_before is None:
                lock.unlink(missing_ok=True)
            elif not lock.is_file() or lock.read_bytes() != lock_before:
                lock.write_bytes(lock_before)
        parsed = parse_cargo_log(log.read_text(encoding="utf-8", errors="replace"))
        problems = parsed.problems()
        if problems and not done.timed_out:
            raise RunnerError(
                f"cannot read the results of {request.role} cargo test run: " + "; ".join(problems)
            )
        _write_results(request, self.runtime.digest(request.runtime_dir), parsed, done.exit_code)
        return RunOutcome(done.exit_code, done.seconds, _portable(done.command), done.timed_out)

    def run_mutant(self, request: MutantRequest) -> MutantOutcome:
        env = _run_env(request.sandbox)
        names = [_libtest_name(t) for t in request.tests if not t.startswith(f"{DOCTEST}::")]
        command = _command(
            _cargo(request.settings, request.executable), request.settings.test_args, names
        )
        done = run_process(
            command,
            request.sandbox,
            env,
            request.settings.timeout_seconds,
            request.log_path,
        )
        if done.timed_out:
            return MutantOutcome(
                MUTANT_KILLED, (), done.exit_code, "mutant timed out (counts as killed)"
            )
        parsed = parse_cargo_log(request.log_path.read_text(encoding="utf-8", errors="replace"))
        failed = tuple(sorted({i for i, o in parsed.tests() if o == "FAILED"}))
        passed, failed_count = parsed.counts()
        if failed or failed_count:
            return MutantOutcome(MUTANT_KILLED, failed, done.exit_code, "")
        if done.exit_code == 0 and passed > 0:
            return MutantOutcome(
                MUTANT_SURVIVED,
                (),
                done.exit_code,
                "every exercising test still passed with the condition negated",
            )
        return MutantOutcome(
            MUTANT_ERROR,
            (),
            done.exit_code,
            f"cargo test exit {done.exit_code}: no test result (does the mutant compile?)",
        )

    def trace_files(self, trace_dir: Path, role: str) -> dict[str, str]:
        return jsonl.list_trace_files(trace_dir, role)

    def collect(
        self, run_dir: Path, record: Mapping[str, Any], role: str
    ) -> tuple[ev.RunData | None, list[str]]:
        return jsonl.collect(run_dir, record, role, tracer_id=TRACER_ID)

    def test_inputs(self, sandbox: Path, traced: ev.RunData) -> dict[str, str]:
        files: set[str] = {n for n in _TEST_INPUT_NAMES if (sandbox / n).is_file()}
        for rel in _walk_rs(sandbox):
            if rel.startswith("tests/") or "/tests/" in rel or rel.startswith("benches/"):
                files.add(rel)
        for meta in traced.meta.values():
            if meta["file"]:
                files.add(Path(meta["file"]).as_posix())
        return {
            rel: ev.sha256_file(sandbox / rel) for rel in sorted(files) if (sandbox / rel).is_file()
        }

    def environment(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]:
        cargo = _cargo(settings, None)
        info: dict[str, Any] = {}
        for key, command in (
            ("cargo", [cargo, "-V"]),
            ("rustc", [str(_rustc_for(cargo)), "-Vv"]),
        ):
            try:
                done = subprocess.run(
                    command,
                    cwd=project_root,
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
                info[key] = done.stdout.strip() if done.returncode == 0 else done.stderr.strip()
            except (OSError, subprocess.SubprocessError):
                info[key] = "could not be run"
        return info


def _rustc_for(cargo: str) -> str:
    """`rustc` next to a configured cargo executable, else the one on PATH."""
    if os.sep in cargo or "/" in cargo:
        sibling = Path(cargo).with_name("rustc")
        if sibling.exists():
            return str(sibling)
    return "rustc"


def _portable(command: Sequence[str]) -> list[str]:
    """The cargo command as stored in the evidence: no absolute local paths."""
    out = list(command)
    if out:
        out[0] = Path(out[0]).name or "cargo"
    return out


TRACER = RustTracer()
