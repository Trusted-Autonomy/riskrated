"""The Go tracer: `go test`, probe calls spliced by text, and a standard-library-only runtime.

What is Go-specific lives here and in `_go_rewrite.py`:

* the rewriter (`_go_rewrite.py`): each decision becomes a call that runs a closure with a probe
  call around each condition; a self-check that removing the probes gives back the original syntax
  tree;
* the runtime (`riskrated/tracing/go_runtime/`, one package with no dependencies, pinned by SHA-256
  below): added to the copy's `go.mod` files (`require` + `replace` to the installed directory) and,
  for a vendored module, to its `vendor/` directory; never to the original tree. It files every
  observation under the test named in `RR_GO_TEST` and writes the observations as JSON lines;
* the launch: every package with tests is built once (`go test -c`), and **each top-level test runs
  in a process of its own** (`<pkg>.test -test.run '^Name$'`), so "the current test" is an
  environment variable, not a guess. Results come from the test binary's exit status and its
  `--- PASS|FAIL|SKIP: Name` line, and are written next to the runtime's files in the shared
  JSON-lines format (`riskrated.tracing.jsonl`).

See docs/how-it-traces.md and docs/languages.md (section "Go").
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from riskrated.decisions import analyzer_go as ag
from riskrated.decisions.ir import Decision
from riskrated.errors import ConfigError
from riskrated.tracing import evidence as ev
from riskrated.tracing import jsonl
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.hookpin import RuntimeArtifact
from riskrated.tracing.langs import _go_rewrite as rw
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

TRACER_ID = "go-test-v1"  # must equal tracerID in go_runtime/rr_trace_rt.go

RUNTIME_DIR = Path(__file__).resolve().parent.parent / "go_runtime"
RUNTIME_FILES = ("go.mod", "rr_trace_rt.go")
# SHA-256 over, for each file in RUNTIME_FILES: name, NUL, bytes, NUL (the runtime computes the same
# value itself, from a constant equal to go.mod and its own embedded source, and writes it into
# every header).
PINNED_RUNTIME_DIGEST = "5b22f05510b35dc0d829b845c6b132a4fa213177779561140ce6988de4a53ef9"
GO_RUNTIME = RuntimeArtifact(RUNTIME_DIR, RUNTIME_FILES, PINNED_RUNTIME_DIGEST)

OUTSIDE_TEST = "<outside-test>"
ALLOWED_OPTIONS = frozenset({"go", "dir", "packages"})
MODULE = rw.IMPORT_PATH  # the runtime's module path
BUILD_FAILED = "instrumented-build-failed"

HOW_TRACED = """\
1. **Instrument a copy.** The target tree is copied to a temporary directory. In that copy, each
   in-scope decision (from the decisions lockfile) becomes one call that runs a closure, and each
   condition inside it a call that returns the condition's value unchanged:
   `rr_trace_rt.E(k, func(rr_f *rr_trace_rt.F) bool { return rr_trace_rt.C(rr_f, 0, a) &&
   rr_trace_rt.C(rr_f, 1, b) })`. The conditions are still evaluated once, in order, with `&&` and
   `||` short-circuiting. The state of an evaluation is the `rr_f` value the closure receives, never
   a goroutine-local or global, so evaluations on different goroutines, nested or recursive ones
   cannot merge. No newline is added. A tiny runtime module (standard library only, pinned by
   SHA-256) is added to the copy's `go.mod` as a `replace`d dependency; the original tree is never
   touched.
2. **Tag every observation with its test.** Each package with tests is built once, and each
   top-level test is run in a process of its own (`-test.run '^Name$'`) with its name in an
   environment variable the runtime reads. Subtests and `t.Parallel()` subtests belong to their
   top-level test.
3. **Read the results from the test binary.** The per-test result is the process's exit status and
   its `--- PASS|FAIL|SKIP: Name` line. The uninstrumented run uses the same commands on a second
   copy.
"""

LIMITS = """\
- **Source-level only, one process per test.** What is traced is the Go source of the instrumented
  copy compiled by the local toolchain (`go vet` is not run on it), with each top-level test in a
  process of its own. A suite whose tests depend on the order or on state left by an earlier test
  fails in the uninstrumented run too (fail closed). Evidence counts are lower bounds: a repeated
  vector is counted at least half as often as it happened, which never changes a verdict.
- **Not traceable (fail closed, with a reason):** a decision in a package-level initialiser, an
  `init` function or `TestMain` (they run before any test is named), a constant (the analyzer does
  not analyze it), a decision with a call to `recover()` inside it (the closure adds a stack
  frame), a `case a, b:` list with an item that is itself compound, and any file that already uses
  the name `rr_trace_rt` or `rr_f`. The run is refused for a module that already requires
  `rr.invalid/rt`, a module with a `go` directive older than 1.16, a vendored module that also
  uses `go.work`, and any of `-toolexec`, `-overlay`, `-modfile`, `-exec` in the build flags.
- **A boolean assigned, then tested.** `ok := a && b` followed directly by `if ok {..}` or
  `return ok` (also `!ok`, parentheses, `var ok = ...`, and `if ok := a && b; ok {..}`) is one
  merged decision. It is traced at the assignment: the conditions' vector and the value assigned
  are what the read sees (for `!ok` the recorded outcome is negated and the stored value is
  unchanged). The tracer proves this from the source alone: a plain declaration of one name directly
  in a function, outside any func literal; the read is the very next statement and the whole
  condition or first returned value; the name occurs exactly twice in the function. Anything else
  stays not traceable with its reason: `ok && c` or a chain of such booleans, a read in an `else
  if`, a branch, a loop, a case guard or a call argument, a statement in between.
- **Early exits.** A `panic` or `runtime.Goexit` (`t.Fatal` in a condition) inside a decision
  discards that evaluation (counted as `interrupted-evaluation`, records nothing).
- **Side effects are guessed from syntax.** A condition is marked tainted when it contains a
  channel receive, a function literal with statements, or a call to one of a list of
  state-changing method names (`Next`, `Scan`, `Pop`, `Push`, `Read*`, `Write*`, `Add*`, `Store*`,
  `Swap*`, `Delete`, `Send`, `Recv`, `Close`, ...). A call to an ordinary function that changes
  state is not detected.
- **Typing.** A condition of a defined boolean type (`type Flag bool`) or an untyped constant
  boolean that the probe's `bool` parameter changes the meaning of breaks the instrumented build;
  that shows up as a failed traced run, never as evidence. Code that depends on its own stack depth
  (`runtime.Caller`) sees the closure's frame.
- **Granularity.** Evidence is per top-level test. A decision evaluated at package initialisation
  or in `TestMain` before the flags are parsed is filed under `<outside-test>` and gives no
  evidence. Goroutines a test starts are attributed to the test that was running, since the process
  runs only that test (a goroutine that outlives it is attributed to it too).
- **Runner.** Only the standard `testing` binary is read. Flags that change its output or the
  selection (`-run`, `-list`, `-count`, `-v`, `-json`, `-bench`, `-fuzz`, `-skip`, `-shuffle`) are
  refused; benchmarks and fuzz targets run only as their seed corpus. Build flags must be written
  `-flag=value`. A test process that ends with status 0 without a PASS line for the test counts as
  skipped, never as passed.
- **Network and environment.** Nothing is downloaded: `GOPROXY=off` and `GOTOOLCHAIN=local` are
  set, and `GOFLAGS`, `GOENV`, `GOROOT`, `GOWORK` are scrubbed (the module and build caches are
  pinned to the ones `go env` reports). Dependencies must already be in the module cache or a
  vendor directory. `CGO_ENABLED` is left as the environment has it.
"""

_SCRUB = frozenset(
    {
        "GOFLAGS",
        "GOENV",
        "GOROOT",
        "GOWORK",
        "GOCACHEPROG",
        "GOTOOLCHAIN",
        "GOPROXY",
        "GOTMPDIR",
        "GOEXPERIMENT",
    }
)
_SCRUB_PREFIXES = ("RR_TRACE_", "RR_GO_")

_BUILD_FORBIDDEN = frozenset({"toolexec", "overlay", "modfile", "exec", "o", "c", "json", "work"})
_TEST_FORBIDDEN = frozenset(
    {
        "run",
        "list",
        "count",
        "v",
        "json",
        "bench",
        "fuzz",
        "skip",
        "shuffle",
        "testlogfile",
        "coverprofile",
        "cpuprofile",
        "memprofile",
        "blockprofile",
        "mutexprofile",
        "trace",
        "outputdir",
        "gocoverdir",
    }
)
_TEST_NAME = re.compile(r"^(Test|Example|Fuzz)([^a-z].*)?$")
_RESULT_LINE = re.compile(r"^--- (PASS|FAIL|SKIP): (\S+) \(")
_SKIP_DIRS = grammar.SKIP_DIRS | {"vendor"}
_GO_DIRECTIVE = re.compile(r"(?m)^go[ \t]+(\d+)\.(\d+)")
_META_NAMES = ("go.mod", "go.sum", "go.work", "go.work.sum")


# ---------------------------------------------------------------- settings and command line


def _options(settings: TraceSettings) -> Mapping[str, Any]:
    return settings.options.get("go", {})


def _go_exe(settings: TraceSettings, executable: str | None) -> str:
    return executable or str(_options(settings).get("go") or "go")


def _flag_name(token: str) -> str:
    name = token.lstrip("-").split("=", 1)[0]
    return name.removeprefix("test.")


def split_args(args: Sequence[str]) -> tuple[list[str], list[str]]:
    """`test_args` as (go build flags, test-binary flags normalised to `-test.X`): split at the
    first `--`. Raises `ConfigError` for anything the tracer cannot honour."""
    items = list(args)
    at = items.index("--") if "--" in items else len(items)
    build, test = items[:at], items[at + 1 :]
    for tok in build:
        if not tok.startswith("-"):
            raise ConfigError(
                f"test_args: {tok!r} is not a flag: write build flags as -flag=value, and name "
                "packages in [tracing.options.go].packages"
            )
        name = _flag_name(tok)
        if name in _BUILD_FORBIDDEN:
            raise ConfigError(
                f"test_args: the go build flag -{name} is not supported by the tracer"
            )
        if name in _TEST_FORBIDDEN:
            raise ConfigError(
                f"test_args: -{name} selects or reformats tests, which the tracer controls; "
                "put test-binary flags after `--`"
            )
    norm: list[str] = []
    for tok in test:
        if not tok.startswith("-"):
            raise ConfigError(f"test_args: {tok!r} after `--` is not a flag (write -flag=value)")
        name = _flag_name(tok)
        if name in _TEST_FORBIDDEN:
            raise ConfigError(
                f"test_args: the test flag -{name} is set by the tracer (one process per test)"
            )
        norm.append("-test." + tok.lstrip("-").removeprefix("test."))
    return build, norm


def _flag_value(flags: Sequence[str], name: str) -> str | None:
    found = None
    for tok in flags:
        if _flag_name(tok) == name:
            found = tok.split("=", 1)[1] if "=" in tok else ""
    return found


# ---------------------------------------------------------------- environment


def _base_env() -> dict[str, str]:
    return {
        k: v for k, v in os.environ.items() if k not in _SCRUB and not k.startswith(_SCRUB_PREFIXES)
    }


def _run_env(go: str, cwd: Path) -> dict[str, str]:
    """The scrubbed environment of every go command: offline, the local toolchain, the caches the
    user's own go would use (asked before the user config file is switched off)."""
    env = _base_env()
    try:
        done = subprocess.run(
            [go, "env", "GOMODCACHE", "GOCACHE", "GOPATH"],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RunnerError(f"cannot run `{go} env`: {exc}") from exc
    values = done.stdout.splitlines()
    if done.returncode != 0 or len(values) < 3:
        raise RunnerError(f"`{go} env` failed: {(done.stderr or done.stdout).strip()}")
    env.update(
        GOMODCACHE=values[0],
        GOCACHE=values[1],
        GOPATH=values[2],
        GOENV="off",
        GOFLAGS="",
        GOPROXY="off",
        GOTOOLCHAIN="local",
    )
    return env


# ---------------------------------------------------------------- the module and its packages


def _module_dir(settings: TraceSettings, sandbox: Path) -> Path:
    """The directory `go` runs in: `[tracing.options.go].dir`, else the sandbox root when it holds
    a go.work or go.mod, else the one go.mod below it."""
    chosen = _options(settings).get("dir")
    if chosen:
        here = (sandbox / str(chosen)).resolve()
        if not here.is_relative_to(sandbox.resolve()):
            raise RunnerError(f"[tracing.options.go].dir {chosen!r} is outside the project")
        if not ((here / "go.mod").is_file() or (here / "go.work").is_file()):
            raise RunnerError(f"[tracing.options.go].dir {chosen!r} has no go.mod or go.work")
        return here
    root = sandbox.resolve()
    if (root / "go.work").is_file() or (root / "go.mod").is_file():
        return root
    mods: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and d != "testdata")
        if "go.mod" in filenames:
            mods.append(Path(dirpath))
            dirnames[:] = []
    if len(mods) == 1:
        return mods[0]
    if not mods:
        raise RunnerError("no go.mod in the project: not a Go module")
    raise RunnerError(
        f"{len(mods)} go.mod files and no go.work at the root: set [tracing.options.go].dir to "
        "the module to test"
    )


@dataclass(slots=True)
class _Pkg:
    import_path: str
    dir: Path
    rel: str  # directory relative to the sandbox, posix; "." for the root
    test_files: list[str]  # relative to the sandbox
    binary: Path | None = None


def _patterns(settings: TraceSettings, go: str, mod_dir: Path, env: Mapping[str, str]) -> list[str]:
    chosen = _options(settings).get("packages")
    if chosen:
        return [str(p) for p in chosen]
    if (mod_dir / "go.work").is_file():
        done = subprocess.run(
            [go, "work", "edit", "-json"],
            cwd=mod_dir,
            env=dict(env),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        try:
            uses = [u["DiskPath"] for u in json.loads(done.stdout).get("Use") or []]
        except (ValueError, KeyError, TypeError) as exc:
            raise RunnerError(f"cannot read go.work: {done.stderr.strip() or exc}") from exc
        return [f"{u.rstrip('/')}/..." for u in uses]
    return ["./..."]


def _decode_stream(text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    decoder = json.JSONDecoder()
    pos = 0
    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break
        obj, pos = decoder.raw_decode(text, pos)
        out.append(obj)
    return out


def _load_packages(
    go: str,
    env: Mapping[str, str],
    mod_dir: Path,
    sandbox: Path,
    flags: Sequence[str],
    patterns: Sequence[str],
) -> list[_Pkg]:
    keep = [t for t in flags if _flag_name(t) in ("tags", "mod")]
    done = subprocess.run(
        [go, "list", "-e", "-json", *keep, *patterns],
        cwd=mod_dir,
        env=dict(env),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if done.returncode != 0 and not done.stdout.strip():
        raise RunnerError(f"`go list` failed: {done.stderr.strip()}")
    root = sandbox.resolve()
    pkgs: list[_Pkg] = []
    for obj in _decode_stream(done.stdout):
        err = obj.get("Error")
        if err:
            raise RunnerError(f"go list: {obj.get('ImportPath', '?')}: {err.get('Err', err)}")
        files = [*(obj.get("TestGoFiles") or []), *(obj.get("XTestGoFiles") or [])]
        if not files or not obj.get("Dir"):
            continue
        here = Path(os.path.realpath(obj["Dir"]))
        try:
            rel = here.relative_to(root).as_posix()
        except ValueError:
            continue  # a package outside the copy
        pkgs.append(
            _Pkg(
                obj["ImportPath"],
                here,
                rel,
                [(Path(rel) / f).as_posix() for f in files],
            )
        )
    return sorted(pkgs, key=lambda p: p.rel)


# ---------------------------------------------------------------- the traced copy's go.mod files


def _owning_module(sandbox: Path, rel: str) -> Path:
    here = (sandbox / rel).parent
    while True:
        if (here / "go.mod").is_file():
            return here
        if here == sandbox or here.parent == here:
            raise RunnerError(f"no go.mod above {rel}")
        here = here.parent


def _patch_module(mod_dir: Path, runtime: Path, build_flags: Sequence[str]) -> None:
    gomod = mod_dir / "go.mod"
    text = gomod.read_text(encoding="utf-8")
    replace = f"replace {MODULE} => {json.dumps(str(runtime), ensure_ascii=False)}\n"
    if replace in text:
        return  # a rerun in the same copy
    if MODULE in text:
        raise RunnerError(f"{gomod.name} already mentions {MODULE}; refusing to add the runtime")
    m = _GO_DIRECTIVE.search(text)
    if m is not None and (int(m.group(1)), int(m.group(2))) < (1, 16):
        raise RunnerError(
            f"{gomod.name} declares go {m.group(1)}.{m.group(2)}: the trace runtime needs go 1.16 "
            "or later"
        )
    modules_txt = mod_dir / "vendor" / "modules.txt"
    flag = _flag_value(build_flags, "mod")
    vendored = flag == "vendor" or (flag is None and modules_txt.is_file())
    if vendored:
        if (mod_dir / "go.work").is_file() or any(
            (p / "go.work").is_file() for p in mod_dir.parents if p != p.parent
        ):
            raise RunnerError("a vendored module inside a go.work workspace is not supported")
        target = mod_dir / "vendor" / MODULE
        target.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(runtime / "rr_trace_rt.go", target / "rr_trace_rt.go")
        listing = modules_txt.read_text(encoding="utf-8") if modules_txt.is_file() else ""
        modules_txt.write_text(
            listing
            + ("" if listing.endswith("\n") or not listing else "\n")
            + f"# {MODULE} v0.0.0 => {runtime}\n## explicit; go 1.16\n{MODULE}\n"
            + f"# {MODULE} => {runtime}\n",
            encoding="utf-8",
        )
    gomod.write_text(
        text
        + ("" if text.endswith("\n") else "\n")
        + f"\nrequire {MODULE} v0.0.0\n\n"
        + replace,
        encoding="utf-8",
    )


def _prepare_traced(request: RunRequest, build_flags: Sequence[str]) -> None:
    if request.manifest_path is None or request.plan_path is None:
        raise RunnerError("a traced run needs the manifest and the plan")
    files = sorted(json.loads(request.manifest_path.read_text(encoding="utf-8"))["files"])
    runtime = request.runtime_dir.resolve()
    owners: dict[Path, None] = {}
    sandbox = request.sandbox.resolve()
    for rel in files:
        owners[_owning_module(sandbox, rel)] = None
    for mod_dir in owners:
        _patch_module(mod_dir, runtime, build_flags)


# ---------------------------------------------------------------- build and run


def _deadline_left(deadline: float) -> int:
    return max(0, math.ceil(deadline - time.monotonic()))


def parse_result(text: str, name: str, exit_code: int) -> str:
    """`passed`, `failed` or `skipped` for the top-level test `name` from its process's output and
    exit status. A process that ends non-zero failed; one that ends zero is passed only when it
    printed `--- PASS: name`."""
    if exit_code != 0:
        return "failed"
    seen: set[str] = set()
    for line in text.splitlines():
        m = _RESULT_LINE.match(line)
        if m is not None and m.group(2) == name:
            seen.add(m.group(1))
    if "FAIL" in seen:
        return "failed"
    if "PASS" in seen:
        return "passed"
    return "skipped"


@dataclass(slots=True)
class _Suite:
    results: list[tuple[str, str]] = field(default_factory=list)  # (test id, outcome)
    exit_code: int = 0
    timed_out: bool = False
    seconds: float = 0.0
    build_failed: list[str] = field(default_factory=list)
    failing: set[str] = field(default_factory=set)
    pkgs: list[_Pkg] = field(default_factory=list)


def _seal(path: Path, exit_code: int) -> None:
    """Append the `end` line to a runtime file whose process exited by itself. A file that does not
    end in a newline or holds an unparsable line is left as it is: the reader reports it."""
    raw = path.read_bytes()
    if not raw.endswith(b"\n"):
        return
    try:
        for line in raw.splitlines():
            json.loads(line)
    except ValueError:
        return
    end = {
        "t": "end",
        "exit_status": exit_code,
        "lines": raw.count(b"\n"),
        "digest": hashlib.sha256(raw).hexdigest(),
    }
    with path.open("ab") as fh:
        fh.write(json.dumps(end, sort_keys=True).encode() + b"\n")


def _run_suite(
    *,
    go: str,
    env: Mapping[str, str],
    mod_dir: Path,
    sandbox: Path,
    build_flags: Sequence[str],
    test_flags: Sequence[str],
    patterns: Sequence[str],
    ids: Sequence[str] | None,
    timeout: int,
    work: Path,
    log: Path,
    trace_dir: Path | None = None,
    role: str = "",
) -> _Suite:
    """Build the packages that hold the tests, then run each top-level test in its own process.
    `ids` limits the run to those test ids (`<package dir>::<Name>`); otherwise every test runs.
    With `trace_dir`, each runtime file a process leaves is sealed."""
    suite = _Suite()
    started = time.monotonic()
    deadline = started + timeout
    pkgs = _load_packages(go, env, mod_dir, sandbox, build_flags, patterns)
    suite.pkgs = pkgs
    wanted: dict[str, set[str]] | None = None
    if ids is not None:
        wanted = {}
        for tid in ids:
            rel, _, name = tid.rpartition("::")
            wanted.setdefault(rel, set()).add(name)
    work.mkdir(parents=True, exist_ok=True)
    sealed: set[str] = set()
    codes: list[int] = []
    tmp = work / "out.txt"
    with log.open("ab") as out:

        def note(text: str) -> None:
            out.write(text.encode("utf-8", errors="replace"))

        for n, pkg in enumerate(pkgs):
            if wanted is not None and pkg.rel not in wanted:
                continue
            binary = work / f"{n}.test"
            left = _deadline_left(deadline)
            if left == 0:
                suite.timed_out = True
                break
            note(f"=== build {pkg.rel}\n")
            built = run_process(
                [go, "test", "-c", "-vet=off", "-o", str(binary), *build_flags, "."],
                pkg.dir,
                dict(env),
                left,
                tmp,
            )
            note(tmp.read_text(encoding="utf-8", errors="replace"))
            if built.timed_out:
                suite.timed_out = True
                break
            if built.exit_code != 0 or not binary.is_file():
                suite.build_failed.append(pkg.rel)
                continue
            names = (
                sorted(wanted[pkg.rel])
                if wanted is not None
                else _list_tests(binary, pkg.dir, env, tmp)
            )
            for name in names:
                left = _deadline_left(deadline)
                if left == 0:
                    suite.timed_out = True
                    break
                tid = f"{pkg.rel}::{name}"
                run_env = dict(env)
                run_env["RR_GO_TEST"] = tid
                done = run_process(
                    [
                        str(binary),
                        f"-test.run=^{name}$",
                        "-test.count=1",
                        "-test.v=true",
                        "-test.paniconexit0",
                        *_default_timeout(test_flags),
                        *test_flags,
                    ],
                    pkg.dir,
                    run_env,
                    left,
                    tmp,
                )
                text = tmp.read_text(encoding="utf-8", errors="replace")
                note(f"=== run {tid}\n{text}")
                if done.timed_out:
                    suite.timed_out = True
                    break
                codes.append(done.exit_code)
                outcome = parse_result(text, name, done.exit_code)
                suite.results.append((tid, outcome))
                if outcome == "failed":
                    suite.failing.add(tid)
                if trace_dir is not None:
                    for path in sorted(trace_dir.glob(f"process-{role}-go-*{jsonl.SUFFIX}")):
                        if path.name not in sealed:
                            sealed.add(path.name)
                            if done.exit_code >= 0:
                                _seal(path, done.exit_code)
            if suite.timed_out:
                break
    suite.seconds = round(time.monotonic() - started, 3)
    if suite.timed_out:
        suite.exit_code = -9
    else:
        suite.exit_code = max([*codes, 1 if suite.build_failed else 0], default=0)
    return suite


def _default_timeout(test_flags: Sequence[str]) -> list[str]:
    if any(t.startswith("-test.timeout") for t in test_flags):
        return []
    return ["-test.timeout=10m0s"]  # what `go test` passes by default


def _list_tests(binary: Path, cwd: Path, env: Mapping[str, str], tmp: Path) -> list[str]:
    plain = {k: v for k, v in env.items() if not k.startswith(_SCRUB_PREFIXES)}
    done = subprocess.run(
        [str(binary), "-test.list=.*"],
        cwd=cwd,
        env=plain,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if done.returncode != 0:
        raise RunnerError(f"cannot list the tests of {cwd.name}: {done.stderr.strip()[:300]}")
    return [ln for ln in done.stdout.splitlines() if _TEST_NAME.match(ln)]


# ---------------------------------------------------------------- tags and test files


def _scan_tags(sandbox: Path, pkgs: Sequence[_Pkg]) -> dict[str, list[tuple[str, list[str]]]]:
    """test id -> [(file, requirement ids)] from the `// vv: req:...` comment lines directly above
    each top-level Test/Example/Fuzz function. A name defined twice stays ambiguous."""
    parser = ag._parser()
    found: dict[str, list[tuple[str, list[str]]]] = {}
    for pkg in pkgs:
        for rel in pkg.test_files:
            try:
                data = (sandbox / rel).read_bytes()
            except OSError:
                continue
            root = parser.parse(data).root_node
            pending: list[Any] = []
            for node in root.children:
                if node.type == "comment":
                    if pending and node.start_point[0] != pending[-1].end_point[0] + 1:
                        pending = []
                    pending.append(node)
                    continue
                if node.type == "function_declaration":
                    nm = node.child_by_field_name("name")
                    name = data[nm.start_byte : nm.end_byte].decode() if nm is not None else ""
                    adjacent = bool(pending) and node.start_point[0] == pending[-1].end_point[0] + 1
                    if _TEST_NAME.match(name):
                        reqs: list[str] = []
                        for c in pending if adjacent else []:
                            text = data[c.start_byte : c.end_byte].decode("utf-8", "replace")
                            if text.startswith(grammar.MARKER_SLASH):
                                refs, _ = grammar.parse_items(
                                    text[len(grammar.MARKER_SLASH) :],
                                    rel,
                                    c.start_point[0] + 1,
                                    c.start_point[1] + 1 + len(grammar.MARKER_SLASH),
                                )
                                reqs.extend(r.name for r in refs if r.kind == grammar.KIND_REQ)
                        found.setdefault(f"{pkg.rel}::{name}", []).append((rel, sorted(set(reqs))))
                pending = []
    return found


def _meta_for(test_id: str, tags: Mapping[str, list[tuple[str, list[str]]]]) -> dict[str, Any]:
    fits = tags.get(test_id, [])
    file, reqs = fits[0] if len(fits) == 1 else ("", [])
    return {
        "file": file,
        "req": reqs,
        "mcdc": [],
        "scaffold_marker": False,
        "scaffold_sentinel": False,
    }


# ---------------------------------------------------------------- writing the results file


def _write_results(
    request: RunRequest,
    runtime_version: str,
    suite: _Suite,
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
            "worker": "gotest",
            "pid": os.getpid(),
        }
    ]
    tags = _scan_tags(request.sandbox, suite.pkgs)
    seen: set[str] = set()
    for test_id, _outcome in suite.results:
        if test_id not in seen:
            seen.add(test_id)
            lines.append({"t": "test", "test": test_id, **_meta_for(test_id, tags)})
    for test_id, outcome in suite.results:
        lines.append(
            {
                "t": "result",
                "test": test_id,
                "phases": {"setup": "passed", "call": outcome, "teardown": "passed"},
                "xfail": False,
            }
        )
    if suite.build_failed:
        lines.append({"t": "anomaly", "name": BUILD_FAILED, "count": len(suite.build_failed)})
    manifest: dict[str, str] = {}
    if request.manifest_path is not None:
        manifest = json.loads(request.manifest_path.read_text(encoding="utf-8"))["files"]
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
        "exit_status": suite.exit_code,
        "lines": len(lines),
        "digest": ev.sha256_bytes(body),
    }
    name = f"process-{request.role}-gotest-{os.getpid()}{jsonl.SUFFIX}"
    (request.trace_dir / name).write_bytes(body + (json.dumps(end, sort_keys=True) + "\n").encode())


# ---------------------------------------------------------------- the tracer


class GoTracer(TracerBase):
    language = "go"
    tracer_id = TRACER_ID
    runtime = GO_RUNTIME
    runner_label = "go test"
    copy_exclude = ()
    how_traced = HOW_TRACED
    limits = LIMITS

    def validate_settings(self, settings: TraceSettings) -> None:
        options = _options(settings)
        unknown = sorted(set(options) - ALLOWED_OPTIONS)
        if unknown:
            raise ConfigError(
                f"[tracing.options.go]: unknown option(s) {', '.join(unknown)} "
                f"(known: {', '.join(sorted(ALLOWED_OPTIONS))})"
            )
        for key in ("go", "dir"):
            if not isinstance(options.get(key, ""), str):
                raise ConfigError(f"[tracing.options.go].{key} must be a string")
        pk = options.get("packages", [])
        if not isinstance(pk, list) or not all(isinstance(p, str) and p for p in pk):
            raise ConfigError("[tracing.options.go].packages must be a list of package patterns")
        split_args(settings.test_args)
        go = _go_exe(settings, None)
        if shutil.which(go) is None and not Path(go).is_file():
            raise ConfigError(f"the go executable {go!r} was not found on PATH")

    def rewrite(
        self, source: str, decisions: Sequence[Decision], k_of: Mapping[str, int]
    ) -> RewriteResult:
        return rw.rewrite_source(source, decisions, k_of)

    def mutate(self, source: str, decision: Decision, condition: str) -> str:
        return rw.mutate_source(source, decision, condition)

    def run_tests(self, request: RunRequest) -> RunOutcome:
        settings = request.settings
        build_flags, test_flags = split_args(settings.test_args)
        go = _go_exe(settings, request.executable)
        mod_dir = _module_dir(settings, request.sandbox)
        env = _run_env(go, mod_dir)
        patterns = _patterns(settings, go, mod_dir, env)
        if request.mode == MODE_TRACE:
            _prepare_traced(request, build_flags)
            env.update(trace_env(request))
        ids = list(request.args) if request.role.startswith("rerun") else None
        (request.run_dir / ev.LOGS_DIR).mkdir(exist_ok=True)
        log = request.run_dir / ev.LOGS_DIR / f"{request.role}.log"
        log.write_bytes(b"")
        work = Path(tempfile.mkdtemp(prefix="rr-go-"))
        try:
            suite = _run_suite(
                go=go,
                env=env,
                mod_dir=mod_dir,
                sandbox=request.sandbox,
                build_flags=build_flags,
                test_flags=test_flags,
                patterns=patterns,
                ids=ids,
                timeout=settings.timeout_seconds,
                work=work,
                log=log,
                trace_dir=request.trace_dir if request.mode == MODE_TRACE else None,
                role=request.role,
            )
        finally:
            shutil.rmtree(work, ignore_errors=True)
        _write_results(request, self.runtime.digest(request.runtime_dir), suite)
        return RunOutcome(
            suite.exit_code,
            suite.seconds,
            _portable(go, build_flags, test_flags),
            suite.timed_out,
        )

    def run_mutant(self, request: MutantRequest) -> MutantOutcome:
        settings = request.settings
        build_flags, test_flags = split_args(settings.test_args)
        go = _go_exe(settings, request.executable)
        mod_dir = _module_dir(settings, request.sandbox)
        env = _run_env(go, mod_dir)
        patterns = _patterns(settings, go, mod_dir, env)
        request.scratch.mkdir(parents=True, exist_ok=True)
        work = request.scratch / "go-work"
        try:
            suite = _run_suite(
                go=go,
                env=env,
                mod_dir=mod_dir,
                sandbox=request.sandbox,
                build_flags=build_flags,
                test_flags=test_flags,
                patterns=patterns,
                ids=list(request.tests),
                timeout=settings.timeout_seconds,
                work=work,
                log=request.log_path,
            )
        finally:
            shutil.rmtree(work, ignore_errors=True)
        if suite.timed_out:
            return MutantOutcome(MUTANT_KILLED, (), -9, "mutant timed out (counts as killed)")
        if suite.failing:
            return MutantOutcome(MUTANT_KILLED, tuple(sorted(suite.failing)), suite.exit_code, "")
        if suite.build_failed:
            return MutantOutcome(
                MUTANT_ERROR, (), suite.exit_code, "the mutant does not compile (see the log)"
            )
        asked = set(request.tests)
        passed = {t for t, o in suite.results if o == "passed"}
        if asked and asked <= passed:
            return MutantOutcome(
                MUTANT_SURVIVED,
                (),
                0,
                "every exercising test still passed with the condition negated",
            )
        return MutantOutcome(
            MUTANT_ERROR,
            (),
            suite.exit_code,
            "some exercising test did not run to a PASS in the mutant run "
            f"({', '.join(sorted(asked - passed))})",
        )

    def trace_files(self, trace_dir: Path, role: str) -> dict[str, str]:
        return jsonl.list_trace_files(trace_dir, role)

    def collect(
        self, run_dir: Path, record: Mapping[str, Any], role: str
    ) -> tuple[ev.RunData | None, list[str]]:
        return jsonl.collect(run_dir, record, role, tracer_id=TRACER_ID)

    def test_inputs(self, sandbox: Path, traced: ev.RunData) -> dict[str, str]:
        files: set[str] = set()
        for dirpath, dirnames, filenames in os.walk(sandbox):
            here = Path(dirpath)
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            in_testdata = "testdata" in here.relative_to(sandbox).parts
            for name in filenames:
                if name in _META_NAMES or name.endswith("_test.go") or in_testdata:
                    files.add((here / name).relative_to(sandbox).as_posix())
        for meta in traced.meta.values():
            if meta["file"]:
                files.add(Path(meta["file"]).as_posix())
        return {
            rel: ev.sha256_file(sandbox / rel) for rel in sorted(files) if (sandbox / rel).is_file()
        }

    def environment(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]:
        go = _go_exe(settings, None)
        info: dict[str, Any] = {}
        for key, command in (("go", [go, "version"]),):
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

    def isolation_findings(self, traced: ev.RunData, settings: TraceSettings) -> list[str]:
        if traced.anomalies.get(BUILD_FAILED):
            return [
                "the instrumented copy did not compile (see logs/traced.log): "
                "a probe may not fit the code (a defined bool type, an untyped constant)"
            ]
        return []

    def portable_settings(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]:
        out = settings.to_json()
        options = out.get("options", {}).get("go")
        if isinstance(options, dict):
            for key in ("go", "dir"):
                value = options.get(key)
                if isinstance(value, str) and Path(value).is_absolute():
                    try:
                        options[key] = Path(value).relative_to(project_root).as_posix()
                    except ValueError:
                        options[key] = Path(value).name
        return out


def _portable(go: str, build_flags: Sequence[str], test_flags: Sequence[str]) -> list[str]:
    """The commands as stored in the evidence: no absolute local paths."""
    return [
        Path(go).name or "go",
        "test",
        "-c",
        "-vet=off",
        *build_flags,
        "&&",
        "<package>.test",
        "-test.run=^<Test>$",
        "-test.count=1",
        "-test.v=true",
        *test_flags,
    ]


TRACER = GoTracer()
