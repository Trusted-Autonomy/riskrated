"""The per-language tracer seam (provisional v1). See docs/tracing-a-new-language.md.

MC/DC tracing is a capability of one language. Everything that is specific to a language lives
behind `TracerSupport`; everything the gate guarantees is shared and sits in front of it:

shared (never edited to add a language)         per language (one module in `tracing/langs/`)
---------------------------------------------   --------------------------------------------------
resolve decisions from the lock, re-derive them  (a) `rewrite`: splice probes into a source file and
copy the project twice (sandbox)                     prove the rewrite preserved the program
write plan.json, run record, bindings            (b) `runtime`: the pinned runtime artifact
two-run protocol, flake reruns                   (c) `run_tests`: launch the test runner in the
replay of every observation against the              copied tree and tag "the current test"
  expression (gap.py), independence pairs        (d) `collect`: read the evidence the runtime wrote
  per condition, required vectors                    back into `evidence.RunData`
qualification rules (passed twice, not a         (e) `compare_runs`: uninstrumented vs instrumented
  scaffold, requirement tag, flake-stable)           identical pass/fail
mutation verdicts, report, JSON evidence         (f) `RewriteResult.untraceable`: which decisions
                                                     cannot be traced, with reasons

A language with no registered tracer reports "no tracer for X: ... this is not a pass" for every one
of its decisions; it never crashes the run and never passes.

`TracerBase` holds the defaults a tracer normally keeps; `TracerSupport` is the complete contract
(the registry checks it with `isinstance`).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from riskrated.decisions.ir import Decision
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.evidence import RunData
from riskrated.tracing.hookpin import RuntimeArtifact
from riskrated.tracing.plan import RewriteResult

MODE_PLAIN = "plain"  # uninstrumented run: record results only, no probe runtime
MODE_TRACE = "trace"  # instrumented run: probe runtime installed

MUTANT_KILLED = "killed"
MUTANT_SURVIVED = "survived"
MUTANT_ERROR = "error"


@dataclass(frozen=True, slots=True)
class RunRequest:
    """One run of the target's test suite in a sandbox copy (`TracerSupport.run_tests`)."""

    settings: TraceSettings
    project_root: Path  # the original tree (never written to)
    sandbox: Path  # the copy the tests run in (plain copy or instrumented copy)
    run_dir: Path  # evidence directory of this run (logs, junit-style artifacts go here)
    runtime_dir: Path  # run_dir/hook: the installed, digest-checked runtime artifact
    trace_dir: Path  # run_dir/traces: where the runtime must write its evidence files
    run_id: str
    role: str  # "plain" | "traced" | "rerun-<n>": appears in every evidence file name
    mode: str  # MODE_PLAIN | MODE_TRACE
    plan_hash: str  # canonical digest of plan.json (MODE_TRACE)
    plan_path: Path | None  # plan.json (MODE_TRACE only)
    manifest_path: Path | None  # instrumented/manifest.json (MODE_TRACE only)
    args: tuple[str, ...]  # settings.test_args for a full run, or the exact test ids of a rerun
    executable: str | None = None  # overrides the test runtime's executable (python: interpreter)


@dataclass(frozen=True, slots=True)
class RunOutcome:
    """How a run ended. `command` is what is stored in the run record: no absolute local paths."""

    exit_code: int
    seconds: float
    command: list[str]
    timed_out: bool


@dataclass(frozen=True, slots=True)
class MutantRequest:
    """Run the named tests in a sandbox whose source holds one mutant (`run_mutant`)."""

    settings: TraceSettings
    project_root: Path
    sandbox: Path
    runtime_dir: Path
    scratch: Path  # throwaway directory for the log and any evidence the runtime writes
    run_id: str
    role: str  # "mutant-<condition id>"
    tests: tuple[str, ...]  # runner arguments selecting the tests that exercised the decision
    log_path: Path
    executable: str | None = None


@dataclass(frozen=True, slots=True)
class MutantOutcome:
    status: str  # MUTANT_KILLED | MUTANT_SURVIVED | MUTANT_ERROR
    killed_by: tuple[str, ...]
    exit_code: int | None
    note: str


def trace_env(request: RunRequest) -> dict[str, str]:
    """The `RR_TRACE_*` variables every tracer's runtime reads (the neutral half of the launch
    contract; the language adds its own search-path variables on top)."""
    env = {
        "RR_TRACE_MODE": request.mode,
        "RR_TRACE_DIR": str(request.trace_dir),
        "RR_TRACE_RUN_ID": request.run_id,
        "RR_TRACE_ROLE": request.role,
        "RR_TRACE_SANDBOX": str(request.sandbox),
    }
    if request.mode == MODE_TRACE:
        env["RR_TRACE_PLAN_HASH"] = request.plan_hash
        if request.plan_path is not None:
            env["RR_TRACE_PLAN"] = str(request.plan_path)
        if request.manifest_path is not None:
            env["RR_TRACE_MANIFEST"] = str(request.manifest_path)
    return env


LOG_HINT = "the plain run's output is in logs/plain.log"
GIT_HINT = (
    "if the failing tests read git state (a build script that runs `git rev-parse`, a test that "
    "runs `git`), they cannot in the sandbox copy, which has no `.git`: set `[tracing] copy_git = "
    f"true`; {LOG_HINT}"
)
SHOWN_FAILED = 10


def _failed_names(run: RunData) -> str:
    """` (failing tests: a, b and N more)` for the tests of `run` that did not pass, else ''."""
    names = sorted(n for n, r in run.results.items() if not r.passed)
    if not names:
        return ""
    shown = ", ".join(names[:SHOWN_FAILED])
    more = f" and {len(names) - SHOWN_FAILED} more" if len(names) > SHOWN_FAILED else ""
    return f"; failing tests: {shown}{more}"


def compare_outcomes(
    plain: RunData, traced: RunData, *, runner_label: str, copy_git: bool = False
) -> list[str]:
    """The shared identical-pass/fail check (LIB-34): the suite passes uninstrumented, the
    instrumented run ends with the same exit status, and every test has the same outcome in every
    phase in both runs. `runner_label` names the test runner in messages (``pytest``). When the
    plain run fails, the message names the failing tests and, unless `copy_git` is already on, says
    that `[tracing] copy_git = true` is the fix for tests that read git state."""
    findings: list[str] = []
    if max(plain.exit_statuses, default=1) != 0:
        findings.append(
            "the suite does not pass uninstrumented "
            f"({runner_label} exit status {max(plain.exit_statuses, default='none')})"
            f"{_failed_names(plain)}; " + (LOG_HINT if copy_git else GIT_HINT)
        )
    if max(traced.exit_statuses, default=1) != max(plain.exit_statuses, default=1):
        findings.append(
            f"traced and uninstrumented runs ended with different {runner_label} exit statuses "
            f"(traced {max(traced.exit_statuses, default='none')}, "
            f"plain {max(plain.exit_statuses, default='none')})"
        )
    for nodeid in sorted(set(plain.results) | set(traced.results)):
        a = plain.results.get(nodeid)
        b = traced.results.get(nodeid)
        if a is None:
            findings.append(f"test only ran in the traced run: {nodeid}")
        elif b is None:
            findings.append(
                f"test has no result in the traced run (worker crash, deselection or lost trace): "
                f"{nodeid}"
            )
        elif a.phases != b.phases or a.xfail != b.xfail or a.conflict or b.conflict:
            findings.append(
                f"outcome differs between runs for {nodeid}: uninstrumented {a.summary}, "
                f"traced {b.summary}"
            )
    return findings


@runtime_checkable
class TracerSupport(Protocol):
    """Everything the shared runner, mutation check and gate need from one language's tracer."""

    language: str  # the `LanguageSupport.language` this tracer serves; unique in the registry
    tracer_id: str  # versioned id stored in the run record of non-Python runs ("rust-llvm-v1")
    runtime: RuntimeArtifact  # (b) files copied to <run>/hook and pinned by SHA-256
    runner_label: str  # name of the test runner in messages ("pytest", "cargo test")
    copy_exclude: tuple[str, ...]  # extra directory names the sandbox copy must skip
    how_traced: str  # report text: how this language is instrumented and tagged (markdown)
    limits: str  # report text: this language's limits of the evidence (markdown bullets)

    def validate_settings(self, settings: TraceSettings) -> None:
        """Raise `ConfigError` for settings (including `settings.options[language]`) this tracer
        cannot use. Called once before anything is copied or run."""
        ...

    def rewrite(
        self, source: str, decisions: Sequence[Decision], k_of: Mapping[str, int]
    ) -> RewriteResult:
        """(a)+(f) Splice probes around every condition of `decisions` (all from this one file) and
        around each whole decision. Return the new source and one `DecisionPlan` per instrumented
        decision; a decision that cannot be traced faithfully goes into
        `RewriteResult.untraceable` with a reason and stays unmodified. Raise `Untraceable` for a
        whole file that cannot be rewritten safely. The tracer must itself check that the rewrite
        preserved the program (re-parse and compare with probes removed) and fail closed."""
        ...

    def mutate(self, source: str, decision: Decision, condition: str) -> str:
        """Mutation check: `source` with every occurrence of `condition` of `decision` negated and
        no probes. Raise `Untraceable` when no faithful mutant can be built."""
        ...

    def run_tests(self, request: RunRequest) -> RunOutcome:
        """(c) Launch the test runner in `request.sandbox` in a scrubbed environment under
        `request.settings.timeout_seconds`, with the runtime from `request.runtime_dir` active in
        MODE_TRACE and `trace_env(request)` set. The runtime must tag every observation with the
        current test and write its evidence files into `request.trace_dir`."""
        ...

    def run_mutant(self, request: MutantRequest) -> MutantOutcome:
        """Run `request.tests` against the mutated sandbox and say whether a test failed."""
        ...

    def rerun_args(self, traced: RunData, tests: Sequence[str]) -> tuple[str, ...]:
        """The runner arguments that select exactly `tests` (labels as the runtime names them)
        when the runner starts in the sandbox root. Identity unless the runner names tests
        relative to a directory other than the sandbox root (pytest's rootdir)."""
        ...

    def rerun_executed(self, exit_code: int) -> bool:
        """False when a runner exit code means the runner could not run the selected tests at all
        (usage error, nothing collected), as opposed to tests that ran and failed. A flake rerun
        with such an exit code is reported as `rerun-not-run`, never as flaky."""
        ...

    def trace_files(self, trace_dir: Path, role: str) -> dict[str, str]:
        """File name -> SHA-256 of every evidence file the runtime wrote for `role`. The run
        record lists them; a file that is not listed or does not match its hash is rejected."""
        ...

    def collect(
        self, run_dir: Path, record: Mapping[str, Any], role: str
    ) -> tuple[RunData | None, list[str]]:
        """(d) Read and verify every evidence file of `role` into the language-neutral `RunData`.
        Return (data, problems); `data` is None when the role is absent from the record. Any
        problem makes the run untrustworthy for the gate."""
        ...

    def test_inputs(self, sandbox: Path, traced: RunData) -> dict[str, str]:
        """Relative path -> SHA-256 of the test files and test configuration the run used
        (bound in the run record; a change makes the evidence stale)."""
        ...

    def environment(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]:
        """Facts about the toolchain that ran the tests (versions, platform), for the record."""
        ...

    def portable_settings(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]:
        """`settings.to_json()` with machine-specific absolute paths made portable."""
        ...

    def compare_runs(self, plain: RunData, traced: RunData, *, copy_git: bool = False) -> list[str]:
        """(e) Findings when the uninstrumented and instrumented runs differ (empty = identical).
        Normally `compare_outcomes(plain, traced, runner_label=self.runner_label,
        copy_git=copy_git)`; `copy_git` is the run's `[tracing] copy_git`."""
        ...

    def isolation_findings(self, traced: RunData, settings: TraceSettings) -> list[str]:
        """Findings about the instrumented run's isolation that only this language has (Python:
        an unexpected sitecustomize). Empty for most languages."""
        ...


class TracerBase:
    """Defaults for the parts of `TracerSupport` most tracers do not change. Subclass it, set the
    class attributes, and implement `rewrite`, `mutate`, `run_tests`, `run_mutant`, `trace_files`,
    `collect`, `test_inputs` and `environment`."""

    language: str
    tracer_id: str
    runtime: RuntimeArtifact
    runner_label: str = "test runner"
    copy_exclude: tuple[str, ...] = ()
    how_traced: str = ""
    limits: str = ""

    def validate_settings(self, settings: TraceSettings) -> None:
        return None

    def portable_settings(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]:
        return settings.to_json()

    def compare_runs(self, plain: RunData, traced: RunData, *, copy_git: bool = False) -> list[str]:
        return compare_outcomes(plain, traced, runner_label=self.runner_label, copy_git=copy_git)

    def isolation_findings(self, traced: RunData, settings: TraceSettings) -> list[str]:
        return []

    def rewrite(
        self, source: str, decisions: Sequence[Decision], k_of: Mapping[str, int]
    ) -> RewriteResult:
        raise NotImplementedError

    def mutate(self, source: str, decision: Decision, condition: str) -> str:
        raise NotImplementedError

    def run_tests(self, request: RunRequest) -> RunOutcome:
        raise NotImplementedError

    def run_mutant(self, request: MutantRequest) -> MutantOutcome:
        raise NotImplementedError

    def rerun_args(self, traced: RunData, tests: Sequence[str]) -> tuple[str, ...]:
        return tuple(tests)

    def rerun_executed(self, exit_code: int) -> bool:
        return True

    def trace_files(self, trace_dir: Path, role: str) -> dict[str, str]:
        raise NotImplementedError

    def collect(
        self, run_dir: Path, record: Mapping[str, Any], role: str
    ) -> tuple[RunData | None, list[str]]:
        raise NotImplementedError

    def test_inputs(self, sandbox: Path, traced: RunData) -> dict[str, str]:
        raise NotImplementedError

    def environment(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]:
        raise NotImplementedError
