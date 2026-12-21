"""The Python tracer: pytest, probe calls spliced with `ast` positions, a stdlib-only runtime.

Everything Python-specific that used to sit in the runner lives here: the rewriter
(`riskrated.tracing.rewriter`), the runtime and pytest plugin (`hook/`, pinned in `hookpin`), the
pytest launch (a scrubbed environment, ``-p riskrated_trace_plugin``), reading the plugin's
``process-*.json`` files back into `RunData`, and the sitecustomize isolation check. See
docs/how-it-traces.md.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from riskrated.decisions.ir import Decision
from riskrated.tracing import evidence as ev
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.hookpin import PLUGIN_MODULE, PYTHON_RUNTIME
from riskrated.tracing.plan import RewriteResult
from riskrated.tracing.proc import run_process
from riskrated.tracing.rewriter import Mutation, rewrite_source
from riskrated.tracing.seam import (
    MODE_PLAIN,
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

_SCRUBBED_ENV = (
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONINSPECT",
    "PYTHONUSERBASE",
    "PYTHONBREAKPOINT",
    "PYTEST_ADDOPTS",
    "PYTEST_PLUGINS",
)
_ENV_SCRIPT = (
    "import json, platform, sys\n"
    "from importlib import metadata\n"
    "pk = sorted({d.metadata['Name'] + '==' + d.version for d in metadata.distributions()"
    " if d.metadata['Name']})\n"
    "print(json.dumps({'version': sys.version, 'implementation': platform.python_implementation(),"
    " 'platform': platform.platform(), 'packages': pk}))\n"
)
_TEST_INPUT_NAMES = ("pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini", "conftest.py")
_FAILED_LINE = re.compile(r"^FAILED (\S+)", re.MULTILINE)

HOW_TRACED = """\
1. **Instrument a copy.** The target tree is copied to a temporary directory. In that copy, each
   in-scope decision (from the decisions lockfile) gets a probe wrapped around each condition and
   around the whole decision. The probes record the value each condition actually evaluated to and
   return it unchanged. Line numbers do not move; the rewritten decision is checked to be the
   original syntax tree plus probe calls only.
2. **Tag every observation with its test.** The pytest plugin sets the "current test" at the start
   of each test's call phase. Each time a decision is evaluated, the probes log one observation:
   which conditions were evaluated (in order, honouring short-circuit), their values, and the
   outcome, filed under that test.
"""

LIMITS = """\
- **Source-level only.** What is traced is the Python source of the instrumented copy, not the
  bytes that ship. Compilation, optimisation and anything outside the instrumented modules are not
  covered.
- **Chained comparisons** (`a < b < c`, any length and operators) are traced, one condition per
  link, through a walrus temporary that keeps single evaluation, order and short-circuit. Where a
  walrus is illegal or changes scope (a comprehension's iterable, a class body, lambda defaults,
  annotations, f-strings) the decision is reported as not traceable, with that reason.
- **A boolean assigned, then tested** (`ok = a and b` ... `if ok:`, also `if not ok:`, `assert ok`,
  `return ok`, `return 1 if ok else 2`) is traced at the assignment, only when the tracer proves
  from the source that the read is the very next thing that runs: `ok` occurs exactly twice in the
  function (never rebound, deleted, global, captured, a parameter or a loop variable), the read is
  the whole test, directly in the next statement of the same block, and nothing that can raise or
  leave sits between (anything but `pass`, a bare constant or a constant stored to a name). `ok and
  c`, a chain of such assignments, a `while` test, `elif`, a read inside a branch or loop body, a
  comprehension filter or a `match` guard are not traceable, each with its own reason.
- **Multi-`if` comprehension filters** are not traceable in this wave; such decisions are
  reported as not traceable and fail closed.
- **Custom truthiness.** In a value context (a boolean expression that is not directly a branch
  test) the probes can only read the truth value of plain built-in types without risking a change in
  behavior; other types are reported as tainted and not used as evidence.
- **Concurrency, async, subprocess.** Threads are attributed to the test running at the time,
  background tasks that outlive a test can be mis-attributed, and code run in a child process or
  by a different interpreter is not traced (such tests fail the result-comparison check).
"""


def resolve_python(settings: TraceSettings, project_root: Path) -> str:
    if not settings.python:
        return sys.executable
    candidate = Path(settings.python)
    if candidate.is_absolute():
        return str(candidate)
    if "/" in settings.python:
        return str((project_root / candidate).resolve())
    return settings.python


def _base_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _SCRUBBED_ENV}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    return env


def _pytest_env(request: RunRequest) -> dict[str, str]:
    env = _base_env()
    entries = [
        str(request.runtime_dir),
        *(str((request.sandbox / p).resolve()) for p in request.settings.pythonpath),
    ]
    env["PYTHONPATH"] = os.pathsep.join(entries)
    env.update(trace_env(request))
    return env


def _portable_command(command: Sequence[str], python: str) -> list[str]:
    """The pytest command as stored in the evidence: no absolute local paths."""
    out: list[str] = []
    for i, token in enumerate(command):
        if i == 0:
            out.append(Path(python).name or "python")
        elif token.startswith("--junitxml="):
            out.append("--junitxml=<run>/" + Path(token.split("=", 1)[1]).name)
        else:
            out.append(token)
    return out


def isolation_message(name: str, path: str) -> str:
    """Why a loaded `sitecustomize`/`usercustomize` fails the run, and the two ways out."""
    shown = path or "(unknown file)"
    allow = json.dumps(path) if path else '"<path of the file>"'
    return (
        f"isolation: {name} was loaded from {shown} in the traced interpreter. It runs before "
        "the tests and can change what they do, so the evidence would not prove the code under "
        "test behaved as traced. Either use an interpreter that loads none (python.org, uv, "
        "pyenv or the python Docker image; a Debian or Ubuntu venv still loads the system "
        "one), set with `[tracing] python = \"PATH\"` or `--python PATH`; or read "
        f"{shown} and, if you accept it, add to riskrated.toml:\n"
        f"    [tracing]\n    allowed_sitecustomize = [{allow}]"
    )


class PythonTracer(TracerBase):
    language = "python"
    tracer_id = "python-pytest-v1"
    runtime = PYTHON_RUNTIME
    runner_label = "pytest"
    how_traced = HOW_TRACED
    limits = LIMITS

    def rewrite(
        self, source: str, decisions: Sequence[Decision], k_of: Mapping[str, int]
    ) -> RewriteResult:
        return rewrite_source(source, decisions, k_of)

    def mutate(self, source: str, decision: Decision, condition: str) -> str:
        return rewrite_source(
            source, [decision], {}, mutation=Mutation(decision.id, condition)
        ).source

    def run_tests(self, request: RunRequest) -> RunOutcome:
        python = request.executable or resolve_python(request.settings, request.project_root)
        command = [
            python,
            "-m",
            "pytest",
            "-p",
            PLUGIN_MODULE,
            "-p",
            "no:cacheprovider",
            f"--junitxml={request.run_dir / f'junit-{request.role}.xml'}",
            *request.args,
        ]
        (request.run_dir / ev.LOGS_DIR).mkdir(exist_ok=True)
        done = run_process(
            command,
            request.sandbox,
            _pytest_env(request),
            request.settings.timeout_seconds,
            request.run_dir / ev.LOGS_DIR / f"{request.role}.log",
        )
        return RunOutcome(
            done.exit_code, done.seconds, _portable_command(done.command, python), done.timed_out
        )

    def rerun_args(self, traced: ev.RunData, tests: Sequence[str]) -> tuple[str, ...]:
        """Node ids are relative to pytest's rootdir, but a rerun starts in the sandbox root. Name
        each test by its path from the sandbox root and pin the rootdir the ids were made
        against, so the rerun reports the same ids."""
        rootdirs: set[str] = set()
        args: list[str] = []
        for test in tests:
            file_part, sep, rest = test.partition("::")
            rel = traced.meta.get(test, {}).get("file")
            if isinstance(rel, str) and rel != file_part and rel.endswith("/" + file_part):
                rootdirs.add(rel[: -len(file_part) - 1])
                args.append(rel + sep + rest)
            else:
                rootdirs.add("")
                args.append(test)
        if len(rootdirs) == 1 and "" not in rootdirs:
            args.append(f"--rootdir={next(iter(rootdirs))}")
        return tuple(args)

    def rerun_executed(self, exit_code: int) -> bool:
        # 0 passed, 1 tests failed; 2 interrupted, 3 internal error, 4 usage error, 5 no tests.
        return exit_code in (0, 1)

    def run_mutant(self, request: MutantRequest) -> MutantOutcome:
        python = request.executable or resolve_python(request.settings, request.project_root)
        env = _pytest_env(
            RunRequest(
                settings=request.settings,
                project_root=request.project_root,
                sandbox=request.sandbox,
                run_dir=request.scratch,
                runtime_dir=request.runtime_dir,
                trace_dir=request.scratch,
                run_id=request.run_id,
                role=request.role,
                mode=MODE_PLAIN,
                plan_hash="",
                plan_path=None,
                manifest_path=None,
                args=(),
            )
        )
        command = [
            python,
            "-m",
            "pytest",
            "-p",
            PLUGIN_MODULE,
            "-p",
            "no:cacheprovider",
            "-x",
            "-q",
            "-rf",
            *request.tests,
        ]
        done = run_process(
            command, request.sandbox, env, request.settings.timeout_seconds, request.log_path
        )
        text = request.log_path.read_text(encoding="utf-8", errors="replace")
        if done.timed_out:
            return MutantOutcome(
                MUTANT_KILLED, (), done.exit_code, "mutant timed out (counts as killed)"
            )
        if done.exit_code == 1:
            return MutantOutcome(
                MUTANT_KILLED, tuple(sorted(set(_FAILED_LINE.findall(text)))), done.exit_code, ""
            )
        if done.exit_code == 0:
            return MutantOutcome(
                MUTANT_SURVIVED,
                (),
                done.exit_code,
                "every exercising test still passed with the condition negated",
            )
        return MutantOutcome(
            MUTANT_ERROR, (), done.exit_code, f"pytest exit {done.exit_code}: not a test failure"
        )

    def trace_files(self, trace_dir: Path, role: str) -> dict[str, str]:
        return {p.name: ev.sha256_file(p) for p in sorted(trace_dir.glob(f"process-{role}-*.json"))}

    def collect(
        self, run_dir: Path, record: Mapping[str, Any], role: str
    ) -> tuple[ev.RunData | None, list[str]]:
        return ev.load_run(run_dir, record, role)

    def test_inputs(self, sandbox: Path, traced: ev.RunData) -> dict[str, str]:
        files: set[str] = {n for n in _TEST_INPUT_NAMES if (sandbox / n).is_file()}
        for meta in traced.meta.values():
            rel = Path(meta["file"])
            files.add(rel.as_posix())
            for parent in rel.parents:
                conftest = parent / "conftest.py"
                if (sandbox / conftest).is_file():
                    files.add(conftest.as_posix())
        return {
            rel: ev.sha256_file(sandbox / rel) for rel in sorted(files) if (sandbox / rel).is_file()
        }

    def environment(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]:
        python = resolve_python(settings, project_root)
        try:
            done = subprocess.run(
                [python, "-c", _ENV_SCRIPT],
                cwd=project_root,
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            info = json.loads(done.stdout)
            return info if isinstance(info, dict) else {}
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            return {"error": "could not capture the target interpreter's environment"}

    def portable_settings(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]:
        """`settings.to_json()` with an absolute interpreter path made relative to the project
        (inside it) or reduced to its file name (outside it): the evidence must not carry local
        paths."""
        out = settings.to_json()
        python = settings.python
        if python and Path(python).is_absolute():
            try:
                out["python"] = Path(python).relative_to(project_root).as_posix()
            except ValueError:
                out["python"] = Path(python).name
        return out

    def isolation_findings(self, traced: ev.RunData, settings: TraceSettings) -> list[str]:
        findings: list[str] = []
        for name, path in sorted(traced.customize.items()):
            if path not in settings.allowed_sitecustomize:
                findings.append(isolation_message(name, path))
        return findings


TRACER = PythonTracer()
