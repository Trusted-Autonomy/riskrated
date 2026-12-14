"""Temp copy of the target plus the child processes `rr map` runs in it.

The target tree is only read. Collection and (optional) execution happen in a throwaway copy, in
a child process, so no target code is imported by riskrated and no `__pycache__`, `.pytest_cache`
or `.coverage` file appears in the original.
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from riskrated.errors import RiskratedError
from riskrated.mapping.model import Symbol
from riskrated.tracing.runner import EXCLUDE_NAMES
from riskrated.tracing.sandbox import SandboxError
from riskrated.tracing.sandbox import copy_project as copy_without_symlinks

HOOK_DIR = Path(__file__).resolve().parent / "hook"
PLUGIN_MODULE = "rr_map_plugin"

_SCRUBBED_ENV = (
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONINSPECT",
    "PYTHONUSERBASE",
    "PYTHONBREAKPOINT",
    "PYTEST_ADDOPTS",
    "PYTEST_PLUGINS",
    "COVERAGE_PROCESS_START",
)


class MappingError(RiskratedError):
    """`rr map` could not produce an inventory or a run (exit 2)."""


def copy_project(src: Path, dst: Path) -> None:
    """Copy without symlinks so nothing written in the copy can reach the original.

    A file symlink becomes a regular copy; a directory symlink that leaves the project is refused.
    """
    try:
        copy_without_symlinks(src, dst, EXCLUDE_NAMES)
    except SandboxError as exc:
        raise MappingError(str(exc)) from exc


def base_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _SCRUBBED_ENV}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    return env


def plugin_sha256() -> str:
    return hashlib.sha256((HOOK_DIR / f"{PLUGIN_MODULE}.py").read_bytes()).hexdigest()


def rewrite_python(command: Sequence[str], python: str | None) -> list[str]:
    """Replace the interpreter token of a `python -m pytest`-style command."""
    cmd = list(command)
    if python and cmd and cmd[0] in ("python", "python3"):
        cmd[0] = python
    return cmd


def pytest_base(command: Sequence[str], python: str | None) -> list[str]:
    """The layer's pytest command with its interpreter replaced; reject non-pytest commands."""
    cmd = rewrite_python(command, python)
    if not any(t == "pytest" or t.endswith("/pytest") for t in cmd):
        raise MappingError(
            f"layer command {list(command)!r} is not a pytest command; `rr map` needs one that "
            "contains `pytest` (for example `python -m pytest`)"
        )
    return cmd


@dataclass(frozen=True, slots=True)
class Ran:
    returncode: int
    seconds: float
    timed_out: bool
    log: str


def run_process(
    command: list[str], cwd: Path, env: dict[str, str], timeout: int, log_path: Path
) -> Ran:
    started = time.monotonic()
    timed_out = False
    try:
        with log_path.open("wb") as out:
            proc = subprocess.Popen(
                command,
                cwd=cwd,
                env=env,
                stdout=out,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            try:
                code = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                code = -9
    except OSError as exc:
        raise MappingError(
            f"cannot start the pytest command ({type(exc).__name__}: {exc.strerror or 'failed'})"
        ) from exc
    return Ran(code, round(time.monotonic() - started, 3), timed_out, str(log_path))


def pytest_run(
    *,
    base: list[str],
    sandbox_root: Path,
    cwd_rel: str,
    work_dir: Path,
    name: str,
    pythonpath: Sequence[str],
    source_dirs: Sequence[str],
    extra_args: Sequence[str],
    collect_only: bool,
    coverage: bool,
    timeout: int,
) -> tuple[dict[str, Any], Ran]:
    """Run pytest with the mapping plugin in the sandbox; return its JSON and the process result."""
    out_json = work_dir / f"{name}.json"
    env = base_env()
    entries = [str(HOOK_DIR), *(str((sandbox_root / p).resolve()) for p in pythonpath)]
    env["PYTHONPATH"] = os.pathsep.join(entries)
    env["RR_MAP_OUT"] = str(out_json)
    env["RR_MAP_ROOT"] = str(sandbox_root)
    env["RR_MAP_SOURCE"] = os.pathsep.join(str((sandbox_root / s).resolve()) for s in source_dirs)
    if coverage:
        env["RR_MAP_COVERAGE"] = "1"
    cwd = (sandbox_root / cwd_rel).resolve() if cwd_rel not in ("", ".") else sandbox_root
    command = [
        *base,
        "-p",
        PLUGIN_MODULE,
        "-p",
        "no:cacheprovider",
        "-q",
        # a collection error is reported (fail closed) but must not hide every other test's data
        *(["--collect-only"] if collect_only else ["--continue-on-collection-errors"]),
        *extra_args,
    ]
    ran = run_process(command, cwd, env, timeout, work_dir / f"{name}.log")
    if not out_json.is_file():
        why = f"timed out after {timeout} s" if ran.timed_out else f"exit {ran.returncode}"
        raise MappingError(
            f"pytest ({name}) produced no mapping output ({why}); its output is not embedded "
            "in reports because it can carry paths and environment values: run the layer's "
            "pytest command by hand to see it"
        )
    try:
        data = json.loads(out_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise MappingError(
            f"pytest ({name}): unreadable mapping output ({type(exc).__name__})"
        ) from exc
    if not isinstance(data, dict):
        raise MappingError(f"pytest ({name}): mapping output is not an object")
    return data, ran


def manifest_names(
    command: Sequence[str],
    python: str | None,
    sandbox_root: Path,
    cwd_rel: str,
    pythonpath: Sequence[str],
    timeout: int,
) -> list[str]:
    env = base_env()
    env["PYTHONPATH"] = os.pathsep.join(str((sandbox_root / p).resolve()) for p in pythonpath)
    cwd = (sandbox_root / cwd_rel).resolve() if cwd_rel not in ("", ".") else sandbox_root
    try:
        done = subprocess.run(
            rewrite_python(command, python),
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise MappingError(
            f"manifest command {list(command)!r} failed to run ({type(exc).__name__})"
        ) from exc
    if done.returncode != 0:
        # its output is not embedded: it can carry paths and environment values
        raise MappingError(f"manifest command {list(command)!r} exited {done.returncode}")
    return [line.strip() for line in done.stdout.splitlines() if line.strip()]


def symbol_text(sym: Symbol) -> str:
    return f"{sym[0]}::{sym[1]}" if sym[1] else sym[0]
