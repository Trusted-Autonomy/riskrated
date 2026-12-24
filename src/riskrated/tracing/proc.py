"""Shared subprocess helper for tracers: run a command in its own process group, with a timeout."""

from __future__ import annotations

import os
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path


class RunnerError(Exception):
    """The tracing run could not be carried out (configuration or tool problem, exit status 2)."""


@dataclass(slots=True)
class ProcessResult:
    exit_code: int
    seconds: float
    command: list[str]
    timed_out: bool


def run_process(
    command: list[str], cwd: Path, env: dict[str, str], timeout: int, log_path: Path | None
) -> ProcessResult:
    """Run `command` in `cwd` with exactly `env`, output to `log_path`, killing the whole process
    group after `timeout` seconds (exit code -9, `timed_out` set).

    The group is also killed when the command has exited (children it left running, such as the
    stand-in daemons a test suite starts, must not outlive the run) and when this process is
    interrupted while waiting (Ctrl-C, SIGTERM). A child that starts its own session is out of
    reach."""
    started = time.monotonic()
    out = log_path.open("wb") if log_path is not None else subprocess.DEVNULL
    timed_out = False
    try:
        proc = subprocess.Popen(
            command, cwd=cwd, env=env, stdout=out, stderr=subprocess.STDOUT, start_new_session=True
        )
        try:
            code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_group(proc.pid)
            proc.wait()
            code = -9
        finally:
            _kill_group(proc.pid)
    except OSError as exc:
        raise RunnerError(f"cannot start {command[0]}: {exc}") from exc
    finally:
        if log_path is not None and not isinstance(out, int):
            out.close()
    return ProcessResult(code, round(time.monotonic() - started, 3), command, timed_out)


def _kill_group(pgid: int) -> None:
    """SIGKILL every process left in the group `pgid` (the command's own process group, which
    outlives its leader while any member runs). Nothing left is the normal case; macOS answers
    EPERM when only zombies are left, which is the same thing."""
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
