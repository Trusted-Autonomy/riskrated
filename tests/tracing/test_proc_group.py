"""`run_process` leaves no process of the test run behind (invented shell commands)."""

from __future__ import annotations

import os
import signal
import sys
import time
from pathlib import Path

import pytest

from riskrated.tracing.cli import main
from riskrated.tracing.proc import run_process

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="process groups are POSIX")


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _gone(pid: int, seconds: float = 5.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not _alive(pid):
            return True
        time.sleep(0.05)
    return False


def test_a_child_left_running_when_the_command_exits_is_killed(tmp_path: Path) -> None:
    pidfile = tmp_path / "child.pid"
    command = ["sh", "-c", f"sleep 300 & echo $! > {pidfile}; exit 3"]
    done = run_process(command, tmp_path, dict(os.environ), 60, None)
    assert done.exit_code == 3 and not done.timed_out
    assert _gone(int(pidfile.read_text()))


def test_a_timeout_kills_the_command_and_its_children(tmp_path: Path) -> None:
    pidfile = tmp_path / "child.pid"
    command = ["sh", "-c", f"sleep 300 & echo $! > {pidfile}; wait"]
    done = run_process(command, tmp_path, dict(os.environ), 1, None)
    assert done.timed_out and done.exit_code == -9
    assert _gone(int(pidfile.read_text()))


def test_sigterm_to_rr_trace_run_ends_the_run_cleanly_instead_of_dying(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The handler turns SIGTERM into an exit, so the sandbox cleanup and the group kill run."""
    reached: list[int] = []

    def fake_trace_run(*_args: object, **_kwargs: object) -> None:
        os.kill(os.getpid(), signal.SIGTERM)
        reached.append(1)  # not reached: the signal raised SystemExit

    monkeypatch.setattr("riskrated.tracing.cli.trace_run", fake_trace_run)
    before = signal.getsignal(signal.SIGTERM)
    code = main(["run", "--project", str(tmp_path), "--language", "python"])
    assert code == 128 + signal.SIGTERM and not reached
    assert signal.getsignal(signal.SIGTERM) == before
