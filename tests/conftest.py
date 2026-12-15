"""Shared fixtures: a tiny real pytest project plus a riskrated.toml that targets it."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from riskrated.ci import CI_MARKERS


def _rustc_problem() -> str | None:
    """Why rustc cannot be used here, or None when it runs. An installed but broken rustc (for
    example a Homebrew rust built against an older LLVM than the one now installed) is reported
    with its own error, so the tests that compile Rust skip with the cause instead of failing."""
    if shutil.which("rustc") is None:
        return "rustc is not installed"
    try:
        done = subprocess.run(["rustc", "--version"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"rustc does not run: {exc}"
    if done.returncode != 0:
        first = (done.stderr.strip().splitlines() or ["no output"])[0]
        return f"rustc is installed but does not run: {first}"
    return None


RUSTC_PROBLEM = _rustc_problem()


def _javac_problem() -> str | None:
    """Why javac cannot be used here, or None when it runs. A macOS `javac` stub that only prints
    "Unable to locate a Java Runtime" exits non-zero, so it counts as not installed: the tests that
    compile Java skip with the cause instead of failing."""
    if shutil.which("javac") is None:
        return "javac is not installed"
    try:
        done = subprocess.run(["javac", "-version"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"javac does not run: {exc}"
    if done.returncode != 0:
        first = ((done.stderr or done.stdout).strip().splitlines() or ["no output"])[0]
        return f"javac is installed but does not run: {first}"
    return None


JAVAC_PROBLEM = _javac_problem()


def _go_problem() -> str | None:
    """Why the Go toolchain cannot be used here, or None when it runs. A missing or broken `go`
    is reported with its own error so the tests that compile Go skip with the cause."""
    if shutil.which("go") is None:
        return "go is not installed"
    try:
        done = subprocess.run(["go", "version"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"go does not run: {exc}"
    if done.returncode != 0:
        first = (done.stderr.strip().splitlines() or ["no output"])[0]
        return f"go is installed but does not run: {first}"
    return None


GO_PROBLEM = _go_problem()


def _kotlinc_problem() -> str | None:
    """Why kotlinc cannot be used here, or None when it runs (same contract as rustc above)."""
    if shutil.which("kotlinc") is None:
        return "kotlinc is not installed"
    try:
        done = subprocess.run(["kotlinc", "-version"], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"kotlinc does not run: {exc}"
    if done.returncode != 0:
        first = ((done.stderr or done.stdout).strip().splitlines() or ["no output"])[0]
        return f"kotlinc is installed but does not run: {first}"
    return None


KOTLINC_PROBLEM = _kotlinc_problem()

TESTS_PY = '''\
import pytest


def test_alpha():
    assert True


@pytest.mark.parametrize("n", [1, 2])
def test_param(n):
    assert n
'''


def config_text(register_path: str = "register.yaml", extra: str = "") -> str:
    python = json.dumps(sys.executable)
    return f"""\
schema_version = 1

[project]
name = "Demo"

[register]
path = "{register_path}"
format = "legacy-v0"

[gate]
min_score = 12

[[layers]]
name = "verification"
prefix = "pytest:"
kind = "pytest"
root = "app"
command = [{python}, "-m", "pytest", "-p", "no:cacheprovider"]
description = "unit tests"

[[layers]]
name = "validation"
prefix = "functional:"
kind = "manifest"
root = "app"
command = [{python}, "-c", "print('scenario_a')"]
source = "the demo manifest"
description = "end-to-end scenarios"
{extra}"""


def good_row(**over: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": "FIN-01", "domain": "FIN", "description": "money moves twice",
        "likelihood": 5, "impact": 5, "score": 25, "status": "covered",
        "covering_tests": ["pytest:app/tests/test_x.py::test_alpha", "functional:scenario_a"],
    }
    row.update(over)
    return row


MakeProject = Callable[..., Path]


@pytest.fixture(autouse=True)
def _clean_ci_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests decide CI-ness explicitly; the developer's or CI runner's env must not leak in."""
    for name in CI_MARKERS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def make_project(tmp_path: Path) -> MakeProject:
    def make(rows: list[dict[str, Any]] | str | None = None, extra: str = "") -> Path:
        (tmp_path / "app" / "tests").mkdir(parents=True, exist_ok=True)
        (tmp_path / "app" / "tests" / "test_x.py").write_text(TESTS_PY)
        content = rows if isinstance(rows, str) else json.dumps(rows or [good_row()], indent=2)
        (tmp_path / "register.yaml").write_text(content)
        (tmp_path / "riskrated.toml").write_text(config_text(extra=extra))
        return tmp_path / "riskrated.toml"

    return make
