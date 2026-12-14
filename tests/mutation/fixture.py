"""A traced project whose `allow()` decision has one condition the tests never pin down."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from riskrated import __version__
from riskrated.tracing.config import load_settings
from riskrated.tracing.runner import trace_run

from ..tracing.fixture_project import ALLOW_ID, TESTS_FULL, without, write_project

__all__ = ["ALLOW_ID", "TESTS_FULL", "TESTS_SURVIVOR", "toml_text", "traced", "without"]

# `test_allow_both` asserts nothing and `test_allow_not_admin` is gone, so negating `admin`
# (condition B) leaves every test that exercises it green: the mutant survives.
TESTS_SURVIVOR = without(TESTS_FULL, "test_allow_not_admin").replace(
    'assert allow(True, True) == "yes"', "allow(True, True)"
)


def toml_text(extra: str = "") -> str:
    return (
        "schema_version = 1\n\n[tracing]\n"
        'test_args = ["tests"]\npythonpath = ["src"]\nflake_reruns = 1\n'
        f"python = {json.dumps(sys.executable)}\n\n"
        f'[mutation]\nsource_root = "src"\ndecisions = ["{ALLOW_ID}"]\n{extra}'
    )


def traced(root: Path, *, tests: str = TESTS_SURVIVOR, toml: str | None = None) -> Path:
    """Write the project and its config, run `rr trace run` for real; returns the run dir."""
    lock = write_project(root, tests=tests)
    config = root / "riskrated.toml"
    config.write_text(toml if toml is not None else toml_text(), encoding="utf-8")
    run_dir, _ = trace_run(
        root,
        load_settings(config),
        lock_path=lock,
        tool_version=__version__,
        config_path=config,
        log=lambda _m: None,
    )
    return run_dir
