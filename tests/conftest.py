"""Shared fixtures: a tiny real pytest project plus a riskrated.toml that targets it."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from riskrated.ci import CI_MARKERS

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
