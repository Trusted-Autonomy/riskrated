"""Fixtures for the phase 1b tests: a v2-rated demo project with requirements."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from riskrated.cli import main
from riskrated.decisions.lockfile import SCHEMA_VERSION

from ..conftest import TESTS_PY, config_text

T = "pytest:app/tests/test_x.py::"
V2_EXTRA = """
[scoring]
model = "impact-led-v2"

[profile]
name = "default-v2"

[requirements]
path = "requirements.yaml"
"""


def v2_row(**over: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": "FIN-01", "domain": "FIN", "description": "money moves twice",
        "likelihood": 3, "impact": 5, "score": 15, "status": "covered",
        "impact_class": "I3", "rater": "alice", "rated_on": "2025-01-31",
        "rationale": "double payment is a direct monetary loss",
        "covering_tests": [T + "test_alpha", "functional:scenario_a"],
    }
    row.update(over)
    return row


def requirement(**over: Any) -> dict[str, Any]:
    req: dict[str, Any] = {
        "id": "REQ-1", "text": "never pay twice", "rows": ["FIN-01"],
        "tests": [T + "test_alpha"], "decisions": [],
    }
    req.update(over)
    return req


MakeV2 = Callable[..., Path]


@pytest.fixture
def make_v2(tmp_path: Path) -> MakeV2:
    def make(
        rows: list[dict[str, Any]] | None = None,
        requirements: list[dict[str, Any]] | None = None,
        extra: str = V2_EXTRA,
    ) -> Path:
        (tmp_path / "app" / "tests").mkdir(parents=True, exist_ok=True)
        (tmp_path / "app" / "tests" / "test_x.py").write_text(TESTS_PY)
        (tmp_path / "register.yaml").write_text(json.dumps(rows or [v2_row()], indent=2))
        (tmp_path / "requirements.yaml").write_text(
            json.dumps(requirements if requirements is not None else [requirement()], indent=2)
        )
        (tmp_path / "riskrated.toml").write_text(config_text(extra=extra))
        return tmp_path / "riskrated.toml"

    return make


def rr(config: Path, *argv: str) -> int:
    return main([*argv, "--config", str(config)])


def lock_entry(decision_id: str, requirement_ids: list[str] | None = None) -> dict[str, Any]:
    return {
        "id": decision_id, "language": "python", "path": "app/x.py", "function": "f",
        "conditions": [], "expression": {}, "source_hash": "h-" + decision_id,
        "analyzable": True, "requirement_ids": requirement_ids or [], "coupling_class": "none",
    }


def write_lock(
    config: Path, entries: list[dict[str, Any]], criterion: str = "unique-cause"
) -> Path:
    path = config.parent / "riskrated.decisions.lock.json"
    path.write_text(json.dumps({
        "schema_version": SCHEMA_VERSION, "schema_status": "provisional",
        "config": {"criterion": criterion}, "scope": [], "decisions": entries,
    }, sort_keys=True, indent=2))
    return path
