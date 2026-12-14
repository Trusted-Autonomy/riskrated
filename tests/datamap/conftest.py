"""Fixtures: a small valid data map, and helpers that write it and a source tree to disk."""

from __future__ import annotations

import copy
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from riskrated.datamap.model import DataMap, load_data_map

AS_OF_TEXT = "2026-10-23"

BASE_MAP: dict[str, Any] = {
    "schema": "rr-data-map",
    "schema_version": 1,
    "classes": ["public", "internal", "confidential", "restricted"],
    "systems": [
        {
            "id": "ledger", "description": "fund ledger", "class": "restricted", "mnpi": True,
            "owner": "head of operations", "paths": ["src/ledger/**"],
            "external_processing": {"permitted": False},
        },
        {
            "id": "support", "description": "support bot", "class": "internal",
            "owner": "head of support", "paths": ["src/support/**"],
            "external_processing": {"permitted": True, "ref": "CCO-2026-001"},
        },
        {
            "id": "site", "description": "public site", "class": "public",
            "owner": "marketing", "paths": ["src/site/**"],
        },
    ],
    "vendors": [
        {
            "id": "example-llm", "description": "hosted model API", "max_class": "internal",
            "mnpi_allowed": False, "modules": ["example_llm"], "hosts": ["api.example-llm.com"],
            "terms": {
                "retention_days": 0, "training_use": False, "subprocessors_reviewed": True,
                "region": "us",
            },
            "approval": {
                "ref": "CCO-2026-014", "approved_by": "chief compliance officer",
                "date": "2026-09-01",
            },
        },
    ],
    "flows": [{"system": "support", "vendor": "example-llm", "purpose": "summarise tickets"}],
}


def base_map() -> dict[str, Any]:
    return copy.deepcopy(BASE_MAP)


def system(raw: dict[str, Any], sid: str) -> dict[str, Any]:
    return next(s for s in raw["systems"] if s["id"] == sid)


def vendor(raw: dict[str, Any], vid: str = "example-llm") -> dict[str, Any]:
    return next(v for v in raw["vendors"] if v["id"] == vid)


WriteMap = Callable[[dict[str, Any] | str], Path]


@pytest.fixture
def write_map(tmp_path: Path) -> WriteMap:
    def write(raw: dict[str, Any] | str) -> Path:
        path = tmp_path / "riskrated.data.yaml"
        path.write_text(raw if isinstance(raw, str) else yaml.safe_dump(raw, sort_keys=False))
        return path

    return write


LoadMap = Callable[[dict[str, Any] | None], DataMap]


@pytest.fixture
def load_map(write_map: WriteMap) -> LoadMap:
    def load(raw: dict[str, Any] | None = None) -> DataMap:
        return load_data_map(write_map(raw if raw is not None else base_map()))

    return load


WriteSource = Callable[[Path, str, str], Path]


def write_source(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path
