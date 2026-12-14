"""Shared helpers: run `rr map` end to end on the fixture project, once per module."""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from riskrated.mapping.cli import JSON_NAME, MD_NAME, PATCH_NAME
from riskrated.mapping.cli import main as map_main

from .fixture_project import write_project


@dataclass
class MapRun:
    root: Path
    out: Path
    rc: int
    doc: dict[str, Any]

    @property
    def md(self) -> str:
        return (self.out / MD_NAME).read_text(encoding="utf-8")

    @property
    def patch(self) -> str:
        return (self.out / PATCH_NAME).read_text(encoding="utf-8")

    def test(self, nodeid: str) -> dict[str, Any]:
        return next(t for t in self.doc["tests"] if t["id"] == nodeid)

    def row(self, row_id: str) -> dict[str, Any]:
        return next(r for r in self.doc["rows"] if r["id"] == row_id)

    def links(self, nodeid: str) -> dict[str, dict[str, Any]]:
        return {h["row"]: h for h in self.test(nodeid)["static_rows"]}


def run_map(root: Path, out: Path, *extra: str) -> MapRun:
    rc = map_main(
        [
            "--config", str(root / "riskrated.toml"),
            "--python", sys.executable,
            "--pythonpath", "src",
            "--out-dir", str(out),
            "--quiet",
            *extra,
        ]
    )  # fmt: skip
    doc = (
        json.loads((out / JSON_NAME).read_text(encoding="utf-8"))
        if (out / JSON_NAME).exists()
        else {}
    )
    return MapRun(root, out, rc, doc)


@pytest.fixture(scope="module")
def project(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("proj")
    write_project(root)
    return root


@pytest.fixture(scope="module")
def static_run(project: Path, tmp_path_factory: pytest.TempPathFactory) -> MapRun:
    return run_map(project, tmp_path_factory.mktemp("out-static"), "--suggest")
