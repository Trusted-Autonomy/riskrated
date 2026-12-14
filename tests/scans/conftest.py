from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from .test_scans_cli import Env


@pytest.fixture
def env_factory(tmp_path: Path) -> Callable[..., Env]:
    def make(scans: str, rows: list[dict[str, Any]], sub: str = "one") -> Env:
        return Env(tmp_path / sub, scans, rows)

    return make
