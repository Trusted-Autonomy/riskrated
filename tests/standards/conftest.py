"""Helpers: copy the shipped nist-ssdf pack into a temp dir and mutate its data."""

from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from riskrated.standards.loader import CONSTITUTION_FILE, PACK_FILE
from riskrated.standards.registry import resolve_pack_dir
from riskrated.standards.yamlio import dump_yaml, load_strict_yaml

Data = dict[str, Any]


def clause_of(cons: Data, clause_id: str) -> Data:
    return next(c for c in cons["clauses"] if c["id"] == clause_id)


@pytest.fixture
def pack_copy(tmp_path: Path) -> Callable[..., Path]:
    """Return a function that copies the shipped pack and applies edits to the parsed data."""

    def make(
        edit_pack: Callable[[Data], None] | None = None,
        edit_cons: Callable[[Data], None] | None = None,
    ) -> Path:
        dest = tmp_path / "pack"
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(resolve_pack_dir("nist-ssdf"), dest)
        for name, edit in ((PACK_FILE, edit_pack), (CONSTITUTION_FILE, edit_cons)):
            if edit is not None:
                data = load_strict_yaml(dest / name)
                edit(data)
                (dest / name).write_text(dump_yaml(data), encoding="utf-8")
        return dest

    return make
