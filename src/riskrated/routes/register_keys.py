"""The optional `routes:` and `tags:` keys of a register row.

`Row` does not carry them (the register loader ignores keys it does not know), so this module
reads them from the register file itself, after `load_register` has already accepted the file.
Both are lists of non-empty strings; anything else is an error naming the file and the row.

    - id: SEC-12
      domain: SEC
      tags: [security]                 # makes the row a security row when [routes] says so
      routes: [server/app/routes/x.py]  # route files this row covers, beyond `implementation:`
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from ..errors import ConfigError
from ..scans.model import show


@dataclass(frozen=True)
class RowKeys:
    tags: tuple[str, ...] = ()
    routes: tuple[str, ...] = ()


def _strings(value: object, path: Path, row_id: str, key: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ConfigError(
            f"{path}: row {row_id!r}: `{key}` must be a list of non-empty strings, "
            f"got {show(value)}"
        )
    return tuple(v.strip() for v in value)


def read_row_keys(path: Path) -> dict[str, RowKeys]:
    """Row id -> its `tags` and `routes` (rows without either are omitted)."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"{path}: cannot re-read the register for routes/tags: {exc}") from exc
    out: dict[str, RowKeys] = {}
    if not isinstance(data, list):
        return out
    for raw in data:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str):
            continue
        row_id = raw["id"]
        tags = _strings(raw.get("tags"), path, row_id, "tags")
        routes = _strings(raw.get("routes"), path, row_id, "routes")
        if tags or routes:
            out[row_id] = RowKeys(tags, routes)
    return out
