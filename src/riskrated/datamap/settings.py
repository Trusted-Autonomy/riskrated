"""`[data]` table of riskrated.toml. A leaf module: `config` imports it, it imports nothing of ours.

    [data]
    map = "riskrated.data.yaml"        # required; relative to the project root
    vendor_review_max_days = 365       # a vendor approval older than this fails the check
    [data.floors]                      # class -> minimum register score for a row naming a system
    restricted = 12                    #   of that class; default: top class -> [gate].min_score

Strict like the rest of the config: unknown keys and wrong types are errors, never ignored.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

from ..errors import ConfigError

DEFAULT_VENDOR_REVIEW_MAX_DAYS = 365
_KEYS = {"map", "vendor_review_max_days", "floors"}


@dataclass(frozen=True)
class DataSettings:
    map_path: str
    vendor_review_max_days: int = DEFAULT_VENDOR_REVIEW_MAX_DAYS
    floors: dict[str, int] = field(default_factory=dict)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def parse_data_settings(raw: dict[str, Any]) -> DataSettings | None:
    """None when the config has no `[data]` table (the data-map check then refuses to run)."""
    if "data" not in raw:
        return None
    table = raw["data"]
    if not isinstance(table, dict):
        raise ConfigError("[data] must be a table")
    unknown = sorted(set(table) - _KEYS)
    if unknown:
        raise ConfigError(
            f"[data]: unknown key(s): {', '.join(unknown)} (allowed: {', '.join(sorted(_KEYS))})"
        )
    path = table.get("map")
    if not isinstance(path, str) or not path.strip():
        raise ConfigError("[data].map must be a non-empty string path")
    posix = PurePosixPath(path)
    if posix.is_absolute() or ".." in posix.parts or "\\" in path:
        raise ConfigError(f"[data].map must be a relative path inside the project, got {path!r}")
    days = table.get("vendor_review_max_days", DEFAULT_VENDOR_REVIEW_MAX_DAYS)
    if not _is_int(days) or days < 1:
        raise ConfigError(f"[data].vendor_review_max_days must be a positive integer, got {days!r}")
    floors = table.get("floors", {})
    if not isinstance(floors, dict) or not all(
        isinstance(k, str) and k and _is_int(v) and v >= 0 for k, v in floors.items()
    ):
        raise ConfigError("[data.floors] must map class names to non-negative integers")
    return DataSettings(map_path=path, vendor_review_max_days=days, floors=dict(floors))
