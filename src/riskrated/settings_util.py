"""Strict value checks shared by the post-1b `[scans]` and `[routes]` config tables.

Same posture as `config.py`: unknown keys, wrong types, absolute paths and `..` are
configuration errors (exit 2), never silently ignored.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Any

from .errors import ConfigError


def table(raw: Mapping[str, Any], key: str, allowed: set[str]) -> dict[str, Any] | None:
    """The `[key]` table, or None when absent. Unknown keys are errors."""
    if key not in raw:
        return None
    value = raw[key]
    if not isinstance(value, dict):
        raise ConfigError(f"[{key}] must be a table")
    check_keys(value, allowed, f"[{key}]")
    return value


def check_keys(value: Mapping[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise ConfigError(
            f"unknown key(s) in {where}: {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(allowed))})"
        )


def rel_path(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where} must be a non-empty string path")
    posix = PurePosixPath(value.replace("\\", "/"))
    if posix.is_absolute() or (len(value) > 1 and value[1] == ":"):
        raise ConfigError(f"{where} must be relative, got {value!r}")
    if ".." in posix.parts:
        raise ConfigError(f"{where} must stay inside the project, got {value!r}")
    return value.replace("\\", "/")


def non_empty_str(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where} must be a non-empty string")
    return value


def choice(value: object, allowed: tuple[str, ...], where: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise ConfigError(f"{where} must be one of {', '.join(allowed)}, got {value!r}")
    return value


def positive_int(value: object, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ConfigError(f"{where} must be a positive integer, got {value!r}")
    return value


def str_list(value: object, where: str, *, rel: bool = False) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(item, str) and item.strip() for item in value)
    ):
        raise ConfigError(f"{where} must be a non-empty list of non-empty strings")
    return tuple(rel_path(item, f"{where} entry") if rel else item for item in value)
