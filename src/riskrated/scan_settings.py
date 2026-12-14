"""`[scan]` table of riskrated.toml. A leaf module: `config` imports it.

    [scan]
    languages = ["python", "rust"]     # source languages the decision scan may read

Without the table (or without `--config`) a scan reads Python only. `--languages` on the command
line overrides the table. Strict like the rest of the config: unknown keys, wrong types, empty
lists and unknown language names are errors (exit 2), never ignored.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import ConfigError

_KEYS = {"languages"}


@dataclass(frozen=True)
class ScanSettings:
    languages: tuple[str, ...]


def parse_scan_settings(raw: dict[str, Any]) -> ScanSettings | None:
    """None when the config has no `[scan]` table."""
    if "scan" not in raw:
        return None
    table = raw["scan"]
    if not isinstance(table, dict):
        raise ConfigError("[scan] must be a table")
    unknown = sorted(set(table) - _KEYS)
    if unknown:
        raise ConfigError(
            f"[scan]: unknown key(s): {', '.join(unknown)} (allowed: {', '.join(sorted(_KEYS))})"
        )
    if "languages" not in table:
        raise ConfigError('[scan] needs a `languages` list, for example languages = ["python"]')
    names = table["languages"]
    if not isinstance(names, list) or not names or not all(isinstance(n, str) and n for n in names):
        raise ConfigError("[scan].languages must be a non-empty list of language names")
    if len(set(names)) != len(names):
        raise ConfigError(f"[scan].languages lists a language twice: {names!r}")
    from .decisions import languages as langs

    for name in names:
        langs.get(name)  # unknown name -> ConfigError naming the known languages
    return ScanSettings(languages=tuple(sorted(names)))


def load_scan_settings(config_path: Path) -> ScanSettings | None:
    """Read just the `[scan]` table from a riskrated.toml (the rest is `load_config`'s job, but
    top-level keys are still checked so a typo is not silently accepted)."""
    from .config import _TOP_KEYS

    if not config_path.is_file():
        raise ConfigError(
            f"config not found: {config_path}; pass --config PATH to an existing riskrated.toml"
        )
    try:
        raw = tomllib.loads(config_path.read_bytes().decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{config_path}: invalid TOML: {exc}") from exc
    unknown = sorted(set(raw) - _TOP_KEYS)
    if unknown:
        raise ConfigError(
            f"{config_path}: unknown top-level key(s): {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(_TOP_KEYS))})"
        )
    return parse_scan_settings(raw)
