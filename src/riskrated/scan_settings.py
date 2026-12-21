"""`[scan]` table of riskrated.toml. A leaf module: `config` imports it.

    [scan]
    languages = ["python", "rust"]     # source languages the decision scan may read
    include = ["src", "crates/*/src"]  # read only these folders (paths or globs from the root)
    exclude = ["generated", "docs/api", "**/build.rs"]  # folders and files to skip as well

Every key is optional. Without `languages` a scan reads Python only; `--languages` on the command
line overrides it. `include` and `exclude` are honoured by every reader of the project's files
(`rr scan`, `rr plan`, `rr draft`, `rr graph`; `skipdirs.py`, `docs/folders.md`). An `exclude` entry
without a `/` names folders; one with a `/` is a path glob that matches folders and files. Strict
like the rest of the config: unknown keys, wrong types, empty lists, absolute paths, `..` and
unknown language names are errors (exit 2), never ignored.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import pathglob
from .errors import ConfigError
from .settings_util import str_list

if TYPE_CHECKING:
    from .skipdirs import FolderPolicy

_KEYS = {"languages", "include", "exclude"}


@dataclass(frozen=True)
class ScanSettings:
    languages: tuple[str, ...] | None = None  # None: not set, the Python-only default
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()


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
    names: list[str] | None = None
    if "languages" in table:
        names = table["languages"]
        if (
            not isinstance(names, list)
            or not names
            or not all(isinstance(n, str) and n for n in names)
        ):
            raise ConfigError("[scan].languages must be a non-empty list of language names")
        if len(set(names)) != len(names):
            raise ConfigError(f"[scan].languages lists a language twice: {names!r}")
        from .decisions import languages as langs

        for name in names:
            langs.get(name)  # unknown name -> ConfigError naming the known languages
    return ScanSettings(
        languages=None if names is None else tuple(sorted(names)),
        include=_entries(table, "include"),
        exclude=_entries(table, "exclude"),
    )


def _entries(table: dict[str, Any], key: str) -> tuple[str, ...]:
    if key not in table:
        return ()
    where = f"[scan].{key}"
    entries = str_list(table[key], where, rel=True)
    out = []
    for entry in entries:
        text = pathglob.normalize(entry).rstrip("/")
        if text in ("", "."):
            raise ConfigError(
                f"{where} entry {entry!r} names the whole root; list a folder or a glob"
            )
        problem = pathglob.validate(text)
        if problem is not None:
            raise ConfigError(f"{where} entry {entry!r} is not a valid glob: {problem}")
        out.append(text)
    if len(set(out)) != len(out):
        raise ConfigError(f"{where} lists an entry twice: {list(entries)!r}")
    return tuple(out)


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


def policy_for_config(config_path: Path, root: Path) -> FolderPolicy:
    """The folder policy for a scan of `root` under the `[scan]` table of `config_path`."""
    from .skipdirs import FolderPolicy

    return FolderPolicy.for_settings(root, load_scan_settings(config_path))
