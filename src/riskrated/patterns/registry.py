"""Find pattern packs: the ones shipped inside riskrated, plus directories given by the caller.

A shipped pack id always wins over a path in the working directory (the same rule as standard
packs). An extra pack directory (`--pack-dir`, or `[patterns] pack_dirs` in riskrated.toml) must
not reuse a shipped id or another extra pack's id: that would make `rr pattern apply <id>` mean
two different generators, so it is an error, never a silent choice.
"""

from __future__ import annotations

import tomllib
from collections.abc import Sequence
from pathlib import Path

from .loader import PACK_FILE, PACK_ID_RE, PatternPack, load_pattern_pack
from .schema import PatternError

SHIPPED_ROOT = Path(__file__).resolve().parent / "packs"
CONFIG_TABLE = "patterns"
_CONFIG_KEYS = {"pack_dirs"}


def shipped_pack_ids() -> list[str]:
    if not SHIPPED_ROOT.is_dir():
        return []
    return sorted(p.name for p in SHIPPED_ROOT.iterdir() if (p / PACK_FILE).is_file())


def config_pack_dirs(config_path: Path, *, required: bool) -> list[Path]:
    """`[patterns] pack_dirs` from riskrated.toml (paths relative to the file). Strict."""
    if not config_path.is_file():
        if required:
            raise PatternError(f"config not found: {config_path}")
        return []
    try:
        raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise PatternError(f"{config_path}: invalid TOML: {exc}") from exc
    table = raw.get(CONFIG_TABLE)
    if table is None:
        return []
    if not isinstance(table, dict):
        raise PatternError(f"{config_path}: [{CONFIG_TABLE}] must be a table")
    unknown = sorted(set(table) - _CONFIG_KEYS)
    if unknown:
        raise PatternError(
            f"{config_path}: [{CONFIG_TABLE}] unknown key(s): {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(_CONFIG_KEYS))})"
        )
    dirs = table.get("pack_dirs", [])
    if not isinstance(dirs, list) or not all(isinstance(d, str) and d for d in dirs):
        raise PatternError(f"{config_path}: [{CONFIG_TABLE}].pack_dirs must be a list of paths")
    return [(config_path.resolve().parent / d) for d in dirs]


class Registry:
    def __init__(self, extra_dirs: Sequence[Path] = ()) -> None:
        self._dirs: dict[str, Path] = {pid: SHIPPED_ROOT / pid for pid in shipped_pack_ids()}
        self._shipped = set(self._dirs)
        for directory in extra_dirs:
            if not (directory / PACK_FILE).is_file():
                raise PatternError(
                    f"pack directory {directory} has no {PACK_FILE}; give the directory of one "
                    f"pattern pack"
                )
            pack_id = self._peek_id(directory)
            if pack_id in self._shipped:
                raise PatternError(
                    f"pack directory {directory} declares id {pack_id!r}, which is a shipped "
                    f"pattern pack; give it another id"
                )
            if pack_id in self._dirs and self._dirs[pack_id].resolve() != directory.resolve():
                raise PatternError(
                    f"pack id {pack_id!r} is declared by both {self._dirs[pack_id]} and "
                    f"{directory}; keep one"
                )
            self._dirs[pack_id] = directory

    @staticmethod
    def _peek_id(directory: Path) -> str:
        from riskrated.standards.yamlio import load_strict_yaml

        raw = load_strict_yaml(directory / PACK_FILE)
        pack_id = raw.get("id") if isinstance(raw, dict) else None
        if not isinstance(pack_id, str) or not PACK_ID_RE.match(pack_id):
            raise PatternError(f"{directory / PACK_FILE}: id must be a slug (lowercase, digits, -)")
        return pack_id

    def ids(self) -> list[str]:
        return sorted(self._dirs)

    def load(self, ref: str) -> PatternPack:
        if ref in self._dirs:
            return load_pattern_pack(self._dirs[ref])
        raise PatternError(
            f"no pattern pack {ref!r}; available: {', '.join(self.ids()) or 'none'} "
            f"(add a directory with --pack-dir or [patterns] pack_dirs)"
        )
