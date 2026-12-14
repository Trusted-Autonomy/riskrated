"""Find standard packs: the ones shipped inside riskrated, or any directory given by path."""

from __future__ import annotations

from pathlib import Path

from .loader import PACK_FILE
from .model import PACK_ID_RE, StandardError

SHIPPED_ROOT = Path(__file__).resolve().parent / "packs"


def shipped_pack_ids() -> list[str]:
    if not SHIPPED_ROOT.is_dir():
        return []
    return sorted(p.name for p in SHIPPED_ROOT.iterdir() if (p / PACK_FILE).is_file())


def shipped_pack_dir(pack_id: str) -> Path | None:
    """The shipped pack named `pack_id`, or None. Only an id found in the shipped registry
    resolves: never a path, never the working directory."""
    if not PACK_ID_RE.match(pack_id):
        return None
    shipped = SHIPPED_ROOT / pack_id
    return shipped if (shipped / PACK_FILE).is_file() else None


def resolve_pack_dir(ref: str) -> Path:
    """For an explicit command-line reference. A shipped pack id always wins, so a directory in
    the working directory cannot shadow it; otherwise `ref` is a path to a pack directory."""
    shipped = shipped_pack_dir(ref)
    if shipped is not None:
        return shipped
    candidate = Path(ref)
    if candidate.is_dir() and (candidate / PACK_FILE).is_file():
        return candidate
    raise StandardError(
        f"no standard pack {ref!r}: not a shipped pack ({', '.join(shipped_pack_ids()) or 'none'}) "
        f"and not a directory holding {PACK_FILE}"
    )
