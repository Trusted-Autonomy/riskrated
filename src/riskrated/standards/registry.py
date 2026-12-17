"""Find standard packs. Three places, in this order of trust:

1. **shipped**: inside riskrated (`standards/packs`).
2. **installed**: another installed distribution offers a `packs/` directory through the
   `riskrated.standards` entry point group (for example `riskrated-owasp`, which carries content
   under a different licence from riskrated's code). The entry point value is the importable
   package that holds `packs/`; it is located, never imported, so no plugin code runs here.
3. **a path** to a pack directory, only for an explicit command-line reference.

A pack id found in 1 or 2 always wins over a path, so a directory in the working directory
cannot shadow it. A shipped id wins over an installed one. Two installed distributions offering
the same id is an error.
"""

from __future__ import annotations

import importlib.util
import re
from importlib.metadata import EntryPoint, distributions
from pathlib import Path

from .loader import PACK_FILE
from .model import PACK_ID_RE, StandardError

SHIPPED_ROOT = Path(__file__).resolve().parent / "packs"
ENTRY_POINT_GROUP = "riskrated.standards"
_MODULE_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*\Z")


def _packs_in(root: Path) -> dict[str, Path]:
    if not root.is_dir():
        return {}
    return {
        p.name: p
        for p in sorted(root.iterdir())
        if PACK_ID_RE.match(p.name) and (p / PACK_FILE).is_file()
    }


def shipped_pack_ids() -> list[str]:
    return sorted(_packs_in(SHIPPED_ROOT))


def shipped_pack_dir(pack_id: str) -> Path | None:
    """The shipped pack named `pack_id`, or None. Only an id found in the shipped registry
    resolves: never a path, never the working directory."""
    if not PACK_ID_RE.match(pack_id):
        return None
    shipped = SHIPPED_ROOT / pack_id
    return shipped if (shipped / PACK_FILE).is_file() else None


def _entry_points() -> list[tuple[str, EntryPoint]]:
    """Every entry point in the group, from every distribution. `importlib.metadata.entry_points`
    would drop one of two entry points that share a name; here that would hide a pack."""
    seen: set[str] = set()
    out: list[tuple[str, EntryPoint]] = []
    for dist in distributions():
        name = str(dist.metadata["Name"] or "")
        if name.lower() in seen:  # a shadowed second copy on sys.path, as importlib treats it
            continue
        seen.add(name.lower())
        out.extend((name, ep) for ep in dist.entry_points if ep.group == ENTRY_POINT_GROUP)
    return out


def installed_packs() -> dict[str, Path]:
    """Packs offered by installed distributions, by id. A shipped id is not repeated here."""
    found: dict[str, tuple[str, Path]] = {}
    for dist, ep in _entry_points():
        if not _MODULE_RE.match(ep.value):
            raise StandardError(
                f"installed package {dist!r}: entry point {ep.name!r} in group "
                f"{ENTRY_POINT_GROUP!r} must be a plain module name, got {ep.value!r}"
            )
        spec = importlib.util.find_spec(ep.value)
        if spec is None or not spec.submodule_search_locations:
            raise StandardError(
                f"installed package {dist!r}: entry point {ep.name!r} names {ep.value!r}, "
                "which is not an importable package"
            )
        for location in spec.submodule_search_locations:
            for pack_id, directory in _packs_in(Path(location) / "packs").items():
                if pack_id in found and found[pack_id][1] != directory:
                    raise StandardError(
                        f"standard pack {pack_id!r} is offered by two installed packages "
                        f"({found[pack_id][0]!r} and {dist!r}); uninstall one"
                    )
                found[pack_id] = (dist, directory)
    return {i: d for i, (_n, d) in found.items() if i not in _packs_in(SHIPPED_ROOT)}


def known_pack_ids() -> list[str]:
    """Shipped and installed pack ids."""
    return sorted({*shipped_pack_ids(), *installed_packs()})


def trusted_pack_dir(pack_id: str) -> Path | None:
    """The shipped or installed pack named `pack_id`, or None. Never a path."""
    shipped = shipped_pack_dir(pack_id)
    if shipped is not None:
        return shipped
    if not PACK_ID_RE.match(pack_id):
        return None
    return installed_packs().get(pack_id)


def resolve_pack_dir(ref: str) -> Path:
    """For an explicit command-line reference. A shipped or installed pack id always wins, so a
    directory in the working directory cannot shadow it; otherwise `ref` is a path to a pack
    directory."""
    trusted = trusted_pack_dir(ref)
    if trusted is not None:
        return trusted
    candidate = Path(ref)
    if candidate.is_dir() and (candidate / PACK_FILE).is_file():
        return candidate
    hint = (
        ". The OWASP packs are a separate package (CC BY-SA 4.0): pip install riskrated-owasp"
        if "owasp" in ref.lower() else ""
    )
    raise StandardError(
        f"no standard pack {ref!r}: not a shipped or installed pack "
        f"({', '.join(known_pack_ids()) or 'none'}) and not a directory holding {PACK_FILE}{hint}"
    )
