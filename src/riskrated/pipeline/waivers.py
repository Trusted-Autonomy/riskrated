"""The waivers a pull request adds or extends, for `rr ci pr`.

Every gate that accepts a `waived` record reads the same dispositions file(s), so a reviewer
needs one number for them: records of kind `waived` in the head's dispositions files that the
base's copy of the same file does not already hold. A record is the same as one in the base when
its `gap`, `expires` and `source_hash` are all equal, so a later `expires`, or a new hash pin
after the predicate changed, counts as a new waiver. Plain code, no model.
"""

from __future__ import annotations

import json
import tomllib
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

DISPOSITION_TABLES = ("tracing", "authz", "mutation")


@dataclass(frozen=True)
class Waiver:
    gap: str
    expires: str
    source_hash: str
    reviewer: str
    reason: str
    file: str

    def identity(self) -> tuple[str, str, str]:
        return (self.gap, self.expires, self.source_hash)

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def disposition_files(config_path: Path, scan_dispositions: str | None) -> list[str]:
    """Project-relative paths of the dispositions files the configured gates read."""
    paths = [scan_dispositions] if scan_dispositions else []
    try:
        raw = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        raw = {}
    for name in DISPOSITION_TABLES:
        table = raw.get(name)
        value = table.get("dispositions") if isinstance(table, dict) else None
        if isinstance(value, str) and value.strip():
            paths.append(value)
    return sorted({p.replace("\\", "/") for p in paths})


def waivers_in(text: str | None, file: str) -> list[Waiver]:
    """The `waived` records of one dispositions file; an unreadable file holds none (the gate
    that reads it reports the error)."""
    if not text:
        return []
    try:
        doc = json.loads(text)
    except ValueError:
        return []
    records = doc.get("dispositions") if isinstance(doc, dict) else None
    if not isinstance(records, list):
        return []
    out: list[Waiver] = []
    for rec in records:
        if isinstance(rec, dict) and rec.get("kind") == "waived":
            out.append(
                Waiver(
                    str(rec.get("gap", "")),
                    str(rec.get("expires", "")),
                    str(rec.get("source_hash", "")),
                    str(rec.get("reviewer", "")),
                    " ".join(str(rec.get("justification", "")).split()),
                    file,
                )
            )
    return out


def new_waivers(
    root: Path, files: list[str], base_text: Callable[[str], str | None]
) -> list[Waiver]:
    """Waivers in the head's `files` that `base_text(file)` (the base ref's copy) lacks."""
    found: list[Waiver] = []
    for rel in files:
        try:
            head = (root / rel).read_text(encoding="utf-8")
        except OSError:
            continue
        had = {w.identity() for w in waivers_in(base_text(rel), rel)}
        found += [w for w in waivers_in(head, rel) if w.identity() not in had]
    return sorted(found, key=lambda w: (w.file, w.gap))
