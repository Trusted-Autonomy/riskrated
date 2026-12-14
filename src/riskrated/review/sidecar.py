"""The review sidecar: JSON, sorted keys, versioned. Only `meta` holds non-deterministic fields.

    {"schema": "rr-review", "schema_version": 1, "advisory": true, "produced_by": "model",
     "tool_version": ..., "question_set_version": ..., "backend": {...}, "calibration": null|{...},
     "rows": {row_id: {"score", "band", "tests": {test_id: entry}}},
     "meta": {"generated_at": ...}}

No gate reads this file (docs/review.md, rule 1).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from ..errors import RiskratedError

SCHEMA = "rr-review"
SCHEMA_VERSION = 1
MAX_SIDECAR_BYTES = 32 * 1024 * 1024


class SidecarError(RiskratedError):
    """The sidecar is missing, malformed or of another version."""


def dumps(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_sidecar(path: Path, *, missing_ok: bool = False) -> dict[str, Any] | None:
    if not path.is_file():
        if missing_ok:
            return None
        raise SidecarError(
            f"{path}: no review sidecar found while reading results; run `rr review tests` first"
        )
    try:
        if path.stat().st_size > MAX_SIDECAR_BYTES:
            raise SidecarError(f"{path}: larger than {MAX_SIDECAR_BYTES} bytes, not read")
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SidecarError(
            f"{path}: cannot read the review sidecar ({exc}); delete it and run `rr review tests` "
            f"again, or point --sidecar at a good file"
        ) from exc
    if (
        not isinstance(doc, dict)
        or doc.get("schema") != SCHEMA
        or doc.get("schema_version") != SCHEMA_VERSION
        or not isinstance(doc.get("rows"), dict)
    ):
        raise SidecarError(
            f"{path}: not an {SCHEMA} v{SCHEMA_VERSION} sidecar; delete it and run "
            f"`rr review tests` again"
        )
    return doc


def save_sidecar(path: Path, doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps(doc), encoding="utf-8")


def iter_entries(doc: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    """(row id, test id, entry), sorted."""
    out: list[tuple[str, str, dict[str, Any]]] = []
    for row_id in sorted(doc["rows"]):
        for test_id in sorted(doc["rows"][row_id].get("tests", {})):
            out.append((row_id, test_id, doc["rows"][row_id]["tests"][test_id]))
    return out
