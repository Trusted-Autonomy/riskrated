"""`.riskrated/fix-verifications.json`: the append-only record of `rr verify-fix` runs.

A record says: at this commit and tree, these covering tests of this register row were run for
this finding and each ended this way. It carries the hash of every covering test file, so a later
edit of any of them (committed or not) makes the record stale without needing git history.
Like the run record it is not tamper-evident: whoever can write the file can forge it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..errors import RiskratedError

SCHEMA = "riskrated.fix-verifications/1"
OUTCOMES = ("verified", "failed")
_RECORD_KEYS = {
    "finding_id", "source_report", "row_id", "outcome", "tests", "test_files", "command",
    "exit_code", "git_sha", "git_tree", "dirty", "tool_version", "verified_at",
}
_TEST_KEYS = {"entry", "outcome", "nodes"}
_MAX_BYTES = 16 * 1024 * 1024


class VerificationFileError(RiskratedError):
    """The verification file cannot be read as written by `rr verify-fix`."""


@dataclass(frozen=True)
class EntryOutcome:
    entry: str
    outcome: str  # a pytest_run status
    nodes: int


@dataclass(frozen=True)
class Verification:
    finding_id: str
    source_report: str | None
    row_id: str
    outcome: str  # "verified" | "failed"
    tests: tuple[EntryOutcome, ...]
    test_files: dict[str, str]  # project-relative path -> sha256
    command: tuple[str, ...]
    exit_code: int
    git_sha: str | None
    git_tree: str | None
    dirty: bool
    tool_version: str
    verified_at: str


def _to_obj(v: Verification) -> dict[str, Any]:
    return {
        "finding_id": v.finding_id,
        "source_report": v.source_report,
        "row_id": v.row_id,
        "outcome": v.outcome,
        "tests": [{"entry": t.entry, "outcome": t.outcome, "nodes": t.nodes} for t in v.tests],
        "test_files": dict(sorted(v.test_files.items())),
        "command": list(v.command),
        "exit_code": v.exit_code,
        "git_sha": v.git_sha,
        "git_tree": v.git_tree,
        "dirty": v.dirty,
        "tool_version": v.tool_version,
        "verified_at": v.verified_at,
    }


def _bad(path: Path, where: str, message: str) -> VerificationFileError:
    return VerificationFileError(
        f"{path}: {where}: {message} (the file is written by `rr verify-fix`; "
        f"fix or delete the entry, or restore the file from version control)"
    )


def _from_obj(path: Path, index: int, raw: object) -> Verification:
    where = f"records[{index}]"
    if not isinstance(raw, dict):
        raise _bad(path, where, "not an object")
    unknown = sorted(set(raw) - _RECORD_KEYS)
    missing = sorted(_RECORD_KEYS - set(raw))
    if unknown or missing:
        raise _bad(
            path, where,
            f"unknown field(s) {unknown or '-'} / missing field(s) {missing or '-'}",
        )
    for key in ("finding_id", "row_id", "tool_version", "verified_at"):
        if not isinstance(raw[key], str) or not raw[key]:
            raise _bad(path, where, f"`{key}` must be a non-empty string")
    if raw["outcome"] not in OUTCOMES:
        raise _bad(path, where, f"`outcome` must be one of {', '.join(OUTCOMES)}")
    for key in ("source_report", "git_sha", "git_tree"):
        if raw[key] is not None and not isinstance(raw[key], str):
            raise _bad(path, where, f"`{key}` must be a string or null")
    files = raw["test_files"]
    if not isinstance(files, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in files.items()
    ):
        raise _bad(path, where, "`test_files` must map paths to sha256 strings")
    command = raw["command"]
    if not isinstance(command, list) or not all(isinstance(c, str) for c in command):
        raise _bad(path, where, "`command` must be a list of strings")
    if not isinstance(raw["dirty"], bool) or isinstance(raw["exit_code"], bool) or not isinstance(
        raw["exit_code"], int
    ):
        raise _bad(path, where, "`dirty` must be a boolean and `exit_code` an integer")
    tests: list[EntryOutcome] = []
    if not isinstance(raw["tests"], list):
        raise _bad(path, where, "`tests` must be a list")
    for t in raw["tests"]:
        if (
            not isinstance(t, dict) or set(t) != _TEST_KEYS
            or not isinstance(t["entry"], str) or not isinstance(t["outcome"], str)
            or isinstance(t["nodes"], bool) or not isinstance(t["nodes"], int)
        ):
            raise _bad(path, where, f"`tests` entries need exactly {sorted(_TEST_KEYS)}")
        tests.append(EntryOutcome(t["entry"], t["outcome"], t["nodes"]))
    return Verification(
        finding_id=raw["finding_id"], source_report=raw["source_report"], row_id=raw["row_id"],
        outcome=raw["outcome"], tests=tuple(tests), test_files=dict(files),
        command=tuple(command), exit_code=raw["exit_code"], git_sha=raw["git_sha"],
        git_tree=raw["git_tree"], dirty=raw["dirty"], tool_version=raw["tool_version"],
        verified_at=raw["verified_at"],
    )


def load(path: Path) -> list[Verification]:
    """All records, oldest first. A missing file is no records; a malformed one is an error."""
    if not path.is_file():
        return []
    raw = path.read_bytes()
    if len(raw) > _MAX_BYTES:
        raise _bad(path, "file", f"larger than {_MAX_BYTES} bytes")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _bad(path, "file", f"not valid JSON: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("schema") != SCHEMA or set(payload) != {
        "schema", "records",
    } or not isinstance(payload["records"], list):
        raise _bad(path, "file", f"expected an object with schema {SCHEMA!r} and a records list")
    return [_from_obj(path, i, r) for i, r in enumerate(payload["records"])]


def append(path: Path, record: Verification) -> None:
    records = load(path)
    objs = [_to_obj(r) for r in records] + [_to_obj(record)]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"schema": SCHEMA, "records": objs}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def latest(
    records: list[Verification], finding_id: str, source_report: str | None, row_id: str
) -> Verification | None:
    for record in reversed(records):
        if (
            record.finding_id == finding_id
            and record.row_id == row_id
            and (source_report is None or record.source_report in (None, source_report))
        ):
            return record
    return None
