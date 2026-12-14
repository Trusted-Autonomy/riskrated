"""Shared collector for the JSON-lines evidence format (schema ``rr-trace-jsonl-v1``).

The Python tracer's runtime writes one JSON document per process (``rr-trace-process-v1``, read by
`evidence.load_run`). A runtime in any other language should instead append one JSON line per fact
to a file of its own and let this module verify and merge the files; the format is specified in
docs/tracing-a-new-language.md ("Evidence format"). It is meant to be easy to write from a runtime
that has no JSON library beyond string concatenation and no way to buffer safely across a crash.

A file is named ``process-<role>-<worker>-<pid>.jsonl`` and holds, in order: one ``header`` line,
any number of ``result`` / ``test`` / ``obs`` / ``anomaly`` / ``loaded`` / ``modified`` lines, and
one final ``end`` line whose ``digest`` is the SHA-256 of every byte before it. A file without a
valid ``end`` line is truncated (the process died or the writer lost data): its complete lines are
still merged so the report can show what was seen, but it is a problem, and a problem fails the
gate. Nothing here trusts a file: the run record lists each file with its SHA-256, and the header
must bind it to this run, role, tracer, runtime version and plan.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from riskrated.tracing import evidence as ev

SCHEMA = "rr-trace-jsonl-v1"
SUFFIX = ".jsonl"

#: One line may not exceed this many bytes (a runaway writer must not exhaust the gate's memory).
MAX_LINE_BYTES = 1 << 20
#: One file may not exceed this many bytes.
MAX_FILE_BYTES = 64 << 20


def list_trace_files(trace_dir: Path, role: str) -> dict[str, str]:
    """File name -> SHA-256 of every ``process-<role>-*.jsonl`` file; the `trace_files` of a
    tracer that writes this format."""
    return {p.name: ev.sha256_file(p) for p in sorted(trace_dir.glob(f"process-{role}-*{SUFFIX}"))}


def _is_int(value: object) -> bool:
    return type(value) is int


class _Bad(Exception):
    """A line that breaks the format; the rest of the file is not read."""


def _str_list(value: object, what: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise _Bad(f"{what} must be a list of strings")
    return list(value)


def _merge_file(
    run: ev.RunData, lines: list[dict[str, Any]], end: Mapping[str, Any] | None
) -> None:
    run.processes += 1
    if end is not None:
        run.exit_statuses.append(int(end["exit_status"]))
    for rec in lines:
        kind = rec["t"]
        if kind == "result":
            incoming = ev.TestResult(dict(rec["phases"]), bool(rec["xfail"]))
            have = run.results.get(rec["test"])
            if have is None:
                run.results[rec["test"]] = incoming
            elif have.phases != incoming.phases or have.xfail != incoming.xfail:
                have.conflict = True
        elif kind == "test":
            run.meta.setdefault(
                rec["test"],
                {
                    "file": rec["file"],
                    "req": list(rec["req"]),
                    "mcdc": list(rec["mcdc"]),
                    "scaffold_marker": bool(rec["scaffold_marker"]),
                    "scaffold_sentinel": bool(rec["scaffold_sentinel"]),
                },
            )
        elif kind == "obs":
            counts = run.trace.setdefault(rec["test"], {}).setdefault(rec["k"], {})
            counts[rec["token"]] = counts.get(rec["token"], 0) + rec["count"]
        elif kind == "anomaly":
            run.anomalies[rec["name"]] = run.anomalies.get(rec["name"], 0) + rec["count"]
        elif kind == "loaded":
            run.loaded_files.update(rec["files"])
        elif kind == "modified":
            run.modified_after_load.update(rec["files"])


def _check_line(rec: object) -> dict[str, Any]:
    """Validate the shape of one non-header, non-end line; return it."""
    if not isinstance(rec, dict) or not isinstance(rec.get("t"), str):
        raise _Bad("a line is not an object with a 't' field")
    kind = rec["t"]
    if kind == "result":
        phases = rec.get("phases")
        if (
            not isinstance(rec.get("test"), str)
            or not isinstance(phases, dict)
            or not all(isinstance(k, str) and isinstance(v, str) for k, v in phases.items())
            or not isinstance(rec.get("xfail"), bool)
        ):
            raise _Bad("malformed result line")
    elif kind == "test":
        _str_list(rec.get("req"), "test.req")
        _str_list(rec.get("mcdc"), "test.mcdc")
        if (
            not isinstance(rec.get("test"), str)
            or not isinstance(rec.get("file"), str)
            or not isinstance(rec.get("scaffold_marker"), bool)
            or not isinstance(rec.get("scaffold_sentinel"), bool)
        ):
            raise _Bad("malformed test line")
    elif kind == "obs":
        if (
            not isinstance(rec.get("test"), str)
            or not _is_int(rec.get("k"))
            or rec["k"] < 0
            or not isinstance(rec.get("token"), str)
            or not _is_int(rec.get("count"))
            or rec["count"] < 1
        ):
            raise _Bad("malformed obs line")
    elif kind == "anomaly":
        if (
            not isinstance(rec.get("name"), str)
            or not _is_int(rec.get("count"))
            or rec["count"] < 1
        ):
            raise _Bad("malformed anomaly line")
    elif kind in ("loaded", "modified"):
        _str_list(rec.get("files"), f"{kind}.files")
    elif kind in ("header", "end"):
        raise _Bad(f"unexpected {kind} line")
    else:
        raise _Bad(f"unknown line type {kind!r}")
    return rec


def _parse(
    raw: bytes, role: str, name: str, expected: Mapping[str, Any]
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, list[str]]:
    """Verify one file's bytes. Returns (lines to merge, end record or None, problems)."""
    problems: list[str] = []
    if len(raw) > MAX_FILE_BYTES:
        return [], None, [f"{role}: trace file {name} exceeds {MAX_FILE_BYTES} bytes (refused)"]
    pieces = raw.split(b"\n")
    tail = pieces.pop()  # what follows the last newline: b"" for a cleanly terminated file
    truncated = bool(tail)
    if truncated:
        problems.append(f"{role}: trace file {name} ends in a partial line (process died?)")
    lines: list[dict[str, Any]] = []
    end: dict[str, Any] | None = None
    offset = 0
    try:
        for index, piece in enumerate(pieces):
            if len(piece) > MAX_LINE_BYTES:
                raise _Bad(f"line {index + 1} exceeds {MAX_LINE_BYTES} bytes")
            try:
                rec = json.loads(piece)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise _Bad(f"line {index + 1} is not valid JSON ({exc})") from exc
            if index == 0:
                if not isinstance(rec, dict) or rec.get("t") != "header":
                    raise _Bad("the first line is not a header")
                if rec.get("schema") != SCHEMA:
                    raise _Bad("unknown schema")
                wrong = [k for k, v in expected.items() if rec.get(k) != v]
                if wrong:
                    problems.append(
                        f"{role}: trace file {name} is bound to a different "
                        f"{', '.join(wrong)} than this run (foreign or stale trace)"
                    )
                    return [], None, problems
            elif isinstance(rec, dict) and rec.get("t") == "end":
                if end is not None:
                    raise _Bad("a second end line")
                if (
                    not _is_int(rec.get("exit_status"))
                    or rec.get("lines") != index
                    or rec.get("digest") != hashlib.sha256(raw[:offset]).hexdigest()
                ):
                    raise _Bad("the end line does not match the lines before it (edited?)")
                end = rec
            else:
                if end is not None:
                    raise _Bad("data after the end line")
                lines.append(_check_line(rec))
            offset += len(piece) + 1
    except _Bad as exc:
        problems.append(f"{role}: trace file {name} is malformed: {exc}")
        return [], None, problems
    if not pieces:
        problems.append(f"{role}: trace file {name} is empty")
    elif end is None:
        problems.append(
            f"{role}: trace file {name} has no end line (truncated: crash, kill or lost flush)"
        )
    return lines, end, problems


def collect(
    run_dir: Path, record: Mapping[str, Any], role: str, *, tracer_id: str
) -> tuple[ev.RunData | None, list[str]]:
    """Load and verify every ``process-<role>-*.jsonl`` file of `role` into `RunData`; the
    `collect` of a tracer that writes this format. Same contract as `evidence.load_run`: returns
    (data, problems), `data` is None when the role is absent from the record, and any problem
    makes the run untrustworthy for the gate."""
    entry = record.get("runs", {}).get(role)
    if entry is None:
        return None, [f"run record has no {role!r} run"]
    problems: list[str] = []
    listed: Mapping[str, str] = entry["files"]
    traces = run_dir / ev.TRACE_DIR
    run = ev.RunData(role)
    on_disk = (
        sorted(p.name for p in traces.glob(f"process-{role}-*{SUFFIX}")) if traces.is_dir() else []
    )
    for name in on_disk:
        if name not in listed:
            problems.append(
                f"{role}: trace file {name} is not listed in the run record (unlisted, ignored)"
            )
    if not listed:
        problems.append(f"{role}: the run record lists no trace files (nothing was recorded)")
    expected = {
        "run_id": record["run_id"],
        "role": role,
        "tracer_id": tracer_id,
        "runtime_version": record["hook_version"],
        "plan_hash": record["plan_hash"] if role != "plain" else "",
    }
    for name in sorted(listed):
        path = traces / name
        if not path.is_file():
            problems.append(f"{role}: listed trace file {name} is missing")
            continue
        raw = path.read_bytes()
        if ev.sha256_bytes(raw) != listed[name]:
            problems.append(f"{role}: trace file {name} does not match the hash in the run record")
            continue
        lines, end, file_problems = _parse(raw, role, name, expected)
        problems.extend(file_problems)
        if lines or end is not None:
            _merge_file(run, lines, end)
    return run, problems
