"""Evidence store and run record for condition tracing (plan 04 sections 3 and 4, task T5).

Layout, per run, under ``<evidence_dir>/<run-id>/`` (schema **provisional v1**)::

    run-record.json            what was run, and every binding (below)
    plan.json                  which decisions were instrumented, with their evaluation structure
    hook/                      the exact probe runtime and pytest plugin that ran (hash-pinned)
    instrumented/              the rewritten sources that ran, plus manifest.json (path -> sha256)
    traces/process-*.json      one file per pytest process: results, markers, raw observations
    junit-<role>.xml           JUnit XML of each run
    mutation/<decision>.json   optional mutation-check results
    trace-evidence.json        the gate's analysis of the above (written by `rr trace report`)

**Bindings.** The run record binds the git SHA, the SHA-256 of **every file of the project copy the
tests ran in** (``binding.tree``: test files, conftests, helpers, data, config, everything not
excluded from the copy), of every original and instrumented source, of the decisions lockfile and of
the effective settings, the environment (interpreter, platform, installed distributions), the tool
version and the hook version (a digest of the two hook files, also pinned inside this package).
Each ``process-*.json`` carries the run id, hook version, plan hash and a ``binding`` digest of its
own canonical content; the run record
lists every trace file with its SHA-256. A trace file is rejected when it is not listed, its hash
differs, its binding does not recompute, or its run id, role, hook version or plan hash differs from
the record. ``verify_against_tree`` rejects a record whose inputs no longer match the current tree:
any project file changed, added or removed since the run. It does not see files outside the project
(installed packages, the interpreter, the environment).

What this does *not* defend: someone who can rewrite the whole evidence directory (every trace file,
its binding and the record) consistently. Signing is a Phase 3 item; see docs/how-it-traces.md.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from riskrated.tracing.hookpin import RuntimeArtifact

RECORD_FILE = "run-record.json"
PLAN_FILE = "plan.json"
TRACE_DIR = "traces"
HOOK_DIR = "hook"
INSTRUMENTED_DIR = "instrumented"
MANIFEST_FILE = "manifest.json"
MUTATION_DIR = "mutation"
SCHEMA = "rr-trace-run-record"
SCHEMA_VERSION = 1
SCHEMA_STATUS = "provisional"
PROCESS_SCHEMA = "rr-trace-process-v1"
MUTATION_SCHEMA = "rr-trace-mutation-v1"
LOCK_COPY = "lock.json"
LOGS_DIR = "logs"


class EvidenceError(Exception):
    """The evidence directory is unusable (missing record, unreadable JSON, wrong schema)."""


def tree_digests(root: Path, names: Collection[str]) -> dict[str, str]:
    """sha256 of every regular file under `root`, skipping directories/files named in `names` and
    ``*.pyc`` (the same filter the sandbox copy applies). Symlinks are followed, exactly like the
    copy, so a link and its copy hash alike; dangling links are skipped."""
    out: dict[str, str] = {}
    for current, dirs, files in os.walk(root, followlinks=True):
        dirs[:] = sorted(d for d in dirs if d not in names)
        for name in sorted(files):
            if name in names or name.endswith(".pyc"):
                continue
            path = Path(current) / name
            if path.is_file():
                out[path.relative_to(root).as_posix()] = sha256_file(path)
    return out


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def canonical_digest(obj: Any) -> str:
    return sha256_bytes(canonical_json(obj).encode("ascii"))


def dumps(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, indent=1, ensure_ascii=True) + "\n"


def process_binding(payload: Mapping[str, Any]) -> str:
    body = {k: v for k, v in payload.items() if k != "binding"}
    return canonical_digest(body)


RECORD_BOUND = ("settings", "flake", "targets")


def bind_record_parts(record: dict[str, Any]) -> None:
    """Put a digest of the record's `settings`, `flake` and `targets` into its `binding`, so an
    edit of either (`require_req_tag = false`, an emptied `flake`) no longer matches."""
    for part in RECORD_BOUND:
        record["binding"][f"{part}_sha256"] = canonical_digest(record[part])


def record_binding_check(record: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """(problems, notes). A part whose digest differs from the binding is a problem. A record
    written before the digests existed (0.1.0a3) has none: it is accepted with a note, because
    its `settings`, `flake` and `targets` cannot be checked."""
    bound = record.get("binding")
    problems: list[str] = []
    missing: list[str] = []
    if not isinstance(bound, Mapping):
        return ["the run record has no binding"], []
    for part in RECORD_BOUND:
        digest = bound.get(f"{part}_sha256")
        if digest is None:
            missing.append(part)
        elif part not in record or canonical_digest(record[part]) != digest:
            problems.append(
                f"the run record's `{part}` does not match its binding (edited after the run)"
            )
    notes = []
    if missing:
        notes.append(
            f"legacy-record: the run record predates the bindings for {', '.join(missing)}; "
            "they cannot be verified (re-run `rr trace run`)"
        )
    return problems, notes


def git_sha(project_root: Path) -> str | None:
    try:
        done = subprocess.run(
            ["git", "-C", str(project_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    sha = done.stdout.strip()
    return sha if done.returncode == 0 and len(sha) >= 40 else None


# --------------------------------------------------------------------------------------------
# Loaded data
# --------------------------------------------------------------------------------------------


@dataclass(slots=True)
class TestResult:
    __test__ = False  # not a pytest class

    phases: dict[str, str]
    xfail: bool
    conflict: bool = False

    @property
    def passed(self) -> bool:
        return (
            not self.conflict
            and not self.xfail
            and self.phases.get("setup") == "passed"
            and self.phases.get("call") == "passed"
            and self.phases.get("teardown") == "passed"
        )

    @property
    def summary(self) -> str:
        if self.conflict:
            return "conflicting results from different processes"
        if self.xfail:
            return "xfail/xpass"
        bad = [f"{w}:{o}" for w, o in sorted(self.phases.items()) if o != "passed"]
        return "passed" if not bad else ", ".join(bad)


@dataclass(frozen=True, slots=True)
class IgnoredTermination:
    """A trace file that was cut short and that a `[tracing] force_terminated` entry covers.

    `flag` is the entry's position (0-based) in the settings; `complete_lines` is how many lines
    after the header were kept as evidence; `partial_line_dropped` is true when the process died
    in the middle of a line and that half line was discarded."""

    role: str
    file: str
    worker: str
    flag: int
    reason: str
    complete_lines: int
    partial_line_dropped: bool


@dataclass(slots=True)
class RunData:
    role: str
    results: dict[str, TestResult] = field(default_factory=dict)
    meta: dict[str, dict[str, Any]] = field(default_factory=dict)
    trace: dict[str, dict[int, dict[str, int]]] = field(default_factory=dict)
    anomalies: dict[str, int] = field(default_factory=dict)
    loaded_files: set[str] = field(default_factory=set)
    modified_after_load: set[str] = field(default_factory=set)
    customize: dict[str, str] = field(default_factory=dict)
    exit_statuses: list[int] = field(default_factory=list)
    processes: int = 0
    ignored: list[IgnoredTermination] = field(default_factory=list)


def _merge(run: RunData, data: Mapping[str, Any]) -> None:
    run.processes += 1
    run.exit_statuses.append(int(data["exitstatus"]))
    for nodeid, entry in data["results"].items():
        incoming = TestResult(dict(entry["phases"]), bool(entry["xfail"]))
        have = run.results.get(nodeid)
        if have is None:
            run.results[nodeid] = incoming
            continue
        # The same test reported by two processes (xdist controller and worker): they must agree.
        if have.phases != incoming.phases or have.xfail != incoming.xfail:
            have.conflict = True
    for nodeid, meta in data["tests"].items():
        run.meta.setdefault(nodeid, dict(meta))
    for label, per_k in data["trace"].items():
        target = run.trace.setdefault(label, {})
        for k, events in per_k.items():
            counts = target.setdefault(int(k), {})
            for text, count in events.items():
                counts[text] = counts.get(text, 0) + int(count)
    for name, count in data["anomalies"].items():
        run.anomalies[name] = run.anomalies.get(name, 0) + int(count)
    run.loaded_files.update(data["loaded_files"])
    run.modified_after_load.update(data["instrumented_modified_after_load"])
    run.customize.update(data["python"]["customize"])


def load_record(run_dir: Path) -> dict[str, Any]:
    path = run_dir / RECORD_FILE
    if not path.is_file():
        raise EvidenceError(f"no run record at {path}")
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise EvidenceError(f"{path}: not valid JSON: {exc}") from exc
    if (
        not isinstance(record, dict)
        or record.get("schema") != SCHEMA
        or record.get("schema_version") != SCHEMA_VERSION
    ):
        raise EvidenceError(f"{path}: not a {SCHEMA} v{SCHEMA_VERSION} record (fail closed)")
    return record


def load_run(
    run_dir: Path, record: Mapping[str, Any], role: str
) -> tuple[RunData | None, list[str]]:
    """Load and verify every ``process-<role>-*.json`` file (schema ``rr-trace-process-v1``, the
    Python tracer's format; other tracers collect with their own reader, see `jsonl.collect`) of
    `role`. Returns (data, problems); `data` is None when the
    role is absent from the record. A problem makes the whole run untrustworthy for the gate."""
    problems: list[str] = []
    entry = record.get("runs", {}).get(role)
    if entry is None:
        return None, [f"run record has no {role!r} run"]
    listed: Mapping[str, str] = entry["files"]
    traces = run_dir / TRACE_DIR
    run = RunData(role)
    on_disk = (
        sorted(p.name for p in traces.glob(f"process-{role}-*.json")) if traces.is_dir() else []
    )
    for name in on_disk:
        if name not in listed:
            problems.append(
                f"{role}: trace file {name} is not listed in the run record (unlisted, ignored)"
            )
    if not listed:
        problems.append(f"{role}: the run record lists no trace files (nothing was recorded)")
    for name in sorted(listed):
        path = traces / name
        if not path.is_file():
            problems.append(f"{role}: listed trace file {name} is missing")
            continue
        raw = path.read_bytes()
        if sha256_bytes(raw) != listed[name]:
            problems.append(f"{role}: trace file {name} does not match the hash in the run record")
            continue
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            problems.append(f"{role}: trace file {name} is not valid JSON ({exc})")
            continue
        if not isinstance(data, dict) or data.get("schema") != PROCESS_SCHEMA:
            problems.append(f"{role}: trace file {name} has an unknown schema")
            continue
        if data.get("binding") != process_binding(data):
            problems.append(f"{role}: trace file {name} fails its own binding digest (edited?)")
            continue
        expected = {
            "run_id": record["run_id"],
            "role": role,
            "hook_version": record["hook_version"],
            "plan_hash": record["plan_hash"] if role != "plain" else "",
        }
        wrong = [k for k, v in expected.items() if data.get(k) != v]
        if wrong:
            problems.append(
                f"{role}: trace file {name} is bound to a different "
                f"{', '.join(wrong)} than this run (foreign or stale trace)"
            )
            continue
        try:
            _merge(run, data)
        except (KeyError, TypeError, ValueError) as exc:
            problems.append(f"{role}: trace file {name} is malformed ({exc!r})")
    return run, problems


# --------------------------------------------------------------------------------------------
# Freshness against the current tree
# --------------------------------------------------------------------------------------------


def verify_against_tree(
    record: Mapping[str, Any],
    *,
    project_root: Path,
    lock_path: Path,
    config_digest: str | None,
    tool_version: str,
    run_dir: Path,
    runtime: RuntimeArtifact,
) -> list[str]:
    """Findings when the record's bindings no longer match the tree and tools in front of us."""
    findings: list[str] = []
    bound = record["binding"]
    if record.get("tool_version") != tool_version:
        findings.append(
            f"tool version changed since the run ({record.get('tool_version')} -> {tool_version})"
        )
    if record.get("hook_version") != runtime.pinned_digest:
        findings.append("the run used a different tracer hook version than this tool pins")
    hook_dir = run_dir / HOOK_DIR
    if not hook_dir.is_dir() or runtime.digest(hook_dir) != record.get("hook_version"):
        findings.append(
            "the hook copy stored with the run does not match the recorded hook version"
        )
    if not lock_path.is_file() or sha256_file(lock_path) != bound["lock_sha256"]:
        findings.append("decisions lockfile changed since the run")
    if config_digest != bound["config_sha256"]:
        findings.append("the project's tracing configuration file changed since the run")
    for rel, digest in sorted(bound["test_files"].items()):
        path = project_root / rel
        if not path.is_file() or sha256_file(path) != digest:
            findings.append(f"test file changed or removed since the run: {rel}")
    for rel, digests in sorted(bound["sources"].items()):
        path = project_root / rel
        if not path.is_file() or sha256_file(path) != digests["original_sha256"]:
            findings.append(f"source changed or removed since the run: {rel}")
    findings.extend(_tree_findings(bound.get("tree"), project_root))
    recorded = bound.get("git_sha")
    if recorded is not None:
        current = git_sha(project_root)
        if current is not None and current != recorded:
            findings.append(f"git HEAD moved since the run ({recorded[:12]} -> {current[:12]})")
    return findings


def _tree_findings(tree: Mapping[str, Any] | None, project_root: Path) -> list[str]:
    """Every project file must still hash to what the run's copy contained; none may be added."""
    if not isinstance(tree, Mapping) or "files" not in tree or "excluded" not in tree:
        return ["the run record binds no whole-tree hash; re-run `rr trace run`"]
    recorded: Mapping[str, str] = tree["files"]
    current = tree_digests(project_root, list(tree["excluded"]))
    changed = sorted(r for r in recorded if r in current and current[r] != recorded[r])
    removed = sorted(r for r in recorded if r not in current)
    added = sorted(r for r in current if r not in recorded)
    findings: list[str] = []
    for label, names in (
        ("project file changed since the run", changed),
        ("project file removed since the run", removed),
        ("project file added since the run", added),
    ):
        for rel in names[:10]:
            findings.append(f"{label}: {rel}")
        if len(names) > 10:
            findings.append(f"{label}: ... and {len(names) - 10} more")
    return findings


def instrumented_manifest_ok(run_dir: Path, record: Mapping[str, Any]) -> list[str]:
    """The instrumented sources stored with the run must still hash to what the run recorded."""
    problems: list[str] = []
    for rel, digests in sorted(record["binding"]["sources"].items()):
        path = run_dir / INSTRUMENTED_DIR / rel
        if not path.is_file() or sha256_file(path) != digests["instrumented_sha256"]:
            problems.append(f"stored instrumented copy of {rel} is missing or was edited")
    return problems


def load_mutation(
    run_dir: Path, record: Mapping[str, Any]
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Mutation results listed in the record, each verified (hash, binding, run id)."""
    found: dict[str, dict[str, Any]] = {}
    problems: list[str] = []
    for decision_id, listed in sorted(record.get("mutation", {}).items()):
        path = run_dir / MUTATION_DIR / listed["file"]
        if not path.is_file() or sha256_file(path) != listed["sha256"]:
            problems.append(
                f"mutation result for {decision_id} is missing or does not match the run record"
            )
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        if (
            data.get("schema") != MUTATION_SCHEMA
            or data.get("binding") != process_binding(data)
            or data.get("run_id") != record["run_id"]
            or data.get("decision_id") != decision_id
        ):
            problems.append(f"mutation result for {decision_id} fails its binding or run id check")
            continue
        found[decision_id] = data
    return found, problems
