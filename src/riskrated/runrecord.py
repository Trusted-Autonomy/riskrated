"""The run record and the fail-closed rule (plan 01, 1a-T10).

A run record is a small JSON file written by `rr run` (and by `rr report` when it re-runs the
suites): which commands ran per layer, how they ended, and the git SHA, config hash and
register hash they ran against. `rr check coverage|trace` refuse to give a green verdict
without a valid record:

- missing record        -> gate failure (exit 1) everywhere; the only way past it is the
                           explicit `--allow-missing-run` flag, which is itself rejected
                           (exit 2) when CI is detected;
- unreadable, wrong schema, stale hashes, wrong git SHA, a layer missing from the record, a
  failed layer, or a runnable layer recorded as not-run -> gate failure (exit 1). The flag does
  not forgive these; it only forgives a *missing* file.

1a records and checks that a run happened and ended without failure. It does not yet tie each
citation to a passing test; that is coverage gate v2 (1b-T6).

Each layer also stores the names of the tests that failed (schema version 2): a list of names
when the runner's output says them (`[]` means none failed), or `null` with a reason when it does
not (`names_not_parseable`, `not_run`). A version 1 record has no such field, so its names are
unknown; the gates read it as before. The names are plain data in the record, which is not signed
or hashed as a whole (`output_sha256` hashes the raw output, not the names).

A run record is not tamper-evident: whoever can write the file can forge it. Signing and
attestation come in later phases; this rule only stops an accident (CI that forgot to run the
suites, a stale artifact, a failing suite) from reading as green.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .ci import tree_fingerprint
from .config import Config
from .failed_tests import REASONS, failing_suffix
from .register import TrialInfo
from .resolvers import RunResult

RECORD_SCHEMA_VERSION = 2
# Version 1 records (no failed-test names) are still read: absent names mean unknown.
_READABLE_VERSIONS = (1, 2)
_RECORD_KEYS = {
    "schema_version", "tool_version", "git_sha", "config_sha256", "register_sha256",
    "started_at", "layers",
}
_LAYER_KEYS = {
    "name", "kind", "command", "status", "exit_code", "summary", "elapsed_s", "output_sha256",
}
_LAYER_KEYS_V2 = {"failed_tests", "failed_tests_truncated", "failed_tests_reason"}
_STATUSES = {"passed", "failed", "not-run"}
# written by `rr run` since the run record was bound to the working tree; absent in older
# records, which are then reported as unbound (a problem in CI)
_OPTIONAL_KEYS = {"tree_sha256"}
# written only by a run under `rr --provisional` (model-drafted rows counted with a trial score).
# A record that has them is never a verdict: a check without the flag refuses it.
_TRIAL_KEYS = {
    "provisional", "provisional_score", "provisional_ids", "provisional_own_score_ids",
    "provisional_override_scored",
}


@dataclass(frozen=True)
class RecordCheck:
    problems: tuple[str, ...]
    warnings: tuple[str, ...]
    missing: bool

    @property
    def ok(self) -> bool:
        return not self.problems


def build_record(
    config: Config,
    register_sha256: str,
    git_sha: str,
    results: list[RunResult],
    tree_sha256: str = "",
    trial: TrialInfo | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "schema_version": RECORD_SCHEMA_VERSION,
        "tool_version": __version__,
        "git_sha": git_sha or None,
        "tree_sha256": tree_sha256 or None,
        "config_sha256": config.sha256,
        "register_sha256": register_sha256,
        "started_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "layers": [
            {
                "name": r.layer,
                "kind": r.kind,
                "command": list(r.command),
                "status": r.status,
                "exit_code": r.exit_code,
                "summary": r.summary,
                "elapsed_s": round(r.elapsed_s, 3),
                "output_sha256": hashlib.sha256(r.output.encode("utf-8")).hexdigest(),
                "failed_tests": None if r.failed_tests.names is None
                else list(r.failed_tests.names),
                "failed_tests_truncated": r.failed_tests.truncated,
                "failed_tests_reason": r.failed_tests.reason,
            }
            for r in results
        ],
    }
    if trial is not None:
        record["provisional"] = True
        record["provisional_score"] = trial.score
        record["provisional_ids"] = list(trial.ids)
        if trial.own_score_ids:
            record["provisional_own_score_ids"] = list(trial.own_score_ids)
        if trial.override_scored:
            record["provisional_override_scored"] = True
    return record


def write_record(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _validate_shape(record: object) -> list[str]:
    if not isinstance(record, dict):
        return ["run record is not a JSON object"]
    problems: list[str] = []
    unknown = sorted(set(record) - _RECORD_KEYS - _OPTIONAL_KEYS - _TRIAL_KEYS)
    missing = sorted(_RECORD_KEYS - set(record))
    if unknown:
        problems.append(f"run record has unknown field(s): {', '.join(unknown)}")
    if missing:
        problems.append(f"run record lacks field(s): {', '.join(missing)}")
    version = record.get("schema_version")
    if version not in _READABLE_VERSIONS or isinstance(version, bool):
        problems.append(
            f"run record schema_version is {version!r}, expected {RECORD_SCHEMA_VERSION}"
        )
    if "provisional" in record and record["provisional"] is not True:
        problems.append("run record `provisional` must be true when present")
    for key in ("provisional_ids", "provisional_own_score_ids"):
        ids = record.get(key, [])
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
            problems.append(f"run record `{key}` is not a list of strings")
    if record.get("provisional_override_scored", True) is not True:
        problems.append("run record `provisional_override_scored` must be true when present")
    layer_keys = _LAYER_KEYS | (_LAYER_KEYS_V2 if version == RECORD_SCHEMA_VERSION else set())
    layers = record.get("layers")
    if not isinstance(layers, list):
        problems.append("run record `layers` is not a list")
        return problems
    for i, layer in enumerate(layers):
        if not isinstance(layer, dict):
            problems.append(f"run record layers[{i}] is not an object")
            continue
        bad = sorted(set(layer) - layer_keys)
        lacking = sorted(layer_keys - set(layer))
        if bad:
            problems.append(f"run record layers[{i}] has unknown field(s): {', '.join(bad)}")
        if lacking:
            problems.append(f"run record layers[{i}] lacks field(s): {', '.join(lacking)}")
        if not isinstance(layer.get("name"), str) or not layer.get("name"):
            problems.append(f"run record layers[{i}] `name` is not a non-empty string")
        status = layer.get("status")
        if not isinstance(status, str) or status not in _STATUSES:
            problems.append(f"run record layers[{i}] has invalid status {status!r}")
        if version == RECORD_SCHEMA_VERSION and not (bad or lacking):
            problems.extend(_validate_failed_tests(i, layer))
    return problems


def _validate_failed_tests(index: int, layer: dict[str, Any]) -> list[str]:
    where = f"run record layers[{index}]"
    names = layer["failed_tests"]
    truncated = layer["failed_tests_truncated"]
    reason = layer["failed_tests_reason"]
    found: list[str] = []
    if names is not None and not (
        isinstance(names, list) and all(isinstance(n, str) for n in names)
    ):
        found.append(f"{where} `failed_tests` is neither null nor a list of strings")
    if not isinstance(truncated, int) or isinstance(truncated, bool) or truncated < 0:
        found.append(f"{where} `failed_tests_truncated` is not a non-negative integer")
    if reason is not None and reason not in REASONS:
        found.append(f"{where} `failed_tests_reason` is {reason!r}, expected one of "
                     f"{', '.join(REASONS)} or null")
    if (names is None) != (reason is not None):
        found.append(f"{where} has `failed_tests` null without a reason, or a reason with names")
    return found


def current_tree_hash(config: Config, *extra_excluded: Path) -> str:
    """The working-tree fingerprint a run record is bound to ("" when git is unavailable).

    Tool-owned outputs written after a run (the record, reports, baseline, ratchet) are left
    out so that writing them does not make the record look stale."""
    from .findings.settings import output_paths as findings_outputs

    owned = [
        config.resolve(config.record_path),
        config.resolve(config.out_dir),
        config.resolve(config.assurance.baseline_path),
        config.resolve(config.assurance.ratchet_path),
        *findings_outputs(config),
    ]
    if config.scans is not None:  # scan records and their baseline are written after a run
        owned += [config.resolve(config.scans.dir), config.resolve(config.scans.baseline)]
    if config.routes is not None:
        owned.append(config.resolve(config.routes.baseline))
    return tree_fingerprint(config.root, [*owned, *extra_excluded])


def check_record(
    path: Path,
    config: Config,
    register_sha256: str,
    git_sha: str,
    *,
    allow_missing: bool,
    ci: bool = False,
    tree_sha256: str = "",
    trial: bool = False,
) -> RecordCheck:
    """Evaluate the run record against the current config, register and checkout.

    `trial` is True only under `rr --provisional`. A record written under the flag carries
    `provisional: true` and is refused when `trial` is False, even though the register file (and
    so its hash) is the same: it counted rows the register does not yet count."""
    if not path.is_file():
        message = f"no run record at {path} (run `rr run` first)"
        if allow_missing:
            return RecordCheck(
                (), (f"{message}; continuing because --allow-missing-run was given: "
                     f"this result is NOT evidential",), True,
            )
        return RecordCheck((message,), (), True)
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return RecordCheck((f"run record {path} is unreadable: {exc}",), (), False)

    problems = _validate_shape(record)
    if problems:
        return RecordCheck(tuple(problems), (), False)
    warnings: list[str] = []

    if record.get("provisional") is True and not trial:
        listed = ", ".join(record.get("provisional_ids") or [])
        problems.append(
            "run record was written under --provisional (model-drafted rows "
            f"{listed or '(none named)'} counted with score {record.get('provisional_score')}); "
            "it is not a verdict. Run `rr run` without the flag"
        )
    if record["config_sha256"] != config.sha256:
        problems.append("run record is stale: config hash differs from the current riskrated.toml")
    if record["register_sha256"] != register_sha256:
        problems.append("run record is stale: register hash differs from the current register")
    recorded_sha = record["git_sha"]
    if recorded_sha is not None and not isinstance(recorded_sha, str):
        problems.append("run record git_sha is neither a string nor null")
        recorded_sha = None
    if recorded_sha and git_sha and recorded_sha != git_sha:
        problems.append(
            f"run record is stale: recorded git SHA {str(recorded_sha)[:12]} but HEAD is "
            f"{git_sha[:12]}"
        )
    if not recorded_sha:
        if ci:
            problems.append(
                "run record carries no git SHA (git was unavailable when it was written); "
                "CI requires a record bound to a commit"
            )
        elif git_sha:
            warnings.append(
                "run record carries no git SHA, so it is not bound to this checkout"
            )
    recorded_tree = record.get("tree_sha256")
    if recorded_tree is not None and not isinstance(recorded_tree, str):
        problems.append("run record tree_sha256 is neither a string nor null")
        recorded_tree = None
    if tree_sha256:
        if recorded_tree and recorded_tree != tree_sha256:
            problems.append(
                "run record is stale: the working tree changed after the run (modified, added "
                "or deleted files differ from what `rr run` saw); run `rr run` again"
            )
        elif not recorded_tree:
            if ci:
                problems.append(
                    "run record is not bound to the working tree (no tree_sha256); CI requires "
                    "a record written by this version of `rr run`"
                )
            else:
                warnings.append(
                    "run record is not bound to the working tree (no tree_sha256); edits made "
                    "after the run would go unnoticed"
                )
    by_name = {layer["name"]: layer for layer in record["layers"]}
    for layer in config.layers:
        entry = by_name.get(layer.name)
        if entry is None:
            problems.append(f"run record has no entry for layer {layer.name!r}")
        elif entry["status"] == "failed":
            problems.append(
                f"run record: layer {layer.name!r} failed (exit code {entry['exit_code']})"
                + _failing_tests_text(entry)
            )
        elif entry["status"] == "not-run" and layer.kind != "manifest":
            problems.append(f"run record: layer {layer.name!r} was recorded as not run")
    return RecordCheck(tuple(problems), tuple(warnings), False)


def _failing_tests_text(entry: dict[str, Any]) -> str:
    """What a gate message adds about a failed layer's tests: the names, or why there are none."""
    if "failed_tests" not in entry:
        return "; this record predates failed-test names, re-run `rr run` to get them"
    names = entry["failed_tests"]
    if names is None:
        return "; failing test names are not recorded (the runner's output is not one `rr` parses)"
    return failing_suffix(names, entry["failed_tests_truncated"])


def recorded_layer_status(record_path: Path) -> dict[str, str]:
    """Layer name -> status from the run record, or {} when it cannot be read (the run-record
    check reports that problem on its own; this never turns a bad record into a pass)."""
    try:
        record = json.loads(record_path.read_text(encoding="utf-8"))
        return {layer["name"]: layer["status"] for layer in record["layers"]}
    except (OSError, UnicodeDecodeError, ValueError, KeyError, TypeError):
        return {}
