"""Turn the findings of one `rr ci` run into a correction goal.

Reads `ci-result.json` (written by `rr ci pr` or `rr ci gate`) and builds one task per finding:
stable id, location, rule, evidence, what must be true afterwards, and the exact `rr ci`
invocation that is the acceptance test. Plain code: deterministic, no model, no network, never
applies a fix and never touches the run record.
"""

from __future__ import annotations

import json
import shlex
from pathlib import Path
from typing import Any

from ..errors import ConfigError
from .model import SCHEMA

GOAL_SCHEMA = "riskrated-ci-goal/1"
ONLY = ("touched", "all")


def load_record(path: Path) -> dict[str, Any]:
    """Read and validate the run record; any problem is a ConfigError (exit 2)."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ConfigError(f"{path} is missing; run `rr ci pr` or `rr ci gate` first, with the "
                          "json format") from None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"{path} is not a readable run record: {exc}") from None
    if not isinstance(raw, dict) or raw.get("schema") != SCHEMA:
        raise ConfigError(f"{path} is not a {SCHEMA} run record")
    if raw.get("mode") not in ("pr", "gate") or not isinstance(raw.get("steps"), list):
        raise ConfigError(f"{path}: run record has no valid `mode` and `steps`")
    for step in raw["steps"]:
        if not isinstance(step, dict) or not isinstance(step.get("findings"), list):
            raise ConfigError(f"{path}: a step has no `findings` list")
        for f in step["findings"]:
            if not (isinstance(f, dict) and isinstance(f.get("gate"), str)
                    and isinstance(f.get("message"), str)
                    and isinstance(f.get("fingerprint"), str)):
                raise ConfigError(f"{path}: a finding lacks `gate`, `message` or `fingerprint`")
    return raw


def rerun_command(record: dict[str, Any], config: str, out: str | None) -> list[str]:
    cmd = ["rr", "ci", record["mode"]]
    if record["mode"] == "pr" and record.get("base"):
        cmd += ["--base", str(record["base"])]
    cmd += ["--config", config]
    if out:
        cmd += ["--out", out]
    return cmd


def build_goal(record: dict[str, Any], *, only: str, config: str,
               out: str | None) -> dict[str, Any]:
    """The goal as a plain dict (the JSON document). `only` is `touched` or `all`."""
    command = shlex.join(rerun_command(record, config, out))
    tasks: list[dict[str, Any]] = []
    seen: dict[str, int] = {}
    skipped = {"accepted": 0, "not_touched": 0}
    for step in record["steps"]:
        for f in step["findings"]:
            if f.get("accepted"):
                skipped["accepted"] += 1
                continue
            if only == "touched" and f.get("touched") is False:
                skipped["not_touched"] += 1
                continue
            base_id = f"rr-{f['fingerprint'][:12]}"
            n = seen[base_id] = seen.get(base_id, 0) + 1
            tid = base_id if n == 1 else f"{base_id}-{n}"
            tasks.append({
                "id": tid,
                "step": step.get("name"),
                "rule": f["gate"],
                "file": f.get("file"),
                "line": f.get("line"),
                "row": f.get("row"),
                "touched": f.get("touched"),
                "blocking": bool(f.get("blocking")),
                "evidence": f["message"],
                "must_be_true": (f"`rr ci {record['mode']}` no longer reports rule "
                                 f"`{f['gate']}` for this finding: {f['message']}"),
                "acceptance": command,
            })
    return {
        "schema_version": GOAL_SCHEMA,
        "source": {
            "run_schema": record["schema"],
            "mode": record["mode"],
            "base": record.get("base"),
            "commit": record.get("sha"),
            "verdict": record.get("verdict"),
            "complete": record.get("exit_code") != 2,
            "riskrated": record.get("version"),
        },
        "selection": only,
        "skipped": skipped,
        "acceptance": command,
        "tasks": tasks,
    }


def render_json(goal: dict[str, Any]) -> str:
    return json.dumps(goal, indent=2, ensure_ascii=False) + "\n"


def render_text(goal: dict[str, Any]) -> str:
    src, tasks = goal["source"], goal["tasks"]
    lines = [
        "# Correction goal: riskrated findings",
        "",
        "Make the findings below go away by changing the code, tests or register rows they name. "
        "Do not weaken a gate, edit the ratchet or baseline to hide a finding, or change "
        "`riskrated.toml` to loosen a check. Done when this passes with exit code 0:",
        "",
        f"    {goal['acceptance']}",
        "",
        f"Source: `rr ci {src['mode']}` run"
        + (f" against `{src['base']}`" if src.get("base") else "")
        + (f", commit `{str(src['commit'])[:12]}`" if src.get("commit") else "")
        + f", verdict {src.get('verdict')}. Selection: {goal['selection']}; "
        f"{len(tasks)} task(s), {goal['skipped']['accepted']} accepted by the ratchet and "
        f"{goal['skipped']['not_touched']} not touched left out.",
    ]
    if not src["complete"]:
        lines += ["", "> The run ended with a tool error (exit 2): its findings may be "
                      "incomplete. Fix the cause first (see the step logs), then re-run."]
    if not tasks:
        lines += ["", "No findings to correct."]
    for i, t in enumerate(tasks, 1):
        where = t["file"] and (f"{t['file']}:{t['line']}" if t["line"] else t["file"])
        lines += ["", f"## Task {i}: {t['id']}", "",
                  f"- Rule: `{t['rule']}` (step `{t['step']}`)"]
        if where:
            lines.append(f"- Location: `{where}`")
        if t["row"]:
            lines.append(f"- Register row: `{t['row']}`")
        lines += [f"- Evidence: {t['evidence']}",
                  f"- After the change: {t['must_be_true']}",
                  f"- Acceptance: `{t['acceptance']}`"]
    return "\n".join(lines) + "\n"
