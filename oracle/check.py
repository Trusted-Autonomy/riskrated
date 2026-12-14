#!/usr/bin/env python3
"""Independent oracle for the riskrated gates (plan 01, 1a-T9).

Standalone: standard library only, never imported by the riskrated package, deliberately NOT
sharing any code or data model with it. It restates the legacy gate contract from the plan and
the old first-adopter scripts in its own words and judges a frozen corpus case.

    python oracle/check.py <case-dir>      -> prints {"coverage": "red|green", "trace": ...}

A case dir holds register.yaml (JSON text), riskrated.toml, optional run-record.json, and
`server/` (the evidence project: collected.txt = frozen `pytest --collect-only -q` listing,
scenarios.txt = scenario names). The oracle never runs pytest.
Rules: a broken register or run record turns BOTH gates red (fail closed).
"""
import hashlib
import json
import sys
from pathlib import Path

MIN_SCORE = 12
LAYERS = ("verification", "validation")


def strict_json(path):
    def no_dups(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate key")
        return dict(pairs)
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_dups)


def register_ok(rows):
    if not isinstance(rows, list) or not rows:
        return False
    seen = set()
    for r in rows:
        if not isinstance(r, dict) or not isinstance(r.get("id"), str) or not r["id"].strip():
            return False
        if r["id"] in seen or type(r.get("score")) is not int or r["score"] < 0:
            return False
        seen.add(r["id"])
        ct = r.get("covering_tests")
        if ct is not None and (not isinstance(ct, list) or not all(
                isinstance(e, str) and e.strip() for e in ct)):
            return False
    return True


def coverage_red(rows):
    for r in rows:
        ct = r.get("covering_tests") or []
        if r["score"] >= MIN_SCORE and not (
                any(e.startswith("pytest:") for e in ct)
                and any(e.startswith("functional:") for e in ct)):
            return True
    return False


def trace_red(rows, collected, scenarios):
    files = {c.split("::")[0] for c in collected}
    for r in rows:
        for e in r.get("covering_tests") or []:
            if e.startswith("pytest:"):
                ref = e[7:].removeprefix("server/")
                if "::" in ref:
                    live = ref in collected or any(c.startswith(ref + "[") for c in collected)
                else:
                    live = ref in files
                if not live:
                    return True
            elif e.startswith("functional:"):
                if e[11:] not in scenarios:
                    return True
            else:
                return True
    return False


def record_ok(case, layers_expected=LAYERS):
    path = case / "run-record.json"
    if not path.is_file():
        return False
    try:
        rec = strict_json(path)
    except ValueError:
        return False
    keys = {"schema_version", "tool_version", "git_sha", "config_sha256", "register_sha256",
            "started_at", "layers"}
    if not isinstance(rec, dict) or set(rec) != keys or rec["schema_version"] != 1:
        return False
    if rec["config_sha256"] != hashlib.sha256((case / "riskrated.toml").read_bytes()).hexdigest():
        return False
    if rec["register_sha256"] != hashlib.sha256((case / "register.yaml").read_bytes()).hexdigest():
        return False
    if not isinstance(rec["layers"], list):
        return False
    by_name = {x.get("name"): x for x in rec["layers"] if isinstance(x, dict)}
    for name in layers_expected:
        x = by_name.get(name)
        if x is None or x.get("status") not in ("passed", "not-run"):
            return False
    return by_name["verification"]["status"] == "passed"


def judge(case):
    try:
        rows = strict_json(case / "register.yaml")
    except (ValueError, OSError):
        return {"coverage": "red", "trace": "red"}
    if not register_ok(rows) or not record_ok(case):
        return {"coverage": "red", "trace": "red"}
    server = case / "server"
    collected = {ln.strip() for ln in (server / "collected.txt").read_text().splitlines()
                 if ln.strip()}
    scenarios = {ln.strip() for ln in (server / "scenarios.txt").read_text().splitlines()
                 if ln.strip()}
    return {"coverage": "red" if coverage_red(rows) else "green",
            "trace": "red" if trace_red(rows, collected, scenarios) else "green"}


if __name__ == "__main__":
    print(json.dumps(judge(Path(sys.argv[1]))))
