"""Dynamic mapping: per-test executed lines from a real run in the sandbox copy.

The plugin (hook/rr_map_plugin.py) switches the coverage.py context at the start of each test's
*call* phase, so lines executed during fixture setup/teardown and at import time are never
credited to a test. This is line-level execution evidence only: it is not branch coverage and not
MC/DC, and it says nothing about whether the test asserts anything.
"""

from __future__ import annotations

from typing import Any

from riskrated.mapping.rowmap import DynamicData


def parse_dynamic(doc: dict[str, Any]) -> DynamicData:
    reason = doc.get("coverage_error")
    cov = doc.get("coverage")
    if reason is None and not isinstance(cov, dict):
        reason = "the run produced no coverage data"
    data = DynamicData(python=doc.get("python"), failed_reason=reason)
    for nodeid, phases in (doc.get("outcomes") or {}).items():
        data.outcomes[str(nodeid)] = {str(k): str(v) for k, v in phases.items()}
    if isinstance(cov, dict):
        data.coverage_version = cov.get("version")
        for nodeid, files in (cov.get("lines") or {}).items():
            data.lines[str(nodeid)] = {
                str(f): frozenset(int(n) for n in lines) for f, lines in files.items()
            }
    return data


def unusable_reasons(doc: dict[str, Any]) -> list[str]:
    """Reasons the plugin reported that make a pytest run (collection or execution) unreliable."""
    reasons = [str(r) for r in doc.get("unsupported") or []]
    for name in doc.get("outside_modules") or []:
        reasons.append(
            f"module {name!r} was imported from outside the temporary copy, so coverage would "
            "measure the original tree; make the copy's source importable with --pythonpath "
            "(for example --pythonpath src)"
        )
    return reasons


def incomplete_reasons(doc: dict[str, Any]) -> list[str]:
    """Reasons a dynamic run did not run every collected test (so its data is partial)."""
    reasons: list[str] = []
    status = doc.get("exitstatus")
    if status not in (0, 1):
        reasons.append(
            f"pytest exited with status {status}; only 0 and 1 mean every collected test ran, "
            "so the run is incomplete (usage error, interrupted, internal error, or no tests)"
        )
    outcomes = doc.get("outcomes") or {}
    missing = sorted(
        str(item["nodeid"])
        for item in doc.get("items") or []
        if not set(outcomes.get(item["nodeid"], {})) & {"setup", "call"}
    )
    if missing:
        reasons.append(
            f"{len(missing)} collected test(s) have no recorded setup or call outcome (the run "
            f"stopped early, e.g. -x or --maxfail in the pytest arguments or addopts); "
            f"first: {missing[0]}"
        )
    return reasons
