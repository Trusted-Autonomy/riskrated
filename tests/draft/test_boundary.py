"""Model code must stay out of every gate. These tests fail if a gate can reach it."""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "src" / "riskrated"

# Modules a gate run imports. None may pull in drafting or any network model provider.
GATE_IMPORTS = (
    "riskrated.cli", "riskrated.config", "riskrated.check", "riskrated.report",
    "riskrated.plan.cli", "riskrated.routes.cli", "riskrated.authz.cli",
    "riskrated.scans.cli", "riskrated.findings.cli", "riskrated.mutation.cli",
)
FORBIDDEN = ("riskrated.draft", "riskrated.llm.providers", "riskrated.llm.egress",
             "riskrated.llm.audit", "urllib.request", "http.client")


def test_gates_do_not_import_model_code() -> None:
    code = (
        "import importlib, sys\n"
        f"mods = {GATE_IMPORTS!r}\n"
        "for m in mods:\n"
        "    try:\n        importlib.import_module(m)\n"
        "    except ModuleNotFoundError as e:\n"
        "        if e.name != m: raise\n"
        f"bad = [m for m in {FORBIDDEN!r} if m in sys.modules]\n"
        "print(','.join(bad))\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True,
        env={"PYTHONPATH": str(SRC.parent), "PATH": ""},
    ).stdout.strip()
    # urllib.request and http.client may be imported by unrelated gate code; only ours matter.
    ours = [m for m in out.split(",") if m.startswith("riskrated.")]
    assert ours == [], f"gate imports pull in model code: {ours}"


def test_only_config_imports_llm_settings_outside_draft_and_llm() -> None:
    offenders = []
    for path in SRC.rglob("*.py"):
        rel = path.relative_to(SRC).as_posix()
        if rel.startswith(("draft/", "llm/")) or rel == "config.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names: list[str] = []
            if isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module] + [f"{node.module}.{a.name}" for a in node.names]
            elif isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            if any(n == "riskrated.llm" or n.startswith(("riskrated.llm.", "riskrated.draft"))
                   for n in names):
                offenders.append(rel)
    # cli.py routes to riskrated.draft.cli by module NAME (a string), never by import.
    assert offenders == [], offenders
