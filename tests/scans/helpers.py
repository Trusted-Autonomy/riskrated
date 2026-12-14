"""Fixtures shared by the scan tests: realistic tool reports and a throwaway git project."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from ..conftest import config_text, good_row

TODAY = "2026-11-10"
RAN = "2026-11-01T10:00:00Z"


def bandit_report(
    *results: dict[str, Any], generated_at: str = RAN, **extra: Any
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "errors": [],
        "generated_at": generated_at,
        "metrics": {"_totals": {"nosec": 1, "skipped_tests": 0, "SEVERITY.HIGH": 0}},
        "results": list(results),
    }
    data.update(extra)
    return data


def bandit_result(
    test_id: str = "B608", filename: str = "server/src/app/db.py", severity: str = "MEDIUM",
    line: int = 42, code: str = "42 q = 'SELECT * FROM t WHERE id=' + uid\n",
) -> dict[str, Any]:
    return {
        "code": code, "filename": filename, "issue_confidence": "LOW",
        "issue_severity": severity, "issue_text": "Possible SQL injection",
        "line_number": line, "test_id": test_id, "test_name": "hardcoded_sql_expressions",
    }


def pip_audit_report(*vulns: tuple[str, str, str]) -> dict[str, Any]:
    deps: list[dict[str, Any]] = [{"name": "idna", "version": "3.7", "vulns": []}]
    for name, version, vid in vulns:
        deps.append({
            "name": name, "version": version,
            "vulns": [{"id": vid, "fix_versions": ["9.9"], "aliases": [], "description": "x"}],
        })
    return {"dependencies": deps, "fixes": []}


def envelope(
    tool: str = "gitleaks", version: str | None = "8.18.4",
    findings: list[dict[str, str]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema": "rr-scan-report", "schema_version": 1,
        "tool": {"name": tool, **({"version": version} if version else {})},
        "database": {"name": f"{tool} default rules", "version": "8.18.4"},
        "ran_at": RAN, "findings": findings or [],
    }
    data.update(extra)
    return data


def write_json(path: Path, data: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def git(root: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", *args],
        cwd=root, capture_output=True, text=True, check=True,
    )
    return done.stdout.strip()


def init_git(root: Path) -> str:
    git(root, "init", "-q", "-b", "main")
    (root / ".gitignore").write_text(".riskrated/\n__pycache__/\n")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "baseline")
    return git(root, "rev-parse", "HEAD")


def commit_all(root: Path, message: str = "change") -> str:
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", message)
    return git(root, "rev-parse", "HEAD")


def project(
    root: Path, *, scans: str = "", rows: list[dict[str, Any]] | None = None, repo: bool = True,
) -> Path:
    """A project with one covered row; `scans` is the text of the `[scans]` table(s)."""
    (root / "app" / "tests").mkdir(parents=True, exist_ok=True)
    (root / "app" / "tests" / "test_x.py").write_text("def test_alpha():\n    assert True\n")
    (root / "server" / "src" / "app").mkdir(parents=True, exist_ok=True)
    (root / "server" / "src" / "app" / "db.py").write_text("X = 1\n")
    (root / "register.yaml").write_text(json.dumps(rows or [good_row()], indent=2))
    (root / "riskrated.toml").write_text(config_text(extra=scans))
    if repo:
        init_git(root)
    return root / "riskrated.toml"


def sec_row(*scan_names: str, **over: Any) -> dict[str, Any]:
    cited = [f"scan:{n}" for n in scan_names]
    return good_row(
        id="SEC-01", domain="SEC", description="injection in the license query",
        covering_tests=["pytest:app/tests/test_x.py::test_alpha", "functional:scenario_a", *cited],
        **over,
    )
