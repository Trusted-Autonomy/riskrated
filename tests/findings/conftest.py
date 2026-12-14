"""A small project shaped like a small service: SEC rows, strict-xfail tests, a route file."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest

from tests.conftest import config_text

_ROWS = [
    "| F-01 | **high** | `S/routes/licenses.py:10` |"
    " **Pre-claim takeover.** Anyone can claim. | Bind the claim to the owner. |",
    "| F-02 | **medium** | `S/routes/licenses.py:30-40` |"
    " **Open redirect.** `next` is followed. | Allow-list hosts. |",
    "| F-03 | **low** | `S/errors.py:5` | **Error text leaks paths.** | Return a fixed message. |",
    "| F-04 | **high** | `S/routes/admin.py:7` |"
    " **Admin route has no auth check.** | Require the admin role. |",
]

REPORT = (
    "# Security review of the first adopter's service\n\n"
    "Path prefix `S/` = `app/src/`, `T/` = `app/tests/`.\n\n"
    "## 3. Findings\n\n"
    "| ID | Sev | File:line | What | Fix |\n"
    "|---|---|---|---|---|\n"
    + "\n".join(_ROWS)
    + "\n\n## 5. Gap list\n\n"
    "| Test | Isolates | Setup / inputs | Expected |\n"
    "|---|---|---|---|\n"
    "| T-SEC-1 `test_f01_preclaim` | F-01 | A claims the id of B | 409, no change |\n"
    "| T-SEC-2 `test_f04_admin_requires_role` | F-04 | Anonymous GET /admin | 401 |\n"
)

TEST_GAPS = '''\
import pytest


@pytest.mark.xfail(strict=True, reason="F-01: pre-claim takeover is open")
def test_f01_preclaim():
    assert False, "F-01 reproduces"


def test_f02_redirect_is_allow_listed():
    assert True


@pytest.mark.xfail(strict=True, reason="F-03: error text leaks paths")
def test_f03_error_leak():
    assert True  # passes today: XPASS(strict)
'''

ROUTE = "def claim(license_id, account):\n    return license_id\n"


def sec_row(row_id: str, tests: list[str], finding: object | None = None, **over: object) -> dict:
    row: dict[str, object] = {
        "id": row_id, "domain": "SEC", "description": f"security row {row_id}",
        "likelihood": 4, "impact": 4, "score": 16, "status": "covered",
        "covering_tests": tests,
    }
    if finding is not None:
        row["finding"] = finding
    row.update(over)
    return row


@dataclass
class Project:
    root: Path
    config: Path

    def run_git(self, *args: str) -> str:
        done = subprocess.run(
            ["git", "-c", "user.email=t@example.test", "-c", "user.name=t", *args],
            cwd=self.root, capture_output=True, text=True, check=True,
        )
        return done.stdout.strip()

    def init_git(self) -> str:
        self.run_git("init", "-q")
        self.run_git("add", "-A")
        self.run_git("commit", "-q", "-m", "initial")
        return self.run_git("rev-parse", "HEAD")

    def argv(self, *extra: str) -> list[str]:
        return [*extra, "--config", str(self.config)]


MakeFindings = Callable[..., Project]


@pytest.fixture
def make_findings(tmp_path: Path) -> MakeFindings:
    def make(
        rows: list[dict] | None = None,
        *,
        findings_table: str | None = 'reports = ["vv/review.md"]\n',
        extra: str = "",
        test_gaps: str = TEST_GAPS,
    ) -> Project:
        (tmp_path / "app" / "tests").mkdir(parents=True, exist_ok=True)
        (tmp_path / "app" / "src" / "routes").mkdir(parents=True, exist_ok=True)
        (tmp_path / "app" / "tests" / "test_gaps.py").write_text(test_gaps)
        (tmp_path / "app" / "src" / "routes" / "licenses.py").write_text(ROUTE)
        (tmp_path / "vv").mkdir(exist_ok=True)
        (tmp_path / "vv" / "review.md").write_text(REPORT)
        if rows is None:
            rows = [
                sec_row(
                    "SEC-01", ["pytest:app/tests/test_gaps.py::test_f01_preclaim"],
                    {"id": "F-01", "state": "open"},
                ),
            ]
        (tmp_path / "register.yaml").write_text(json.dumps(rows, indent=2))
        table = f"\n[findings]\n{findings_table}" if findings_table is not None else ""
        (tmp_path / "riskrated.toml").write_text(config_text(extra=table + extra))
        (tmp_path / ".gitignore").write_text("__pycache__/\n*.pyc\n")
        return Project(tmp_path, tmp_path / "riskrated.toml")

    return make
