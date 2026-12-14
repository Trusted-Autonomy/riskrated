"""End to end on a small project shaped like a small service: a register with SEC rows, a
strict-xfail test that marks an open finding, and a route file.

The flow a user follows: generate the pattern, see the OWASP plan say "not wired", wire the
fixtures, run the generated tests, see the plan say "present, untouched and wired", and keep the
file honest with `--check --require-wired`.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from riskrated.plan.cli import main as plan_main
from riskrated.standards.yamlio import load_strict_yaml

from .helpers import FAKEAPP, PACK, TESTS_FILE, WIRED_CONFTEST, pytest_in, run_rr

CONFIG = """\
schema_version = 1

[project]
name = "Mini License Server"

[register]
path = "vv/risk_register.yaml"
format = "legacy-v0"

[gate]
min_score = 12

[[layers]]
name = "verification"
prefix = "pytest:"
kind = "pytest"
root = "."
description = "unit and integration tests"

[domains]
SEC = "Security"
"""

REGISTER = f"""\
- id: SEC-01
  score: 16
  description: object-level authorization on licenses (account A must not touch account B's)
  implementation:
    - src/app/routes/licenses.py
  covering_tests:
    - "pytest:tests/security/{TESTS_FILE}::test_foreign_object_is_404_not_403_not_2xx"
- id: SEC-02
  score: 12
  description: open redirect on the login callback is a known, open finding
  implementation:
    - src/app/routes/auth.py
  covering_tests:
    - "pytest:tests/test_security_gaps.py::test_login_callback_rejects_foreign_redirect"
"""

ROUTE_FILE = """\
def get_license(account, license_id):
    if license_id not in account.licenses:
        return 404
    return 200
"""

AUTH_ROUTE = """\
def login_callback(next_url):
    return 302, next_url
"""

GAPS = '''\
"""Findings that are known and open: each test is strict-xfail until the fix lands."""

import pytest

from src.app.routes.auth import login_callback


@pytest.mark.xfail(strict=True, reason="F-07 open redirect: callback follows any next_url")
def test_login_callback_rejects_foreign_redirect():
    status, target = login_callback("https://evil.example/")
    assert status != 302
'''

SPEC = """\
schema: rr-pattern-spec
schema_version: 1
pattern: cross-tenant-object-auth
service: mini first-adopter service
state_probe: true
register_domain: SEC
resources:
  - resource: license
    owner_fixture: license_of_a
    intruder_fixture: license_of_b
    list_route: /licenses
    implementation: ["src/app/routes/licenses.py"]
    routes:
      - {method: GET, path: "/licenses/{id}"}
      - {method: PATCH, path: "/licenses/{id}", body: {note: "changed"}}
      - {method: DELETE, path: "/licenses/{id}", allow_status: [200, 204]}
"""


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "mini"
    for rel, text in {
        "riskrated.toml": CONFIG,
        "vv/risk_register.yaml": REGISTER,
        "src/__init__.py": "",
        "src/app/__init__.py": "",
        "src/app/routes/__init__.py": "",
        "src/app/routes/licenses.py": ROUTE_FILE,
        "src/app/routes/auth.py": AUTH_ROUTE,
        "tests/test_security_gaps.py": GAPS,
        "spec.yaml": SPEC,
    }.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    monkeypatch.chdir(root)
    return root


def _recommend(root: Path, name: str) -> dict[str, object]:
    out = root.parent / name
    code = plan_main(
        ["recommend", "--standard", "owasp-api-top10", "--config", "riskrated.toml",
         "--root", str(root), "--decisions-root", "src", "--out", str(out)]
    )  # fmt: skip
    assert code == 0
    return dict(load_strict_yaml(out))


def _api1_pattern_fact(plan: dict[str, object]) -> dict[str, object]:
    clauses = plan["clauses"]
    assert isinstance(clauses, list)
    api1 = next(c for c in clauses if c["id"] == "API1:2023")
    return dict(next(c for c in api1["context"] if c["collector"] == "pattern_applied"))


def _api1_actions(plan: dict[str, object]) -> set[str]:
    clauses = plan["clauses"]
    assert isinstance(clauses, list)
    return {a["kind"] for c in clauses if c["id"] == "API1:2023" for a in c["actions"]}


def _wire(directory: Path) -> None:
    shutil.copy(FAKEAPP, directory / "fakeapp.py")
    (directory / "conftest.py").write_text(WIRED_CONFTEST, encoding="utf-8")
    (directory / "flaws.json").write_text(json.dumps({}), encoding="utf-8")


def test_generate_see_unwired_wire_run_and_see_wired(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 0. before anything: the plan asks for the pattern
    before = _recommend(project, "plan0.yaml")
    assert _api1_pattern_fact(before)["status"] == "gap"
    assert "scaffold_pattern" in _api1_actions(before)

    # 1. generate it; the register proposal cites the tests next to the project's own tests
    assert run_rr("pattern", "apply", PACK, "--spec", "spec.yaml", "--out", "tests/security") == 0
    capsys.readouterr()
    proposals = load_strict_yaml(project / "tests/security/register-proposals.yaml")
    row = proposals["rows"][0]
    assert row["id"] is None and row["likelihood"] is None
    assert row["implementation"] == ["src/app/routes/licenses.py"]
    assert f"pytest:tests/security/{TESTS_FILE}::test_owner_reaches_own_object" in str(
        row["covering_tests"]
    )

    # 2. unwired: the plan says so and asks for wiring, not for the pattern again
    unwired = _recommend(project, "plan1.yaml")
    fact = _api1_pattern_fact(unwired)
    assert fact["status"] == "gap" and "still stubs" in str(fact["summary"])
    assert "scaffold_pattern" not in _api1_actions(unwired)
    assert run_rr(
        "pattern", "apply", PACK, "--spec", "spec.yaml", "--out", "tests/security",
        "--check", "--require-wired",
    ) == 1  # fmt: skip
    capsys.readouterr()

    # 3. wire it; the generated tests and the strict-xfail finding run together in a child pytest
    _wire(project / "tests" / "security")
    outcome = pytest_in(project / "tests" / "security")
    assert outcome.returncode == 0, outcome.stdout
    xfail = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q", "--no-header",
         "tests/test_security_gaps.py"],
        cwd=project, capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip
    assert xfail.returncode == 0 and "1 xfailed" in xfail.stdout, xfail.stdout

    # 4. wired and untouched: ok, but only partial, and the plan stops suggesting it
    after = _recommend(project, "plan2.yaml")
    fact = _api1_pattern_fact(after)
    assert fact["status"] == "ok" and fact["strength"] == "partial"
    assert "scaffold_pattern" not in _api1_actions(after)
    assert run_rr(
        "pattern", "apply", PACK, "--spec", "spec.yaml", "--out", "tests/security",
        "--check", "--require-wired",
    ) == 0  # fmt: skip
    capsys.readouterr()

    # 5. the standards report never claims compliance and says the pack is unverified
    assert plan_main(["check", str(project.parent / "plan2.yaml"), "--config", "riskrated.toml",
                      "--root", str(project), "--decisions-root", "src"]) == 0  # fmt: skip
    report = project.parent / "report.md"
    from riskrated.cli import main as rr_main

    assert rr_main(
        ["report", "--standard", "owasp-api-top10", "--plan", str(project.parent / "plan2.yaml"),
         "--config", "riskrated.toml", "--root", str(project), "--decisions-root", "src",
         "--out", str(report)]
    ) == 0  # fmt: skip
    text = report.read_text(encoding="utf-8")
    assert "compliant" not in text.lower() and "UNVERIFIED" in text


def test_editing_the_generated_tests_is_noticed_by_the_plan(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_rr("pattern", "apply", PACK, "--spec", "spec.yaml", "--out", "tests/security") == 0
    capsys.readouterr()
    _wire(project / "tests" / "security")
    generated = project / "tests" / "security" / TESTS_FILE
    generated.write_text(
        generated.read_text(encoding="utf-8").replace("404", "403"), encoding="utf-8"
    )
    fact = _api1_pattern_fact(_recommend(project, "plan.yaml"))
    assert fact["status"] == "gap" and "edited by hand" in str(fact["summary"])
