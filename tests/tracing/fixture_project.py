"""A tiny target project with known decisions, built in a temp dir, for end-to-end tracing tests."""

from __future__ import annotations

import sys
from pathlib import Path

from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.lockfile import LOCK_FILENAME, build_lock, dumps
from riskrated.decisions.scan import scan_path
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.gate import GateResult
from riskrated.tracing.runner import trace_run

RULES = """\
def allow(active, admin):
    if active and admin:
        return "yes"
    return "no"


def pick(a, b, c):
    if a or (b and c):
        return 1
    return 0
"""

# allow(): masking vectors  TT->T  FU->F  TF->F
# pick():  a or (b and c): FFU->F ... see test names
TESTS_FULL = """\
import pytest

from app.rules import allow, pick


@pytest.mark.req("REQ-1")
def test_allow_both():
    assert allow(True, True) == "yes"


@pytest.mark.req("REQ-1")
def test_allow_inactive():
    assert allow(False, True) == "no"


@pytest.mark.req("REQ-1")
def test_allow_not_admin():
    assert allow(True, False) == "no"


@pytest.mark.req("REQ-1")
def test_pick_a():
    assert pick(True, False, False) == 1


@pytest.mark.req("REQ-1")
def test_pick_b_and_c():
    assert pick(False, True, True) == 1


@pytest.mark.req("REQ-1")
def test_pick_b_only():
    assert pick(False, True, False) == 0


@pytest.mark.req("REQ-1")
def test_pick_none():
    assert pick(False, False, False) == 0
"""

ALLOW_ID = "app/rules.py::allow::1"
PICK_ID = "app/rules.py::pick::1"


def write_project(
    root: Path,
    *,
    rules: str = RULES,
    tests: str = TESTS_FULL,
    extra: dict[str, str] | None = None,
    reqs: bool = True,
) -> Path:
    """Write the project; returns the lock path (decisions lock at `src/`)."""
    (root / "src" / "app").mkdir(parents=True, exist_ok=True)
    (root / "src" / "app" / "__init__.py").write_text("", encoding="utf-8")
    (root / "src" / "app" / "rules.py").write_text(rules, encoding="utf-8")
    (root / "tests").mkdir(exist_ok=True)
    (root / "tests" / "test_rules.py").write_text(tests, encoding="utf-8")
    for rel, text in (extra or {}).items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return write_lock(root, reqs=reqs)


def write_lock(root: Path, *, reqs: bool = True) -> Path:
    src = root / "src"
    scan = scan_path(src, src)
    analyses = [analyze_decision(d, Config()) for d in scan.decisions]
    req_map = {a.decision.id: ["REQ-1"] for a in analyses} if reqs else {}
    lock = build_lock(analyses, Config(), scope=[], requirement_ids=req_map)
    path = src / LOCK_FILENAME
    path.write_text(dumps(lock), encoding="utf-8")
    return path


def settings(**overrides: object) -> TraceSettings:
    base = TraceSettings(
        test_args=("tests",),
        python=sys.executable,
        pythonpath=("src",),
        flake_reruns=1,
    )
    return base.with_overrides(**overrides)


def trace(root: Path, lock: Path, **overrides: object) -> tuple[Path, GateResult]:
    return trace_run(
        root,
        settings(**overrides),
        lock_path=lock,
        tool_version="test",
        config_path=None,
        log=lambda _m: None,
    )


ALL_TESTS = (
    "test_allow_both",
    "test_allow_inactive",
    "test_allow_not_admin",
    "test_pick_a",
    "test_pick_b_and_c",
    "test_pick_b_only",
    "test_pick_none",
)


def without(tests: str, *names: str) -> str:
    """The fixture test module with the named test functions deleted."""
    head, *blocks = tests.split("\n\n\n")
    keep = [b for b in blocks if not any(f"def {n}(" in b for n in names)]
    assert len(keep) == len(blocks) - len(names)
    return "\n\n\n".join([head, *keep])
