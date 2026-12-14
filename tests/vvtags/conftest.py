"""A small shop project with a register, a decisions lock and vv-tagged tests (built in tmp)."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from riskrated.decisions import analyzer_python as ap
from riskrated.decisions.engine import Config as EngineConfig
from riskrated.decisions.engine import analyze_decision
from riskrated.decisions.lockfile import LOCK_FILENAME, build_lock, dumps
from riskrated.vvtags.check import CheckResult, load_inputs, run_check
from tests.mapping.fixture_project import AUDIT, PRICING

RULES = """\
def can_ship(order, user):
    if order.paid and user.active:
        return True
    return False
"""

REFUND = """\
def refund(order_id):
    return order_id
"""

REGISTER = """\
- id: FIN-01
  score: 20
  description: totals
  implementation:
    - src/shop/pricing.py::compute_total
  covering_tests:
    - "pytest:tests/test_shop.py::test_total"
- id: AUD-01
  score: 14
  description: audit trail
  implementation:
    - src/shop/audit.py::write_audit
  covering_tests: []
- id: FIN-03
  score: 18
  description: refunds
  implementation:
    - src/shop/refund.py::refund
  covering_tests: []
- id: OPS-01
  score: 5
  description: below the gate
  implementation:
    - src/shop/pricing.py::apply_discount
  covering_tests: []
"""

REQUIREMENTS = """\
- id: REQ-SHIP-1
  text: An unpaid order never ships.
  rows: [FIN-01]
  tests: []
  decisions: []
"""

TOML = """\
schema_version = 1

[project]
name = "Shop"

[register]
path = "vv/risk_register.yaml"
format = "legacy-v0"

[requirements]
path = "requirements.yaml"

[gate]
min_score = 12

[[layers]]
name = "verification"
prefix = "pytest:"
kind = "pytest"
root = "."
description = "unit tests"

[report]
exception_markers = []

[vv]
roots = ["src", "tests"]
"""

BASE_TESTS = """\
from shop.pricing import compute_total
from shop.rules import can_ship


# vv: row:FIN-01
def test_total():
    assert compute_total([1, 2, 3]) == 6


# vv: dec:src/shop/rules.py::can_ship::1
def test_can_ship():
    assert can_ship(None, None) is None
"""

H = "# " + "vv:"

Build = Callable[..., Path]


def write_lock(root: Path, *modules: str) -> None:
    analyses = []
    for rel in modules:
        text = (root / rel).read_text(encoding="utf-8")
        analyses.extend(analyze_decision(d) for d in ap.extract(text, rel))
    lock = build_lock(analyses, EngineConfig(), [])
    (root / LOCK_FILENAME).write_text(dumps(lock), encoding="utf-8")


@pytest.fixture
def project(tmp_path: Path) -> Build:
    """`project(tests=..., toml_extra=..., lock=True)` -> path of riskrated.toml."""

    def build(
        tests: str = BASE_TESTS,
        toml_extra: str = "",
        lock: bool = True,
        files: dict[str, str] | None = None,
    ) -> Path:
        base = {
            "src/shop/__init__.py": "",
            "src/shop/pricing.py": PRICING,
            "src/shop/audit.py": AUDIT,
            "src/shop/refund.py": REFUND,
            "src/shop/rules.py": RULES,
            "tests/test_shop.py": tests,
            "vv/risk_register.yaml": REGISTER,
            "requirements.yaml": REQUIREMENTS,
            "riskrated.toml": TOML + toml_extra,
        }
        base.update(files or {})
        for rel, text in base.items():
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        if lock:
            write_lock(tmp_path, "src/shop/rules.py")
        return tmp_path / "riskrated.toml"

    return build


def check(cfg: Path, reach: bool = True, **overrides: object) -> CheckResult:
    return run_check(load_inputs(cfg, None, overrides or None, reach))


def codes(result: CheckResult, severity: str | None = None) -> list[str]:
    return [f.code for f in result.findings if severity is None or f.severity == severity]
