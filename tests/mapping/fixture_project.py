"""A tiny target project with known test/source relationships, built in a temp dir.

Nothing here imports `fastapi`: route handlers are only *read* by the mapper (the test modules
use a stub client), so the fixture runs with just pytest installed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

PRICING = """\
def _round(value):
    return round(value, 2)


def apply_discount(price, pct):
    if pct > 50:
        raise ValueError("too generous")
    return _round(price * (1 - pct / 100))


def compute_total(items, discount=0):
    total = sum(items)
    return apply_discount(total, discount)


class Cart:
    def __init__(self, items):
        self.items = items

    def total(self):
        return compute_total(self.items)
"""

API = """\
from fastapi import APIRouter

router = APIRouter(prefix="/orders")
ADMIN = APIRouter(prefix="/admin")


@router.post("")
async def create_order(payload):
    return {"ok": True}


@router.get("/{order_id}")
async def get_order(order_id):
    return {"id": order_id}


@ADMIN.delete("/purge")
async def purge():
    return {}
"""

MAIN = """\
from fastapi import FastAPI

from shop import api

app = FastAPI()
app.include_router(api.router, prefix="/v1")
app.include_router(api.ADMIN, prefix="/v1")
"""

REFUND = """\
def refund(order_id):
    return order_id
"""

AUDIT = """\
def write_audit(event):
    return {"event": event}
"""

NOTIFY = """\
def send_receipt(order_id):
    return order_id


def provision_license(order_id):
    return order_id
"""

CONFTEST = """\
import pytest


class StubClient:
    def get(self, path, **kw):
        return path

    def post(self, path, **kw):
        return path

    def delete(self, path, **kw):
        return path


@pytest.fixture
def client():
    return StubClient()


@pytest.fixture
def cart_items():
    from shop.pricing import Cart

    return Cart([1, 2])


@pytest.fixture
def total_value():
    from shop.pricing import compute_total

    return compute_total([1])


@pytest.fixture(autouse=True)
def _always():
    from shop import audit  # noqa: F401  (autouse: must NOT link every test to audit.py)
"""

TEST_PRICING = """\
import pytest

from shop.pricing import Cart, apply_discount, compute_total


def test_total():
    assert compute_total([1, 2, 3]) == 6


@pytest.mark.parametrize("pct", [10, 20])
def test_discount(pct):
    assert apply_discount(100, pct) < 100


def test_cart_total():
    assert Cart([5]).total() == 5


def test_via_fixture(cart_items):
    assert cart_items.items == [1, 2]


def test_guard():
    with pytest.raises(ValueError):
        apply_discount(10, 99)


def test_uses_total_fixture(total_value):
    assert total_value == 1
"""

TEST_API = """\
def test_create_order_route(client):
    assert client.post("/v1/orders", json={})


def test_get_order_route(client):
    order_id = 7
    assert client.get(f"/v1/orders/{order_id}")


def test_wrong_verb(client):
    assert client.delete("/v1/orders")
"""

TEST_MISC = """\
from unittest import mock

import shop.audit
from shop import pricing


def test_unrelated():
    assert 1 + 1 == 2


def test_import_only_cited():
    assert True


def test_patched_total():
    with mock.patch("shop.pricing.compute_total", return_value=3):
        assert pricing.compute_total([1]) == 3


def test_provision_license_flow():
    assert True


def test_reference_only():
    func = pricing.compute_total
    assert func is not None


def _total_of_one():
    from shop.pricing import compute_total

    return compute_total([1])


def test_helper_reach():
    assert _total_of_one() == 1
"""

SCENARIO = """\
async def run(client):
    await client.post("/v1/orders", json={})
"""

REGISTER = """\
- id: FIN-01
  score: 20
  description: totals
  implementation:
    - src/shop/pricing.py::compute_total
  covering_tests:
    - "pytest:tests/test_pricing.py::test_total"
- id: FIN-02
  score: 15
  description: order creation route
  implementation:
    - src/shop/api.py::create_order
  covering_tests:
    - "pytest:tests/test_api.py::test_create_order_route"
    - "functional:checkout_flow"
- id: FIN-03
  score: 18
  description: refunds, no test at all
  implementation:
    - src/shop/refund.py::refund
  covering_tests: []
- id: AUD-01
  score: 14
  description: audit citation that does not execute the code
  implementation:
    - src/shop/audit.py::write_audit
  covering_tests:
    - "pytest:tests/test_misc.py::test_unrelated"
    - "pytest:tests/test_gone.py::test_missing"
- id: OPS-01
  score: 5
  description: below the gate
  implementation:
    - src/shop/pricing.py::apply_discount
  covering_tests: []
- id: SEC-01
  score: 16
  description: implementation reference that no longer exists
  implementation:
    - src/shop/deps.py::require_service_key
  covering_tests: []
- id: FIN-04
  score: 13
  description: cart, cited by a parametrized test base name
  implementation:
    - src/shop/pricing.py::Cart.total
  covering_tests:
    - "pytest:tests/test_pricing.py::test_discount"
- id: SEC-02
  score: 12
  description: provisioning, reachable only by a test with a matching name
  implementation:
    - src/shop/notify.py::provision_license
  covering_tests: []
"""


def config_text() -> str:
    python = json.dumps(sys.executable)
    return f"""\
schema_version = 1

[project]
name = "Shop"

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
description = "unit tests"

[[layers]]
name = "validation"
prefix = "functional:"
kind = "manifest"
root = "."
command = [{python}, "-c", "print('checkout_flow')"]
source = "inline manifest"
description = "scenarios"

[report]
exception_markers = []
"""


FILES = {
    "src/shop/__init__.py": "",
    "src/shop/pricing.py": PRICING,
    "src/shop/api.py": API,
    "src/shop/main.py": MAIN,
    "src/shop/refund.py": REFUND,
    "src/shop/audit.py": AUDIT,
    "src/shop/notify.py": NOTIFY,
    "tests/conftest.py": CONFTEST,
    "tests/test_pricing.py": TEST_PRICING,
    "tests/test_api.py": TEST_API,
    "tests/test_misc.py": TEST_MISC,
    "scenarios/checkout_flow.py": SCENARIO,
    "vv/risk_register.yaml": REGISTER,
    "riskrated.toml": "",
}


def write_project(root: Path, overrides: dict[str, str] | None = None) -> Path:
    files = dict(FILES)
    files["riskrated.toml"] = config_text()
    files.update(overrides or {})
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root / "riskrated.toml"
