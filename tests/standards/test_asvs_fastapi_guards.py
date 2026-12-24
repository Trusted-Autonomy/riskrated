"""`asvsdauthz.routes-guarded` reads FastAPI dependencies as access checks. Fixtures are invented."""
# ruff: noqa: E501  (each fixture is a one-line source string)

from __future__ import annotations

from pathlib import Path

from riskrated.standards import monitors
from riskrated.standards.monitorkit.run import EVIDENCE, FINDING, Outcome, scan_rule

HEAD = "from fastapi import APIRouter, Depends, FastAPI, Security\nfrom typing import Annotated\n\n"


def run(tree: dict[str, str], root: Path, rule_id: str = "asvsdauthz.routes-guarded") -> Outcome:
    rule = monitors.get(rule_id)
    assert rule is not None
    for rel, text in tree.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return scan_rule(rule, {}, root, sorted(tree))


def test_a_per_route_dependency_with_a_capability_name_guards_the_route(tmp_path: Path) -> None:
    src = (
        HEAD
        + "app = FastAPI()\n\n\n"
        + "@app.get('/widgets', dependencies=[Depends(needs_capability('widgets.read'))])\n"
        + "def listing():\n    return []\n\n\n"
        + "@app.get('/gadgets')\n"
        + "def gadgets(who=Depends(verify_caller)):\n    return []\n\n\n"
        + "@app.get('/gizmos')\n"
        + "def gizmos(who: Annotated[str, Depends(require_scope)]):\n    return []\n\n\n"
        + "@app.get('/things')\n"
        + "def things(who=Security(read_things, scopes=['things'])):\n    return []\n"
    )
    assert run({"api.py": src}, tmp_path).result == EVIDENCE


def test_a_router_level_dependency_guards_its_routes_only(tmp_path: Path) -> None:
    src = (
        HEAD
        + "guarded = APIRouter(dependencies=[Depends(require_capability('admin'))])\n"
        + "open_router = APIRouter()\n\n\n"
        + "@guarded.get('/reports')\ndef reports():\n    return []\n\n\n"
        + "@open_router.get('/exports')\ndef exports():\n    return []\n"
    )
    out = run({"api.py": src}, tmp_path)
    assert out.result == FINDING
    assert [f.text().split(": ", 1)[1][:15] for f in out.findings] == ["GET /exports: e"]


def test_include_router_dependencies_guard_in_the_same_file_and_in_another(
    tmp_path: Path,
) -> None:
    routes = (
        HEAD + "router = APIRouter()\n\n\n@router.get('/orders')\ndef orders():\n    return []\n"
    )
    main = (
        HEAD
        + "from app import orders\nfrom app.billing import router as billing_router\n\n"
        + "app = FastAPI()\n"
        + "app.include_router(orders.router, dependencies=[Depends(verify_tenant_scope)])\n"
        + "app.include_router(billing_router, dependencies=[Depends(require_billing)])\n"
    )
    billing = (
        HEAD
        + "router = APIRouter()\n\n\n@router.post('/invoices')\ndef invoices():\n    return 1\n"
    )
    tree = {"app/orders.py": routes, "app/billing.py": billing, "app/main.py": main}
    assert run(tree, tmp_path).result == EVIDENCE


def test_an_unguarded_route_is_a_finding_that_says_to_record_public_by_design(
    tmp_path: Path,
) -> None:
    src = (
        HEAD
        + "app = FastAPI()\n\n\n@app.get('/reports')\ndef reports(db=Depends(get_db)):\n    return []\n"
    )
    out = run({"api.py": src}, tmp_path)
    assert out.result == FINDING
    text = out.findings[0].text()
    assert "GET /reports: reports()" in text
    assert "no access check found: if public by design, record that in the register" in text


def test_an_innocuous_dependency_name_is_not_a_guard_even_on_a_router(tmp_path: Path) -> None:
    src = (
        HEAD
        + "router = APIRouter(dependencies=[Depends(get_db), Depends(get_settings)])\n\n\n"
        + "@router.get('/reports')\ndef reports():\n    return []\n"
    )
    assert run({"api.py": src}, tmp_path).result == FINDING


def test_an_include_without_a_guard_dependency_guards_nothing(tmp_path: Path) -> None:
    routes = (
        HEAD + "router = APIRouter()\n\n\n@router.get('/orders')\ndef orders():\n    return []\n"
    )
    main = (
        HEAD
        + "from app import orders\napp = FastAPI()\n"
        + "app.include_router(orders.router, dependencies=[Depends(get_db)])\n"
    )
    tree = {"app/orders.py": routes, "app/main.py": main}
    assert run(tree, tmp_path).result == FINDING


def test_a_tenant_dependency_counts_as_an_owner_check_on_an_id_lookup(tmp_path: Path) -> None:
    rid = "asvsdauthz.object-lookup-owner-checked"
    body = "    return db.query(Order).filter(Order.id == order_id).first()\n"
    scoped = (
        HEAD
        + f"app = FastAPI()\n\n\n@app.get('/orders/{{order_id}}')\ndef get(order_id: int, t=Depends(get_tenant)):\n{body}"
    )
    plain = (
        HEAD
        + f"app = FastAPI()\n\n\n@app.get('/orders/{{order_id}}')\ndef get(order_id: int, d=Depends(get_db)):\n{body}"
    )
    assert run({"api.py": scoped}, tmp_path, rid).result == EVIDENCE
    assert run({"api.py": plain}, tmp_path, rid).result == FINDING
