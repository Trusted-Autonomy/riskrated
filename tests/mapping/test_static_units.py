"""Static mapper unit tests: one small project per case, no pytest run, no execution."""

from __future__ import annotations

from pathlib import Path

import pytest

from riskrated.mapping.model import Link
from riskrated.mapping.pyindex import ProjectIndex
from riskrated.mapping.routes import build_routes
from riskrated.mapping.static import StaticMapper

LIB = """\
def helper(x):
    return x


def other(x):
    return x


class Box:
    def open(self):
        return self.close()

    def close(self):
        return 1
"""


def build(tmp_path: Path, files: dict[str, str]) -> tuple[ProjectIndex, StaticMapper]:
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    index = ProjectIndex(tmp_path)
    index.add_tree("src", is_source=True)
    index.add_tree("tests", is_source=False)
    index.finalize(("src",))
    src = sorted(f for f, i in index.files.items() if i.is_source)
    return index, StaticMapper(index, build_routes(index, src))


def links_of(
    tmp_path: Path, files: dict[str, str], fn: str = "test_x"
) -> dict[tuple[str, str], Link]:
    index, mapper = build(tmp_path, files)
    got = mapper.links_for([(("tests/test_a.py", fn), "body")], "tests/test_a.py")
    assert not index.failures
    out: dict[tuple[str, str], Link] = {}
    for lk in got:
        key = (lk.file, lk.qual)
        if key not in out or lk.kind == "direct-call":
            out[key] = lk
    return out


def test_from_import_call(tmp_path: Path) -> None:
    got = links_of(
        tmp_path,
        {
            "src/lib.py": LIB,
            "tests/test_a.py": "from lib import helper\n\ndef test_x():\n    helper(1)\n",
        },
    )
    assert got[("src/lib.py", "helper")].kind == "direct-call"
    assert got[("src/lib.py", "helper")].strength == "strong"
    assert ("src/lib.py", "other") not in got


@pytest.mark.parametrize(
    "header,call",
    [
        ("import lib", "lib.helper(1)"),
        ("import lib as L", "L.helper(1)"),
        ("from lib import helper as h", "h(1)"),
        ("from lib import helper", "helper(1)"),
    ],
)
def test_import_styles_resolve_to_the_same_symbol(tmp_path: Path, header: str, call: str) -> None:
    got = links_of(
        tmp_path,
        {"src/lib.py": LIB, "tests/test_a.py": f"{header}\n\ndef test_x():\n    {call}\n"},
    )
    assert got[("src/lib.py", "helper")].kind == "direct-call"


def test_package_relative_and_reexported_names(tmp_path: Path) -> None:
    got = links_of(
        tmp_path,
        {
            "src/pkg/__init__.py": "from .impl import work\n",
            "src/pkg/impl.py": "def work():\n    return 1\n",
            "tests/test_a.py": "from pkg import work\n\ndef test_x():\n    work()\n",
        },
    )
    assert got[("src/pkg/impl.py", "work")].kind == "direct-call"


def test_method_call_on_a_local_instance(tmp_path: Path) -> None:
    got = links_of(
        tmp_path,
        {
            "src/lib.py": LIB,
            "tests/test_a.py": (
                "from lib import Box\n\ndef test_x():\n    b = Box()\n    b.open()\n"
            ),
        },
    )
    assert got[("src/lib.py", "Box.open")].kind == "direct-call"
    # Box.open calls self.close(): reached only transitively
    assert got[("src/lib.py", "Box.close")].kind == "transitive-call"
    assert got[("src/lib.py", "Box.close")].strength == "weak"


def test_method_call_on_a_constructed_instance(tmp_path: Path) -> None:
    got = links_of(
        tmp_path,
        {
            "src/lib.py": LIB,
            "tests/test_a.py": "from lib import Box\n\ndef test_x():\n    Box().close()\n",
        },
    )
    assert got[("src/lib.py", "Box.close")].strength == "strong"


def test_reference_without_call_is_weak(tmp_path: Path) -> None:
    got = links_of(
        tmp_path,
        {
            "src/lib.py": LIB,
            "tests/test_a.py": "import lib\n\ndef test_x():\n    f = lib.helper\n    assert f\n",
        },
    )
    assert (got[("src/lib.py", "helper")].kind, got[("src/lib.py", "helper")].strength) == (
        "reference",
        "weak",
    )


@pytest.mark.parametrize(
    "patch",
    [
        'mock.patch("lib.helper")',
        'mock.patch.object(lib, "helper")',
    ],
)
def test_patching_a_symbol_downgrades_its_call(tmp_path: Path, patch: str) -> None:
    got = links_of(
        tmp_path,
        {
            "src/lib.py": LIB,
            "tests/test_a.py": (
                "from unittest import mock\nimport lib\n\n"
                f"def test_x():\n    with {patch}:\n        lib.helper(1)\n"
            ),
        },
    )
    assert got[("src/lib.py", "helper")].strength == "weak"


def test_monkeypatch_setattr_downgrades(tmp_path: Path) -> None:
    got = links_of(
        tmp_path,
        {
            "src/lib.py": LIB,
            "tests/test_a.py": (
                "import lib\n\ndef test_x(monkeypatch):\n"
                '    monkeypatch.setattr(lib, "helper", lambda x: 0)\n    lib.helper(1)\n'
            ),
        },
    )
    assert got[("src/lib.py", "helper")].strength == "weak"


def test_fixture_and_helper_reach(tmp_path: Path) -> None:
    index, mapper = build(
        tmp_path,
        {
            "src/lib.py": LIB,
            "tests/test_a.py": (
                "from lib import helper, other\n\n"
                "def fixture_fn():\n    return helper(1)\n\n"
                "def test_x():\n    return other(1)\n"
            ),
        },
    )
    got = mapper.links_for(
        [(("tests/test_a.py", "test_x"), "body"), (("tests/test_a.py", "fixture_fn"), "fixture")],
        "tests/test_a.py",
    )
    by = {lk.qual: lk for lk in got if lk.kind == "direct-call"}
    assert (by["other"].strength, by["other"].reach) == ("strong", "body")
    assert (by["helper"].strength, by["helper"].reach) == ("medium", "fixture")


def test_name_heuristic_needs_two_tokens_and_is_the_lowest_strength(tmp_path: Path) -> None:
    index, mapper = build(
        tmp_path,
        {
            "src/lib.py": "def provision_license(x):\n    return x\n\ndef run(x):\n    return x\n",
            "tests/test_a.py": (
                "def test_provision_license_ok():\n    pass\n\ndef test_run():\n    pass\n"
            ),
        },
    )
    hits = mapper.heuristic_links("tests/test_a.py", "test_provision_license_ok")
    assert [(h.qual, h.kind, h.strength) for h in hits] == [
        ("provision_license", "name-heuristic", "heuristic")
    ]
    assert mapper.heuristic_links("tests/test_a.py", "test_run") == []


# ---------------------------------------------------------------- routes

API = """\
from fastapi import APIRouter

router = APIRouter(prefix="/orders")


@router.post("")
async def create(payload):
    return 1


@router.get("/{order_id}")
async def get_one(order_id):
    return 1


@router.get("/export")
async def export():
    return 1
"""

APP = """\
from fastapi import FastAPI

from shop import api

app = FastAPI()
app.include_router(api.router, prefix="/v1")
"""


def routes_of(tmp_path: Path) -> dict[str, str]:
    return {
        "src/shop/__init__.py": "",
        "src/shop/api.py": API,
        "src/shop/app.py": APP,
    }


@pytest.mark.parametrize(
    "call,expected",
    [
        ('client.post("/v1/orders")', "create"),
        ('client.get(f"/v1/orders/{oid}")', "get_one"),
        ('client.get("/v1/orders/42")', "get_one"),
        ('client.get("/v1/orders/export")', "export"),
        ('client.request("GET", "/v1/orders/7")', "get_one"),
    ],
)
def test_route_match(tmp_path: Path, call: str, expected: str) -> None:
    files = routes_of(tmp_path) | {
        "tests/test_a.py": f"def test_x(client):\n    oid = 1\n    {call}\n"
    }
    got = links_of(tmp_path, files)
    assert got[("src/shop/api.py", expected)].kind == "route-match"
    assert got[("src/shop/api.py", expected)].strength == "strong"


@pytest.mark.parametrize(
    "call",
    [
        'client.delete("/v1/orders")',  # wrong verb
        'client.post("/orders")',  # missing mount prefix
        'client.post("/v2/orders")',
        "client.post(url)",  # not statically known
    ],
)
def test_route_non_matches(tmp_path: Path, call: str) -> None:
    files = routes_of(tmp_path) | {"tests/test_a.py": f"def test_x(client, url):\n    {call}\n"}
    got = links_of(tmp_path, files)
    assert not [lk for lk in got.values() if lk.kind == "route-match"]


def test_route_literal_beats_parameter_segment(tmp_path: Path) -> None:
    files = routes_of(tmp_path) | {
        "tests/test_a.py": 'def test_x(client):\n    client.get("/v1/orders/export")\n'
    }
    got = links_of(tmp_path, files)
    assert ("src/shop/api.py", "get_one") not in got or got[
        ("src/shop/api.py", "get_one")
    ].strength != "strong"


def test_route_match_follows_constants(tmp_path: Path) -> None:
    files = routes_of(tmp_path) | {
        "tests/test_a.py": (
            'BASE = "/v1"\n\ndef test_x(client):\n    client.post(BASE + "/orders")\n'
        )
    }
    got = links_of(tmp_path, files)
    assert got[("src/shop/api.py", "create")].kind == "route-match"


def test_unmounted_router_still_matches_at_lower_strength(tmp_path: Path) -> None:
    files = {
        "src/shop/__init__.py": "",
        "src/shop/api.py": API,
        "tests/test_a.py": 'def test_x(client):\n    client.post("/orders")\n',
    }
    got = links_of(tmp_path, files)
    hit = got[("src/shop/api.py", "create")]
    assert hit.kind == "route-match" and hit.strength in ("medium", "weak")


def test_syntax_error_is_reported_not_skipped(tmp_path: Path) -> None:
    index, _ = build(
        tmp_path,
        {"src/lib.py": "def broken(:\n", "tests/test_a.py": "def test_x():\n    pass\n"},
    )
    assert [f for f, _ in index.failures] == ["src/lib.py"]
    assert "src/lib.py" not in index.files


def test_missing_file_is_reported(tmp_path: Path) -> None:
    index = ProjectIndex(tmp_path)
    assert index.add_file("src/nope.py", is_source=True) is None
    assert index.failures and index.failures[0][0] == "src/nope.py"
