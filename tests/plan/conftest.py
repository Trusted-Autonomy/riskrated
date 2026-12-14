"""Fixtures: the mapping tests' shop project plus two guard decisions, one `rr map` run, and
helpers to run the plan commands and to hand-edit a plan the way a user would."""

from __future__ import annotations

import hashlib
import json
import shutil
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from riskrated.plan.cli import main as plan_main
from riskrated.standards.yamlio import dump_yaml, load_strict_yaml
from tests.mapping.conftest import run_map
from tests.mapping.fixture_project import REGISTER, write_project

AUTH = """\
def require_key(key, allowed, active):
    if key not in allowed or not active:
        raise PermissionError("denied")
    return True


def grant_access(role, owner):
    if role != "admin" and not owner:
        raise PermissionError("denied")
    return True
"""

AUTH_ROW = """\
- id: AUTH-01
  score: 20
  description: access grant, no test at all
  implementation:
    - src/shop/auth.py::grant_access
  covering_tests: []
"""

Data = dict[str, Any]


@dataclass
class Env:
    root: Path
    config: Path
    map_path: Path  # static `rr map` result plus decision entries (see _with_decisions)
    plain_map: Path  # the unmodified static `rr map` result
    out: Path

    @property
    def register(self) -> Path:
        return self.root / "vv" / "risk_register.yaml"

    def project_args(self, *, with_map: bool = True) -> list[str]:
        args = ["--config", str(self.config), "--root", str(self.root), "--decisions-root", "src"]
        if with_map:
            args += ["--map", str(self.map_path)]
        return args


def _with_decisions(doc: Data) -> Data:
    """Add decision entries the way `rr map --lock` would: neither guard has a test."""
    out = json.loads(json.dumps(doc))
    out["decisions"] = [
        {
            "id": "shop/auth.py::require_key::1",
            "static_tests_total": 0,
            "dynamic_reached_by_passing_tests": 0,
            "rows": [],
            "requirement_ids": [],
        },
        {
            "id": "shop/auth.py::grant_access::1",
            "static_tests_total": 0,
            "dynamic_reached_by_passing_tests": 0,
            "rows": ["AUTH-01"],
            "requirement_ids": [],
        },
    ]
    return out


@pytest.fixture(scope="session")
def built(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    root = tmp_path_factory.mktemp("shop")
    write_project(
        root,
        {"src/shop/auth.py": AUTH, "vv/risk_register.yaml": REGISTER + AUTH_ROW},
    )
    run = run_map(root, root / ".rrmap")
    assert run.rc == 0, run.doc
    return root, root / ".rrmap" / "test-mapping.json"


@pytest.fixture
def env(built: tuple[Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Env:
    src_root, src_map = built
    root = tmp_path / "shop"
    shutil.copytree(src_root, root, ignore=shutil.ignore_patterns(".rrmap"))
    doc = json.loads(src_map.read_text(encoding="utf-8"))
    plain = tmp_path / "map-plain.json"
    plain.write_text(json.dumps(doc), encoding="utf-8")
    withdec = tmp_path / "map-decisions.json"
    withdec.write_text(json.dumps(_with_decisions(doc)), encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    return Env(root, root / "riskrated.toml", withdec, plain, tmp_path / "out")


def recommend(env: Env, out: Path, *extra: str, with_map: bool = True) -> int:
    return plan_main(
        ["recommend", "--standard", "nist-ssdf", *env.project_args(with_map=with_map),
         "--out", str(out), *extra]
    )  # fmt: skip


@pytest.fixture
def plan_path(env: Env) -> Path:
    path = env.out.parent / "riskrated.plan.yaml"
    assert recommend(env, path) == 0
    return path


def edit_plan(path: Path, fn: Callable[[Data], None]) -> None:
    """Edit the plan like a user would: change the parsed document and write it back."""
    data = load_strict_yaml(path)
    fn(data)
    path.write_text(dump_yaml(data), encoding="utf-8")


def clause(data: Data, clause_id: str) -> Data:
    return next(c for c in data["clauses"] if c["id"] == clause_id)


def action_of(data: Data, clause_id: str, kind: str, priority: str | None = None) -> Data:
    return next(
        a
        for a in clause(data, clause_id)["actions"]
        if a["kind"] == kind and (priority is None or a["priority"] == priority)
    )


def all_actions(data: Data, kind: str) -> list[Data]:
    return [a for c in data["clauses"] for a in c["actions"] if a["kind"] == kind]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_digest(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): sha256_file(p)
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


@pytest.fixture
def tmp_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.chdir(tmp_path)
    yield tmp_path
