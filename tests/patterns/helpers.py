"""Shared helpers: apply the shipped pack into a tempdir, wire it to the fake app, run it."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from riskrated.cli import main

PACK = "cross-tenant-object-auth"
TESTS_FILE = "test_rr_pattern_cross_tenant_object_auth.py"
FAKEAPP = Path(__file__).with_name("fakeapp.py")

WIRED_CONFTEST = """\
import json
import pathlib

import pytest
from fakeapp import FakeApp


@pytest.fixture
def app():
    flaws = json.loads((pathlib.Path(__file__).parent / "flaws.json").read_text())
    return FakeApp(**flaws)


@pytest.fixture
def tenant_client(app):
    return lambda name: app.client(name)


@pytest.fixture
def license_of_a(app):
    return app.create("account_a")


@pytest.fixture
def license_of_b(app):
    return app.create("account_b")


@pytest.fixture
def state_probe(app):
    return lambda resource, object_id: app.snapshot(object_id)
"""


def example_spec_text(capsys: pytest.CaptureFixture[str]) -> str:
    assert main(["pattern", "show", PACK, "--example"]) == 0
    return capsys.readouterr().out


def run_rr(*argv: str) -> int:
    return main(list(argv))


@dataclass
class Outcome:
    passed: set[str] = field(default_factory=set)
    failed: dict[str, str] = field(default_factory=dict)  # base test name -> failure messages
    errored: dict[str, str] = field(default_factory=dict)
    returncode: int = 0
    stdout: str = ""

    def failed_names(self) -> set[str]:
        return set(self.failed)


def wire(directory: Path, flaws: dict[str, Any] | None = None) -> None:
    """Replace the stub conftest with a wired one backed by the fake app, with these flaws."""
    shutil.copy(FAKEAPP, directory / "fakeapp.py")
    (directory / "conftest.py").write_text(WIRED_CONFTEST, encoding="utf-8")
    (directory / "flaws.json").write_text(json.dumps(flaws or {}), encoding="utf-8")


def pytest_in(directory: Path, *extra: str) -> Outcome:
    """Run pytest in a CHILD process over `directory` (never in this process)."""
    xml_path = directory / "junit.xml"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTEST_", "COV_"))}
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q", "--no-header",
         f"--junitxml={xml_path}", *extra, str(directory)],
        cwd=directory, env=env, capture_output=True, text=True, timeout=240, check=False,
    )  # fmt: skip
    out = Outcome(returncode=proc.returncode, stdout=proc.stdout + proc.stderr)
    if not xml_path.is_file():
        return out
    for case in ET.parse(xml_path).getroot().iter("testcase"):
        base = (case.get("name") or "").split("[", 1)[0]
        bad = case.find("failure")
        err = case.find("error")
        if bad is not None:
            out.failed[base] = out.failed.get(base, "") + (bad.get("message") or "") + "\n"
        elif err is not None:
            out.errored[base] = out.errored.get(base, "") + (err.get("message") or "") + "\n"
        elif case.find("skipped") is None:
            out.passed.add(base)
    return out


def apply_and_wire(
    root: Path, spec_text: str, flaws: dict[str, Any] | None = None, *, out_name: str = "tests_out"
) -> Path:
    spec = root / "spec.yaml"
    spec.write_text(spec_text, encoding="utf-8")
    out = root / out_name
    code = run_rr("pattern", "apply", PACK, "--spec", str(spec), "--out", str(out))
    assert code == 0
    wire(out, flaws)
    return out
