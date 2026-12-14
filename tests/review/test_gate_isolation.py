"""Rule 1: nothing in the gate path reads the review sidecar, or even imports the review code."""

from __future__ import annotations

import ast
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

import riskrated
from riskrated.cli import main

from .conftest import Spy, answers, review_row, tid

SRC = Path(riskrated.__file__).parent

# The only places outside riskrated/review that may name it, and exactly what they import:
# config reads the `[review]` table through the leaf settings module; the CLI dispatcher imports
# the review command lazily, when the user typed `rr review`; the optional draft domain check
# reuses the Decider client, its question schema and the loopback URL rule; `rr draft groom`
# reuses the client and the question schema (draft is itself not imported by any gate, see
# tests/draft/test_boundary.py).
ALLOWED = {
    ("draft/groom.py", "riskrated.review.backend"),
    ("draft/groom_bank.py", "riskrated.review.questions"),
    ("draft/domaincheck.py", "riskrated.review.backend"),
    ("draft/domaincheck.py", "riskrated.review.questions"),
    ("draft/domaincheck.py", "riskrated.review.settings"),
    ("config.py", "riskrated.review.settings"),
    ("cli.py", "riskrated.review.cli"),
}


def _review_imports(path: Path) -> set[str]:
    package = ".".join(path.relative_to(SRC.parent).with_suffix("").parts[:-1])
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                parts = package.split(".")
                parts = parts[: len(parts) - (node.level - 1)]
                base = ".".join([*parts, *([base] if base else [])])
            names = [base]
            if base == "riskrated":  # `from riskrated import review`
                names += [f"riskrated.{a.name}" for a in node.names]
        elif isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        else:
            continue
        found.update(
            n for n in names if n == "riskrated.review" or n.startswith("riskrated.review.")
        )
    return found


def test_only_the_config_loader_and_the_dispatcher_import_the_review_package() -> None:
    seen: set[tuple[str, str]] = set()
    for path in sorted(SRC.rglob("*.py")):
        if "review" in path.relative_to(SRC).parts[:1]:
            continue
        rel = path.relative_to(SRC).as_posix()
        seen.update((rel, name) for name in _review_imports(path))
    assert seen == ALLOWED


def test_loading_a_config_and_importing_every_gate_never_loads_the_model_facing_modules(
    tmp_path: Path,
) -> None:
    code = (
        "import sys, importlib\n"
        "for m in ('riskrated.cli','riskrated.config','riskrated.gates','riskrated.reports',\n"
        "          'riskrated.assurance.cli','riskrated.plan.cli','riskrated.decisions.cli',\n"
        "          'riskrated.standards.cli','riskrated.mapping.cli','riskrated.vvtags.cli',\n"
        "          'riskrated.datamap.cli','riskrated.tracing.cli'):\n"
        "    importlib.import_module(m)\n"
        "print(sorted(m for m in sys.modules if m.startswith('riskrated.review')))\n"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, cwd=tmp_path, check=True
    ).stdout.strip()
    assert out == "['riskrated.review', 'riskrated.review.settings']"


@pytest.mark.parametrize("gate", ["coverage", "trace"])
def test_gate_output_and_exit_code_are_identical_with_and_without_a_sidecar(
    review_project: Callable[..., Path], spy: Callable[..., Spy], gate: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg = review_project([review_row(tid("test_x.py::test_alpha"), "functional:scenario_a")])
    argv = ["check", gate, "--config", str(cfg), "--allow-missing-run"]

    def gate_result() -> tuple[int, str, str]:
        code = main(argv)
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    without = gate_result()
    sidecar_path = cfg.parent / ".riskrated" / "review.json"
    assert not sidecar_path.exists()

    spy(table=answers(False, "no_meaningful_assertion", False))  # the worst possible verdict
    assert main(["review", "tests", "--config", str(cfg)]) == 0
    capsys.readouterr()
    assert sidecar_path.exists()
    with_good = gate_result()
    assert with_good == without

    sidecar_path.write_text("this is not even JSON")  # a hostile or corrupt sidecar changes nothing
    assert gate_result() == without
    sidecar_path.unlink()
    assert gate_result() == without
