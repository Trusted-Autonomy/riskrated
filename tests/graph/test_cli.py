"""`rr graph build|callers|reach` on a tiny invented project in a temp folder."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.graph.cli import main

from ..conftest import config_text

FILES = {
    "svc/__init__.py": "",
    "svc/logic.py": "def compute():\n    return step()\ndef step():\n    return 1\n",
    "svc/routes/home.py": "from svc.logic import compute\ndef index():\n    return compute()\n",
    "svc/cli.py": "from svc.logic import step\ndef main():\n    step()\n",
    "tests/test_logic.py": "from svc.logic import step\ndef test_step():\n    step()\n",
    "pyproject.toml": '[project]\nname = "svc"\n[project.scripts]\nsvc = "svc.cli:main"\n',
    "node_modules/dep/index.js": "function dep() {}\n",
}


ROUTES = '\n[routes]\nglobs = ["svc/routes/*.py"]\nsecurity_domains = ["SEC"]\n'


def project(tmp_path: Path, config: str | None = None) -> Path:
    for rel, text in FILES.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    if config is not None:
        (tmp_path / "riskrated.toml").write_text(config, encoding="utf-8")
    return tmp_path


def run(*args: str) -> int:
    return main(list(args))


def test_build_writes_the_graph_under_riskrated_and_skips_vendored_folders(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = project(tmp_path)
    assert run("build", "--root", str(root), "--languages", "python") == 0
    out = capsys.readouterr().out
    assert "experimental" in out
    data = json.loads((root / ".riskrated" / "code-graph.json").read_text())
    assert not any(d["path"].startswith("node_modules") for d in data["definitions"])
    assert data["stats"]["files"] == 5
    entry = {d["id"]: d["entry"][0]["kind"] for d in data["definitions"] if d["entry"]}
    assert entry == {"svc/cli.py::main": "console-script"}  # no config, so no route-file entries


def test_building_twice_gives_byte_identical_files_and_ignores_its_own_output(
    tmp_path: Path,
) -> None:
    root = project(tmp_path)
    graph = root / ".riskrated" / "code-graph.json"
    assert run("build", "--root", str(root), "--languages", "python") == 0
    first = graph.read_bytes()
    assert run("build", "--root", str(root), "--languages", "python") == 0
    assert graph.read_bytes() == first


def test_the_config_gives_route_globs_so_route_files_become_entry_points(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = project(tmp_path, config_text(extra=ROUTES))
    assert run("build", "--root", str(root), "--languages", "python") == 0
    capsys.readouterr()
    assert run("reach", "svc/logic.py::step", "--root", str(root), "--json") == 0
    rows = json.loads(capsys.readouterr().out)["rows"]
    assert {(r["id"], r["depth"]) for r in rows} == {
        ("svc/routes/home.py::index", 2), ("svc/cli.py::main", 1),
    }
    kinds = {r["id"]: r["entry"][0]["kind"] for r in rows}
    assert kinds == {
        "svc/routes/home.py::index": "route-file",
        "svc/cli.py::main": "console-script",
    }


def test_callers_prints_depth_label_chain_and_can_drop_tests(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = project(tmp_path)
    run("build", "--root", str(root), "--languages", "python")
    capsys.readouterr()
    assert run("callers", "svc/logic.py::step", "--root", str(root), "--depth", "2") == 0
    out = capsys.readouterr().out
    assert "depth 1  imported" in out and "svc/logic.py::compute" in out
    assert "tests/test_logic.py::test_step (test)" in out
    assert run("callers", "step", "--root", str(root), "--no-tests") == 0
    assert "test_step" not in capsys.readouterr().out


def test_a_bare_name_that_matches_two_definitions_is_refused_with_the_choices(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = project(tmp_path)
    (root / "svc" / "other.py").write_text("def step():\n    return 2\n")
    run("build", "--root", str(root), "--languages", "python")
    capsys.readouterr()
    assert run("callers", "step", "--root", str(root)) == 2
    err = capsys.readouterr().err
    assert "matches 2 definitions" in err
    assert "svc/logic.py::step" in err and "svc/other.py::step" in err


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["callers", "step", "--labels", "guess"], "unknown label"),
        (["callers", "nothing_here"], "no definition matches"),
        (["callers", "step", "--depth", "0"], "depth must be 1 or more"),
    ],
)
def test_bad_query_input_is_an_error_not_a_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], args: list[str], message: str
) -> None:
    root = project(tmp_path)
    run("build", "--root", str(root), "--languages", "python")
    capsys.readouterr()
    assert run(*args, "--root", str(root)) == 2
    assert message in capsys.readouterr().err


def test_a_query_without_a_graph_file_says_to_build_first(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("callers", "step", "--root", str(tmp_path)) == 2
    assert "run `rr graph build` first" in capsys.readouterr().err


def test_an_unknown_language_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run("build", "--root", str(tmp_path), "--languages", "cobol") == 2
    assert "--languages" in capsys.readouterr().err


def test_rr_dispatches_the_graph_family(tmp_path: Path) -> None:
    from riskrated.cli import main as rr

    root = project(tmp_path)
    assert rr(["graph", "build", "--root", str(root), "--languages", "python"]) == 0
    assert (root / ".riskrated" / "code-graph.json").is_file()
