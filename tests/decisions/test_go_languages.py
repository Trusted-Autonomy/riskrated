"""Go on the language registry: registration, CLI enabling, the unanalysed notice, a two-language
lock that round-trips, and that `rr trace` no longer answers 'no tracer' for Go."""

from __future__ import annotations

import importlib
import json
from pathlib import Path
from typing import Any

import pytest

from riskrated.cli import main as rr_main
from riskrated.decisions import analyzer_go
from riskrated.decisions import languages as langs
from riskrated.decisions.lockfile import LOCK_FILENAME
from riskrated.tracing import tracers

PY_SRC = "def gate(a, b):\n    if a and b:\n        return 1\n    return 0\n"
GO_SRC = "package p\n\nfunc Gate(a, b bool) bool {\n\treturn a && b\n}\n"

go = pytest.mark.skipif(
    analyzer_go.grammar_version() is None, reason="install the go extra: uv sync --extra go"
)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    (tmp_path / "a.py").write_text(PY_SRC, encoding="utf-8")
    (tmp_path / "b.go").write_text(GO_SRC, encoding="utf-8")
    return tmp_path


def _decisions(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = rr_main(["scan", "decisions", *argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_go_is_registered_with_its_analyzer_id_and_a_tracer() -> None:
    support = langs.get("go")
    assert support.analyzer_id == "go-ts-v1"
    assert support.extensions == (".go",)
    assert support.separator == "."
    assert langs.get_by_path("pkg/x_test.go") is support
    assert "go" in langs.known()
    assert tracers.get("go") is not None


@go
def test_grammar_provenance_comes_from_installed_metadata() -> None:
    from importlib import metadata

    assert langs.get("go").grammar == f"tree-sitter-go {metadata.version('tree-sitter-go')}"


@go
def test_default_scan_reports_go_as_not_enabled_and_the_flag_reads_it(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _decisions(capsys, str(tree))
    assert code == 0 and "a.py::gate::1" in out and "b.go" not in out
    assert "1 source files not analysed: go (1): language not enabled (add to --languages)" in out
    code, out, _ = _decisions(capsys, str(tree), "--languages", "go")
    assert code == 0 and "b.go::Gate::1" in out and "a.py" not in out
    assert "go (" not in out and "python (1): language not enabled" in out


@go
def test_go_decisions_of_a_scan_in_json_carry_form_and_language(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _decisions(capsys, str(tree), "--languages", "go", "--format", "json")
    payload = json.loads(out)
    assert code == 0
    (entry,) = payload["decisions"]
    assert entry["id"] == "b.go::Gate::1" and entry["language"] == "go"
    assert entry["form"] == "return"


@go
def test_a_syntax_error_is_a_parse_failure_with_exit_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "bad.go").write_text("package p\nfunc f(a bool) bool { return a && }\n")
    code, _, err = _decisions(capsys, str(tmp_path), "--languages", "go")
    assert code == 1 and "PARSE FAILURE" in err and "bad.go" in err


@go
def test_cli_update_then_check_round_trips_a_two_language_lock(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = str(tree)
    common = ["--languages", "python,go"]
    assert rr_main(["scan", "--update", root, "--reviewer", "t", *common]) == 0
    lock = json.loads((tree / LOCK_FILENAME).read_text(encoding="utf-8"))
    assert lock["config"]["analyzers"] == {"go": "go-ts-v1", "python": "python-ast-v3"}
    assert lock["config"]["grammars"]["go"].startswith("tree-sitter-go ")
    assert {e["language"] for e in lock["decisions"]} == {"python", "go"}
    capsys.readouterr()
    assert rr_main(["scan", "--check", root, *common]) == 0
    # the same lock checked without go is a finding, not a pass
    assert rr_main(["scan", "--check", root, "--languages", "python"]) == 1
    assert "language go" in capsys.readouterr().out


@go
def test_editing_a_go_condition_is_drift(tree: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = str(tree)
    common = ["--languages", "go"]
    assert rr_main(["scan", "--update", root, "--reviewer", "t", *common]) == 0
    capsys.readouterr()
    (tree / "b.go").write_text(GO_SRC.replace("a && b", "a || b"), encoding="utf-8")
    assert rr_main(["scan", "--check", root, *common]) == 1
    assert "b.go::Gate::1" in capsys.readouterr().out


@go
def test_tracing_go_is_not_refused_as_having_no_tracer(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert tracers.get("go") is not None
    assert rr_main(["scan", "--update", str(tree), "--reviewer", "t", "--languages", "go"]) == 0
    capsys.readouterr()
    code = rr_main(["trace", "run", "--language", "go", "--project", str(tree)])
    err = capsys.readouterr().err
    # The tree is not a Go module (no go.mod) or has no `go`: refused for that, not for a
    # missing tracer.
    assert code == 2
    assert "no tracer for go" not in err
    assert "go.mod" in err or "go executable" in err


def test_missing_go_grammar_fails_closed_with_exit_2(
    tree: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    real = importlib.import_module

    def no_ts(name: str, *a: Any, **k: Any) -> Any:
        if name.startswith("tree_sitter"):
            raise ImportError(name)
        return real(name, *a, **k)

    monkeypatch.setattr(analyzer_go, "_PARSER", None)
    monkeypatch.setattr(analyzer_go.importlib, "import_module", no_ts)
    code, _, err = _decisions(capsys, str(tree), "--languages", "python,go")
    assert code == 2 and "riskrated[go]" in err
