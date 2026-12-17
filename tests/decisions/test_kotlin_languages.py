"""Kotlin on the language registry: registration, CLI enabling, scope notes, no tracer, and a
lock that round-trips."""

from __future__ import annotations

import importlib
import json
from pathlib import Path
from typing import Any

import pytest

from riskrated.cli import main as rr_main
from riskrated.decisions import analyzer_kotlin
from riskrated.decisions import languages as langs
from riskrated.decisions.lockfile import LOCK_FILENAME
from riskrated.tracing import tracers

PY_SRC = "def gate(a, b):\n    if a and b:\n        return 1\n    return 0\n"
KT_SRC = "fun gate(a: Boolean, b: Boolean): Boolean {\n    return a && b\n}\n"

kt = pytest.mark.skipif(
    analyzer_kotlin.grammar_version() is None,
    reason="install the kotlin extra: uv sync --extra kotlin",
)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    (tmp_path / "a.py").write_text(PY_SRC, encoding="utf-8")
    (tmp_path / "B.kt").write_text(KT_SRC, encoding="utf-8")
    (tmp_path / "script.kts").write_text("val ok = true && false\n", encoding="utf-8")
    gen = tmp_path / "build" / "gen"
    gen.mkdir(parents=True)
    (gen / "G.kt").write_text(KT_SRC, encoding="utf-8")
    src = tmp_path / "app" / "generated"
    src.mkdir(parents=True)
    (src / "H.kt").write_text(KT_SRC, encoding="utf-8")
    test = tmp_path / "app" / "src" / "test"
    test.mkdir(parents=True)
    (test / "CTest.kt").write_text(KT_SRC, encoding="utf-8")
    return tmp_path


def _decisions(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = rr_main(["scan", "decisions", *argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_kotlin_is_registered_with_a_tracer() -> None:
    support = langs.get("kotlin")
    assert support.analyzer_id == "kotlin-ts-v1"
    assert support.extensions == (".kt",)
    assert support.separator == "."
    assert langs.get_by_path("src/main/A.kt") is support
    assert langs.get_by_path("script.kts") is None
    tracer = tracers.get("kotlin")
    assert tracer is not None and tracer.tracer_id.startswith("kotlin-")
    assert "kotlin" in langs.known()


@kt
def test_grammar_provenance_comes_from_installed_metadata() -> None:
    from importlib import metadata

    support = langs.get("kotlin")
    assert support.grammar == f"tree-sitter-kotlin {metadata.version('tree-sitter-kotlin')}"


@kt
def test_default_scan_ignores_kotlin_and_says_so_and_flag_enables_it(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _decisions(capsys, str(tree))
    assert code == 0 and "a.py::gate::1" in out and "B.kt" not in out
    assert "source files not analysed" in out and "kotlin" in out and "not enabled" in out
    code, out, _ = _decisions(capsys, str(tree), "--languages", "kotlin")
    assert code == 0 and "B.kt::gate::1" in out and "a.py" not in out


@kt
def test_build_and_generated_are_noted_test_sources_are_read_and_kts_is_unread(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = _decisions(capsys, str(tree), "--languages", "kotlin", "--format", "json")
    assert code == 0
    payload = json.loads(out)
    paths = {d["path"] for d in payload["decisions"]}
    assert paths == {"B.kt", "app/src/test/CTest.kt"}
    notes = payload["scope_notes"]
    assert any("generated" in n for n in notes)
    assert "G.kt" not in "".join(paths)
    test_decision = next(d for d in payload["decisions"] if d["path"].endswith("CTest.kt"))
    assert any("test source" in n for n in test_decision["notes"])
    code, out, _ = _decisions(capsys, str(tree), "--languages", "kotlin")
    assert "script.kts" not in out or "no analyzer exists" in out
    assert "kotlin (1): no analyzer exists" in out


@kt
def test_a_syntax_error_is_a_parse_failure_with_exit_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "Bad.kt").write_text("fun f(a: Boolean) = a && \n", encoding="utf-8")
    code, _, err = _decisions(capsys, str(tmp_path), "--languages", "kotlin")
    assert code == 1 and "PARSE FAILURE" in err and "Bad.kt" in err


@kt
def test_cli_update_then_check_round_trips_a_lock_and_drift_is_found(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = str(tree)
    common = ["--languages", "python,kotlin"]
    assert rr_main(["scan", "--update", root, "--reviewer", "t", *common]) == 0
    lock = json.loads((tree / LOCK_FILENAME).read_text(encoding="utf-8"))
    assert lock["config"]["analyzers"] == {"python": "python-ast-v3", "kotlin": "kotlin-ts-v1"}
    assert lock["config"]["grammars"]["kotlin"].startswith("tree-sitter-kotlin ")
    capsys.readouterr()
    assert rr_main(["scan", "--check", root, *common]) == 0
    assert rr_main(["scan", "--check", root, "--languages", "python"]) == 1
    assert "language kotlin" in capsys.readouterr().out
    (tree / "B.kt").write_text(KT_SRC.replace("a && b", "a || b"), encoding="utf-8")
    assert rr_main(["scan", "--check", root, *common]) == 1
    assert "B.kt::gate::1" in capsys.readouterr().out


@kt
def test_tracing_kotlin_decisions_reports_no_tracer_and_is_not_a_pass(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from riskrated.tracing.runner import resolve_targets

    common = ["--languages", "python,kotlin"]
    assert rr_main(["scan", "--update", str(tree), "--reviewer", "t", *common]) == 0
    capsys.readouterr()
    resolved = resolve_targets(tree / LOCK_FILENAME)
    problems = {t.entry["path"]: t.problem for t in resolved.targets}
    assert "`rr trace run --language kotlin`" in (problems["B.kt"] or "")
    assert (problems["B.kt"] or "").endswith("this is not a pass")
    assert problems["a.py"] is None


def test_missing_kotlin_grammar_fails_closed_with_exit_2(
    tree: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    real = importlib.import_module

    def no_kt(name: str, *a: Any, **k: Any) -> Any:
        if name.startswith("tree_sitter"):
            raise ImportError(name)
        return real(name, *a, **k)

    monkeypatch.setattr(analyzer_kotlin, "_PARSER", None)
    monkeypatch.setattr(analyzer_kotlin.importlib, "import_module", no_kt)
    code, _, err = _decisions(capsys, str(tree), "--languages", "python,kotlin")
    assert code == 2 and "riskrated[kotlin]" in err
