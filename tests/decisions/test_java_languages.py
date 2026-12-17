"""Java on the language registry: registration, CLI enabling, scope notes, the unanalysed notice,
the lock round trip, and the absence of a tracer."""

from __future__ import annotations

import json
from importlib import metadata
from pathlib import Path

import pytest

from riskrated.cli import main as rr_main
from riskrated.decisions import analyzer_java
from riskrated.decisions import languages as langs
from riskrated.decisions.lockfile import LOCK_FILENAME
from riskrated.tracing import tracers

PY_SRC = "def gate(a, b):\n    if a and b:\n        return 1\n    return 0\n"
JAVA_SRC = (
    "class Gate {\n    boolean gate(boolean a, boolean b) {\n        return a && b;\n    }\n}\n"
)

java = pytest.mark.skipif(
    analyzer_java.grammar_version() is None,
    reason="install the java extra: uv sync --extra java",
)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    (tmp_path / "a.py").write_text(PY_SRC, encoding="utf-8")
    src = tmp_path / "src" / "main" / "java"
    src.mkdir(parents=True)
    (src / "Gate.java").write_text(JAVA_SRC, encoding="utf-8")
    test = tmp_path / "src" / "test" / "java"
    test.mkdir(parents=True)
    (test / "GateTest.java").write_text(JAVA_SRC.replace("Gate", "GateTest"), encoding="utf-8")
    return tmp_path


def _decisions(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    code = rr_main(["scan", "decisions", *argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_java_is_registered_with_its_analyzer_id_and_a_tracer() -> None:
    support = langs.get("java")
    assert support.analyzer_id == "java-ts-v1"
    assert support.extensions == (".java",)
    assert support.separator == "."
    assert langs.get_by_path("src/Gate.java") is support
    assert "java" in langs.known()
    tracer = tracers.get("java")
    assert tracer is not None and tracer.tracer_id.startswith("java-")


@java
def test_grammar_provenance_comes_from_installed_metadata() -> None:
    support = langs.get("java")
    assert support.grammar == f"tree-sitter-java {metadata.version('tree-sitter-java')}"


@java
def test_default_scan_ignores_java_and_says_so_and_the_flag_enables_it(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _decisions(capsys, str(tree))
    assert code == 0 and "a.py::gate::1" in out and "Gate.java" not in out
    assert "not analysed: java (2): language not enabled (add to --languages)" in out
    code, out, _ = _decisions(capsys, str(tree), "--languages", "java")
    assert code == 0 and "Gate.java::Gate.gate::1" in out and "a.py" not in out


@java
def test_test_sources_are_noted_and_never_a_failure(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = _decisions(capsys, str(tree), "--languages", "java")
    assert code == 0
    assert "NOTE:" in err and "GateTest.java" in err and "test source" in err
    assert "GateTest.java::" not in out
    code, out, _ = _decisions(capsys, str(tree), "--languages", "java", "--format", "json")
    payload = json.loads(out)
    assert any("GateTest.java" in n for n in payload["scope_notes"])
    assert payload["parse_failures"] == []


@java
def test_a_syntax_error_is_a_parse_failure_with_exit_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "Bad.java").write_text("class Bad { boolean f(boolean a) { return a && ; } }\n")
    code, _, err = _decisions(capsys, str(tmp_path), "--languages", "java")
    assert code == 1 and "PARSE FAILURE" in err and "Bad.java" in err


@java
def test_cli_update_then_check_round_trips_a_java_lock(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = str(tree)
    common = ["--languages", "python,java"]
    assert rr_main(["scan", "--update", root, "--reviewer", "t", *common]) == 0
    lock = json.loads((tree / LOCK_FILENAME).read_text(encoding="utf-8"))
    assert lock["config"]["analyzers"] == {"java": "java-ts-v1", "python": "python-ast-v3"}
    assert lock["config"]["grammars"]["java"].startswith("tree-sitter-java ")
    assert {e["language"] for e in lock["decisions"]} == {"python", "java"}
    capsys.readouterr()
    assert rr_main(["scan", "--check", root, *common]) == 0
    # the same lock checked without java is a finding, not a pass
    assert rr_main(["scan", "--check", root, "--languages", "python"]) == 1
    assert "language java" in capsys.readouterr().out


@java
def test_editing_a_java_condition_is_drift(
    tree: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = str(tree)
    common = ["--languages", "java"]
    assert rr_main(["scan", "--update", root, "--reviewer", "t", *common]) == 0
    capsys.readouterr()
    (tree / "src" / "main" / "java" / "Gate.java").write_text(
        JAVA_SRC.replace("a && b", "a || b"), encoding="utf-8"
    )
    assert rr_main(["scan", "--check", root, *common]) == 1


@java
def test_tracing_java_by_default_points_at_its_own_run_and_is_not_a_pass(tree: Path) -> None:
    from riskrated.tracing.runner import resolve_targets

    assert rr_main(["scan", "--update", str(tree), "--reviewer", "t", "--languages", "java"]) == 0
    resolved = resolve_targets(tree / LOCK_FILENAME)
    (target,) = resolved.targets
    assert target.decision is None
    assert target.problem is not None
    assert "`rr trace run --language java`" in target.problem
    assert target.problem.endswith("this is not a pass")
