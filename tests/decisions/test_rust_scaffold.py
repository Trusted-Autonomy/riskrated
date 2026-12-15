"""Rust scaffold: failing stubs only, one per vector, detectable as unfilled."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from tests.conftest import RUSTC_PROBLEM

from riskrated.cli import main as rr_main
from riskrated.decisions import analyzer_rust
from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.scaffold import (
    RUST_SENTINEL,
    ScaffoldError,
    find_unfilled_rust_stubs,
    generate_rust_scaffold,
)

pytestmark = pytest.mark.skipif(
    analyzer_rust.grammar_version() is None, reason="install the rust extra: uv sync --extra rust"
)

SRC = "pub fn gate(a: bool, b: bool) -> bool {\n    a && b\n}\n"


def _analysis(src: str = SRC):  # type: ignore[no-untyped-def]
    (d,) = analyzer_rust.extract(src, "gate.rs", condition_cap=12)
    return analyze_decision(d, Config())


def test_one_failing_stub_per_vector_and_every_stub_is_flagged_unfilled() -> None:
    analysis = _analysis()
    assert analysis.result is not None
    text = generate_rust_scaffold(analysis)
    n = len(analysis.result.selected)
    assert n == 3  # a && b needs n + 1 vectors
    assert text.count("#[test]") == n
    assert text.count(f'panic!("{RUST_SENTINEL}")') == n
    assert f"mcdc: {analysis.decision.id} v1" in text
    assert len(find_unfilled_rust_stubs(text)) == n


def test_a_filled_in_stub_is_no_longer_reported() -> None:
    text = generate_rust_scaffold(_analysis())
    names = find_unfilled_rust_stubs(text)
    first = names[0]
    start = text.index(f"fn {first}")
    end = text.index("}", start)
    filled = text[:start] + f"fn {first}() {{ assert!(true); " + text[end:]
    assert first not in find_unfilled_rust_stubs(filled)
    assert len(find_unfilled_rust_stubs(filled)) == len(names) - 1


def test_unanalyzable_decision_has_no_scaffold() -> None:
    src = 'pub fn f(a: bool, b: bool) -> String {\n    format!("{}", a && b)\n}\n'
    with pytest.raises(ScaffoldError):
        generate_rust_scaffold(_analysis(src))


def test_cli_scaffold_for_a_rust_decision(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "gate.rs").write_text(SRC, encoding="utf-8")
    code = rr_main(
        ["scan", "scaffold", str(tmp_path / "gate.rs"), "--decision", "gate.rs::gate::1",
         "--languages", "rust"]
    )  # fmt: skip
    out = capsys.readouterr().out
    assert code == 0 and "#[test]" in out and RUST_SENTINEL in out


@pytest.mark.skipif(RUSTC_PROBLEM is not None, reason=str(RUSTC_PROBLEM))
def test_generated_scaffold_compiles_and_fails_when_run(tmp_path: Path) -> None:
    (tmp_path / "gate.rs").write_text(SRC, encoding="utf-8")
    scaffold = generate_rust_scaffold(_analysis())
    test_file = tmp_path / "t.rs"
    test_file.write_text(
        'include!("gate.rs");\n#[cfg(test)]\nmod scaffold {\n    use super::*;\n'
        + scaffold
        + "\n}\n",
        encoding="utf-8",
    )
    exe = tmp_path / "t"
    build = subprocess.run(
        ["rustc", "--edition", "2024", "--test", "--cap-lints", "allow", "-o", str(exe),
         str(test_file)],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert build.returncode == 0, build.stderr[-1500:]
    ran = subprocess.run([str(exe)], capture_output=True, text=True, check=False)
    assert ran.returncode != 0
    assert "failed" in ran.stdout
