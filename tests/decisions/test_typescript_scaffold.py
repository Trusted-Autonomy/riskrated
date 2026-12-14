"""TypeScript scaffold: failing vitest stubs only, one per vector, detectable as unfilled."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from riskrated.cli import main as rr_main
from riskrated.decisions import analyzer_typescript
from riskrated.decisions.engine import Config, analyze_decision
from riskrated.decisions.scaffold import (
    TS_SENTINEL,
    ScaffoldError,
    find_unfilled_typescript_stubs,
    generate_scaffold,
    generate_typescript_scaffold,
)
from riskrated.vvtags.grammar import scan_text

pytestmark = pytest.mark.skipif(
    analyzer_typescript.grammar_version() is None,
    reason="install the typescript extra: uv sync --extra typescript",
)

SRC = "export function gate(a: boolean, b: boolean): boolean {\n  return a && b;\n}\n"


def _analysis(src: str = SRC):  # type: ignore[no-untyped-def]
    (d,) = analyzer_typescript.extract(src, "gate.ts", condition_cap=12)
    return analyze_decision(d, Config())


def test_one_failing_stub_per_vector_and_every_stub_is_flagged_unfilled() -> None:
    analysis = _analysis()
    assert analysis.result is not None
    text = generate_typescript_scaffold(analysis)
    n = len(analysis.result.selected)
    assert n == 3  # a && b needs n + 1 vectors
    assert text.count("\nit(") == n
    assert text.count(f'throw new Error("{TS_SENTINEL}")') == n
    assert f"mcdc: {analysis.decision.id} v1" in text
    assert len(find_unfilled_typescript_stubs(text)) == n


def test_generate_scaffold_dispatches_on_the_decision_language() -> None:
    analysis = _analysis()
    assert generate_scaffold(analysis) == generate_typescript_scaffold(analysis)


def test_a_filled_in_stub_is_no_longer_reported() -> None:
    text = generate_typescript_scaffold(_analysis())
    names = find_unfilled_typescript_stubs(text)
    first = names[0]
    start = text.index(f'it("{first}"')
    end = text.index("});", start)
    filled = text[:start] + f'it("{first}", () => {{ expect(true).toBe(true); ' + text[end:]
    assert first not in find_unfilled_typescript_stubs(filled)
    assert len(find_unfilled_typescript_stubs(filled)) == len(names) - 1


def test_unanalyzable_decision_has_no_scaffold() -> None:
    src = (
        "export function f(a: boolean, b: boolean) {\n"
        "  switch (true) { case a && b: return 1; }\n"
        "}\n"
    )
    with pytest.raises(ScaffoldError):
        generate_typescript_scaffold(_analysis(src))


def test_stub_tags_attach_to_the_it_call_in_the_vvtags_scanner() -> None:
    text = generate_typescript_scaffold(_analysis(), ["R1"])
    scanned = scan_text(text, "gate.test.ts", "typescript")
    assert scanned.problems == []
    assert len(scanned.tags) == 3
    assert {t.attached.name for t in scanned.tags} == {"it"}
    decs = [(r.name, r.vector) for t in scanned.tags for r in t.refs if r.kind == "dec"]
    assert decs == [("gate.ts::gate::1", f"v{k}") for k in (1, 2, 3)]
    assert all(any(r.kind == "req" and r.name == "R1" for r in t.refs) for t in scanned.tags)


def test_cli_scaffold_for_a_typescript_decision(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "gate.ts").write_text(SRC, encoding="utf-8")
    code = rr_main(
        ["scan", "scaffold", str(tmp_path / "gate.ts"), "--decision", "gate.ts::gate::1",
         "--languages", "typescript"]
    )  # fmt: skip
    out = capsys.readouterr().out
    assert code == 0 and 'import { it } from "vitest"' in out and TS_SENTINEL in out


@pytest.mark.skipif(shutil.which("tsc") is None, reason="tsc (TypeScript compiler) is not on PATH")
def test_generated_scaffold_type_checks_against_a_vitest_declaration(tmp_path: Path) -> None:
    """Type check only: vitest itself is not installed here, so a stand-in declaration of `it`
    is used and the stubs are not executed."""
    vitest = tmp_path / "node_modules" / "vitest"
    vitest.mkdir(parents=True)
    (vitest / "package.json").write_text('{"name":"vitest","types":"index.d.ts"}', encoding="utf-8")
    (vitest / "index.d.ts").write_text(
        "export declare function it(name: string, fn: () => void): void;\n", encoding="utf-8"
    )
    test_file = tmp_path / "gate.test.ts"
    test_file.write_text(generate_typescript_scaffold(_analysis()), encoding="utf-8")
    proc = subprocess.run(
        ["tsc", "--noEmit", "--strict", "--target", "es2022", "--module", "esnext",
         "--moduleResolution", "bundler", str(test_file)],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-1500:]
