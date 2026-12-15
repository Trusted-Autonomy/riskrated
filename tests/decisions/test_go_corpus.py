"""Go analyzer against the hand-derived corpus in `go_corpus/`.

Every corpus file starts with `// expect:` lines written by reading the Go, not by pasting
analyzer output. One line per decision, in the order the analyzer must report them:

    // expect: <function>::<ordinal> ## <form> ## <shape> ## <condition texts>
    //         ## <ok | unanalyzable: reason> [## notes: a, b]

(one physical line per decision; shown wrapped here)

`<shape>` uses A, B, C in order of first occurrence. Condition texts are joined by " ;; ".
A file with no decisions says `// expect: (none)`. The corpus is author-labelled: it shows that
the analyzer matches the author's reading, not that the miss rate is low. No miss rate is
claimed and independent labelling is still open (docs/languages.md).
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_go", reason="install the go extra: uv sync --extra go")

from tests.conftest import GO_PROBLEM  # noqa: E402

from riskrated.decisions import analyzer_go as ag  # noqa: E402
from riskrated.decisions.ir import render  # noqa: E402

CORPUS = Path(__file__).parent / "go_corpus"
FILES = sorted(CORPUS.glob("*.go"))

_NOTE_KEYS = {
    "case-list": "implicit `||`",
    "test": "_test.go",
    "build": "build constraint",
    "vendor": "vendor/",
}


@dataclass(frozen=True)
class Expect:
    id: str
    form: str
    shape: str
    texts: tuple[str, ...]
    status: str
    notes: tuple[str, ...]


def read_expectations(path: Path) -> list[Expect] | None:
    """None when the file has no `// expect:` lines at all (a corpus bug)."""
    found: list[Expect] = []
    seen = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.startswith("// expect:"):
            continue
        seen = True
        body = line[len("// expect:") :].strip()
        if body == "(none)":
            continue
        parts = [p.strip() for p in body.split("##")]
        notes: tuple[str, ...] = ()
        if parts and parts[-1].startswith("notes:"):
            notes = tuple(n.strip() for n in parts.pop()[len("notes:") :].split(","))
        assert len(parts) == 5, f"{path.name}: malformed expect line: {line!r}"
        ident, form, shape, texts, status = parts
        found.append(
            Expect(ident, form, shape, tuple(t.strip() for t in texts.split(";;")), status, notes)
        )
    return found if seen else None


def test_corpus_has_at_least_forty_files_each_with_a_table() -> None:
    assert len(FILES) >= 40
    missing = [f.name for f in FILES if read_expectations(f) is None]
    assert missing == []


@pytest.mark.parametrize("file", FILES, ids=[f.name for f in FILES])
def test_corpus_file_matches_hand_derived_table(file: Path) -> None:
    expected = read_expectations(file)
    assert expected is not None
    got = ag.extract(file.read_text(encoding="utf-8"), file.name, condition_cap=12)
    assert [d.id for d in got] == [f"{file.name}::{e.id}" for e in expected]
    for d, e in zip(got, expected, strict=True):
        label = f"{file.name}::{e.id}"
        assert d.form == e.form, label
        assert render(d.expression) == e.shape, label
        assert tuple(c.text for c in d.conditions) == e.texts, label
        if e.status == "ok":
            assert d.analyzable, (label, d.unanalyzable_reason)
        else:
            reason = e.status.removeprefix("unanalyzable:").strip()
            assert not d.analyzable, label
            assert reason in (d.unanalyzable_reason or ""), (label, d.unanalyzable_reason)
        for key, text in _NOTE_KEYS.items():
            has = any(text in n for n in d.semantic_notes)
            assert has == (key in e.notes), (label, key)


@pytest.fixture(scope="module")
def go_module(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """One temporary module with every corpus file in its own package directory."""
    root = tmp_path_factory.mktemp("gocorpus")
    (root / "go.mod").write_text("module rrcorpus\n\ngo 1.23\n", encoding="utf-8")
    for file in FILES:
        pkg = root / f"p_{file.name[:2]}"
        pkg.mkdir()
        (pkg / file.name).write_text(file.read_text(encoding="utf-8"), encoding="utf-8")
    return root


@pytest.mark.skipif(GO_PROBLEM is not None, reason=str(GO_PROBLEM))
@pytest.mark.parametrize("file", FILES, ids=[f.name for f in FILES])
def test_corpus_file_compiles_under_go(file: Path, go_module: Path) -> None:
    """The corpus is real Go: an uncompilable fixture would be testing the grammar, not Go. `gofmt
    -e` checks the syntax; `go vet -assign` type-checks the package (tests included) and runs the
    one harmless self-assignment check, so vet's opinion on deliberately odd conditions
    (`n > 0 && n > 0`) does not fail a fixture."""
    pkg = go_module / f"p_{file.name[:2]}"
    env = {**os.environ, "GOFLAGS": "", "GOWORK": "off", "GOTOOLCHAIN": "local"}
    syntax = subprocess.run(
        ["gofmt", "-e", "-l", str(pkg / file.name)],
        capture_output=True, text=True, check=False, env=env, timeout=120,
    )
    assert syntax.returncode == 0, syntax.stderr[-1500:]
    proc = subprocess.run(
        ["go", "vet", "-assign", f"./{pkg.name}"],
        cwd=go_module, capture_output=True, text=True, check=False, env=env, timeout=300,
    )
    assert proc.returncode == 0, proc.stderr[-1500:]
