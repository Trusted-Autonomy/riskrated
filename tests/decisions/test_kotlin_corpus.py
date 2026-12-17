"""Kotlin analyzer against the hand-derived corpus in `kotlin_corpus/`.

Every corpus file starts with `// expect:` lines written by reading the Kotlin, not by pasting
analyzer output. One line per decision, in the order the analyzer must report them:

    // expect: <function>::<ordinal> ## <form> ## <shape> ## <condition texts>
    //         ## <ok | unanalyzable: reason> [## notes: a, b]

(one physical line per decision; shown wrapped here)

`<shape>` uses A, B, C in order of first occurrence. Condition texts are joined by " ;; ".
A file with no decisions says `// expect: (none)`. The corpus is author-labelled: it shows that
the analyzer matches the author's reading, not that the miss rate is low. No miss rate is
claimed and independent labelling is still open (docs/languages.md).

Compile validity is [UNVERIFIED] on a machine without kotlinc: the compile test below skips with
the cause. Without it the corpus is only known to parse (no ERROR or MISSING node).
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_kotlin", reason="install the kotlin extra: uv sync --extra kotlin")

from tests.conftest import KOTLINC_PROBLEM  # noqa: E402

from riskrated.decisions import analyzer_kotlin as ak  # noqa: E402
from riskrated.decisions.ir import render  # noqa: E402

CORPUS = Path(__file__).parent / "kotlin_corpus"
FILES = sorted(CORPUS.glob("*.kt"))

_NOTE_KEYS = {
    "bit": "no short circuit",
    "test": "inside test",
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
    got = ak.extract(file.read_text(encoding="utf-8"), file.name, condition_cap=12)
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
        for key in e.notes:
            assert any(_NOTE_KEYS[key] in n for n in d.semantic_notes), (label, key)
        if "bit" not in e.notes:
            assert not any(_NOTE_KEYS["bit"] in n for n in d.semantic_notes), label


@pytest.mark.parametrize("file", FILES, ids=[f.name for f in FILES])
def test_corpus_file_parses_without_error_nodes(file: Path) -> None:
    """Holds on every machine, kotlinc or not: no ERROR / MISSING node in any corpus file."""
    tree = ak._parser().parse(file.read_bytes())
    assert not tree.root_node.has_error


NOT_VALID_KOTLIN = {
    "06_when_comma.kt": "kotlinc 2.1.21 rejects commas in the conditions of a `when` without a "
    "subject (\"use '||' instead\"); the analyzer still reads the form"
}


@pytest.mark.skipif(KOTLINC_PROBLEM is not None, reason=str(KOTLINC_PROBLEM))
@pytest.mark.parametrize("file", FILES, ids=[f.name for f in FILES])
def test_corpus_file_compiles_with_kotlinc(file: Path, tmp_path: Path) -> None:
    """The corpus is meant to be real Kotlin: an uncompilable fixture would be testing the
    grammar, not Kotlin. Run with kotlinc 2.1.21 (JDK 21, macOS arm64): 57 of 58 compile;
    `06_when_comma.kt` is rejected by Kotlin 2 (commas in a subject-less `when` condition)."""
    if file.name in NOT_VALID_KOTLIN:
        pytest.skip(NOT_VALID_KOTLIN[file.name])
    proc = subprocess.run(
        ["kotlinc", str(file), "-d", str(tmp_path), "-nowarn"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr[-1500:]
