"""Java analyzer against the hand-derived corpus in `java_corpus/`.

Every corpus file starts with `// expect:` lines written by reading the Java, not by pasting
analyzer output. One line per decision, in the order the analyzer must report them:

    // expect: <function>::<ordinal> ## <form> ## <shape> ## <condition texts>
    //         ## <ok | unanalyzable: reason> [## notes: a, b]

(one physical line per decision; shown wrapped here)

`<shape>` uses A, B, C in order of first occurrence. Condition texts are joined by " ;; ".
A file with no decisions says `// expect: (none)`. The corpus is author-labelled: it shows that
the analyzer matches the author's reading, not that the miss rate is low. No miss rate is
claimed and independent labelling is still open (docs/languages.md).

Every file must parse with no tree-sitter error node (checked here). Whether each file compiles is
checked only when `javac` runs; on a machine without a JDK that test is skipped with the cause, and
compile validity is `[UNVERIFIED]`.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_java", reason="install the java extra: uv sync --extra java")

from tests.conftest import JAVAC_PROBLEM  # noqa: E402

from riskrated.decisions import analyzer_java as aj  # noqa: E402
from riskrated.decisions.ir import render  # noqa: E402

CORPUS = Path(__file__).parent / "java_corpus"
FILES = sorted(CORPUS.glob("*.java"))

_NOTE_KEYS = {
    "bit": "bitwise & / |",
    "pattern": "pattern binding",
    "assert": "assert:",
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
    # extract raises ParseFailure on any ERROR or MISSING node, so this also checks the parse
    got = aj.extract(file.read_text(encoding="utf-8"), file.name, condition_cap=12)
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
        for key, needle in _NOTE_KEYS.items():
            has = any(needle in n for n in d.semantic_notes)
            assert has == (key in e.notes), (label, key)


@pytest.mark.skipif(JAVAC_PROBLEM is not None, reason=str(JAVAC_PROBLEM))
@pytest.mark.parametrize("file", FILES, ids=[f.name for f in FILES])
def test_corpus_file_compiles_with_javac_21(file: Path, tmp_path: Path) -> None:
    """The corpus is real Java 21: an uncompilable fixture would be testing the grammar, not Java.
    Files that are intentionally not compilable would be listed with the reason (none are)."""
    proc = subprocess.run(
        ["javac", "--release", "21", "-proc:none", "-d", str(tmp_path), str(file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr[-1500:]
