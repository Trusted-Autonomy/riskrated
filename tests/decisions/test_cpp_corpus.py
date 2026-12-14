"""C++ analyzer against the hand-derived corpus in `cpp_corpus/`.

Every corpus file starts with `// expect:` lines written by reading the C, not by pasting analyzer
output. One line per decision, in the order the analyzer must report them:

    // expect: <function>::<ordinal> ## <form> ## <shape> ## <condition texts>
    //         ## <ok | unanalyzable: reason> [## notes: a, b]

(one physical line per decision; shown wrapped here). Same format as `rust_corpus/`.

`<shape>` uses A, B, C in order of first occurrence. Condition texts are joined by " ;; ".
A file with no decisions says `// expect: (none)`. The corpus is author-labelled: it shows that the
analyzer matches the author's reading, not that the miss rate is low. No miss rate is claimed
(docs/languages.md).
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_cpp", reason="install the c extra: uv sync --extra cpp")

from cfamily_corpus import check_file, read_expectations  # noqa: E402

from riskrated.decisions import analyzer_cpp as ac  # noqa: E402

CORPUS = Path(__file__).parent / "cpp_corpus"
FILES = sorted([*CORPUS.glob("*.cpp"), *CORPUS.glob("*.hpp")])


def test_corpus_has_at_least_forty_files_each_with_a_table() -> None:
    assert len(FILES) >= 40
    missing = [f.name for f in FILES if read_expectations(f) is None]
    assert missing == []


@pytest.mark.parametrize("file", FILES, ids=[f.name for f in FILES])
def test_corpus_file_matches_hand_derived_table(file: Path) -> None:
    check_file(ac.extract, file)


@pytest.mark.skipif(shutil.which("clang++") is None, reason="clang++ is not installed")
@pytest.mark.parametrize("file", FILES, ids=[f.name for f in FILES])
def test_corpus_file_compiles_with_clangxx(file: Path) -> None:
    """The corpus is real C++: an uncompilable fixture would be testing the grammar, not C++. Every
    file is checked as C++20."""
    proc = subprocess.run(
        ["clang++", "-std=c++20", "-fsyntax-only", "-x", "c++", "-Wno-everything", str(file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr[-1500:]
