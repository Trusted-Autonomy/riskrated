"""TypeScript analyzer against the hand-derived corpus in `typescript_corpus/`.

Every corpus file starts with `// expect:` lines written by reading the TypeScript, not by pasting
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

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

pytest.importorskip(
    "tree_sitter_typescript", reason="install the typescript extra: uv sync --extra typescript"
)

from riskrated.decisions import analyzer_typescript as at  # noqa: E402
from riskrated.decisions.ir import render  # noqa: E402

CORPUS = Path(__file__).parent / "typescript_corpus"
FILES = sorted(p for p in CORPUS.iterdir() if p.suffix in (".ts", ".tsx", ".mts", ".cts"))

_NOTE_KEYS = {
    "value": "value semantics",
    "nullish": "nullish:",
    "assign-op": "logical assignment",
    "test": "inside test code",
    "folded": "constant folded:",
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


def test_corpus_covers_every_typescript_extension() -> None:
    assert {".ts", ".tsx", ".mts", ".cts"} <= {f.suffix for f in FILES}
    assert any(f.name.endswith(".d.ts") for f in FILES)


@pytest.mark.parametrize("file", FILES, ids=[f.name for f in FILES])
def test_corpus_file_matches_hand_derived_table(file: Path) -> None:
    expected = read_expectations(file)
    assert expected is not None
    got = at.extract(file.read_text(encoding="utf-8"), file.name, condition_cap=12)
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
        for key, fragment in _NOTE_KEYS.items():
            if key not in e.notes and key != "test":
                assert not any(fragment in n for n in d.semantic_notes), (label, key)


def _tsc() -> str | None:
    """A TypeScript compiler on PATH. `npx tsc` is deliberately not used: without the package
    installed it resolves to an unrelated placeholder."""
    found = shutil.which("tsc")
    if found is None:
        return None
    probe = subprocess.run([found, "-v"], capture_output=True, text=True, check=False)
    return found if probe.returncode == 0 and "Version" in probe.stdout else None


@pytest.mark.skipif(_tsc() is None, reason="tsc (TypeScript compiler) is not on PATH")
@pytest.mark.parametrize("file", FILES, ids=[f.name for f in FILES])
def test_corpus_file_compiles_with_tsc_strict(file: Path) -> None:
    """The corpus is real TypeScript: an uncompilable fixture would be testing the grammar, not
    TypeScript. Run per file so one broken file names itself."""
    tsc = _tsc()
    assert tsc is not None
    proc = subprocess.run(
        [
            tsc,
            "--noEmit",
            "--strict",
            "--target",
            "es2022",
            "--module",
            "esnext",
            "--moduleResolution",
            "bundler",
            "--jsx",
            "preserve",
            str(file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (proc.stdout + proc.stderr)[-1500:]
