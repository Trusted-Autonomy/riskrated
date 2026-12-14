"""Shared reader and checker for the C and C++ corpora (`c_corpus/`, `cpp_corpus/`)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from riskrated.decisions.ir import Decision, render

NOTE_KEYS = {
    "bit": "bitwise & / |",
    "pp": "preprocessor conditionals are not evaluated",
    "overload": "operator&& or operator||",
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


def check_file(
    extract: Callable[..., list[Decision]], file: Path, *, cap: int = 12
) -> None:
    expected = read_expectations(file)
    assert expected is not None
    got = extract(file.read_text(encoding="utf-8"), file.name, condition_cap=cap)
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
        for key in ("bit", "pp", "overload"):
            has = any(NOTE_KEYS[key] in n for n in d.semantic_notes)
            assert has == (key in e.notes), (label, key, d.semantic_notes)
