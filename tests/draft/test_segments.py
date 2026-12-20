"""Code-logical slices: each file is cut at item edges, every line of non-test code lands in
exactly one slice, and the numbers a model sees are the file's own line numbers."""

from __future__ import annotations

import re

import pytest

from riskrated.draft.segments import (
    SEGMENT_LINES,
    SEGMENT_PARSE_FAILED,
    SEGMENT_SYMBOLS,
    SegmentedFile,
    file_block_chars,
    render_file_block,
    render_slice,
    segment_file,
)
from riskrated.draft.validate import _locate, normalize_text

PYTHON = '''\
"""Module docs."""
import os


def alpha(a, b):
    """Doc."""
    if a > b:
        return a
    return b


@decorator
def beta(x):
    return x * 2


class Gamma:
    """A class."""

    def one(self):
        return 1

    def two(self):
        return 2


VALUE = 3
'''

RUST = '''\
//! crate docs
use std::fmt;

/// Doc for Foo
#[derive(Debug)]
pub struct Foo { a: u32 }

impl Foo {
    /// new
    pub fn new() -> Self { Foo { a: 1 } }

    pub fn check(&self, x: u32) -> bool {
        x > self.a
    }
}

pub fn free() {}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t() { assert!(Foo::new().check(3)); }
}

pub fn after() {}
'''

TYPESCRIPT = '''\
import { x } from "./x";

/** Doc for add. */
export function add(a: number, b: number): number {
  return a + b;
}

export class Box {
  value = 1;
  get(): number {
    return this.value;
  }
}

const sub = (a: number, b: number) => a - b;
'''

C_SOURCE = '''\
#include <stdio.h>

/* Adds. */
int add(int a, int b) {
    return a + b;
}

struct point {
    int x;
    int y;
};

static int sub(int a, int b) {
    return a - b;
}
'''

TEXT = "First paragraph line one.\nline two.\n\nSecond paragraph.\n\n\nThird.\n"

CASES = {
    "python": ("app/m.py", "python", PYTHON),
    "rust": ("src/lib.rs", "rust", RUST),
    "typescript": ("web/a.ts", "typescript", TYPESCRIPT),
    "c": ("src/a.c", "c", C_SOURCE),
    "text": ("notes/a.txt", "text", TEXT),
}


def _cut(name: str, *, budget: int = 60000, group: int = 8000) -> tuple[SegmentedFile, str]:
    path, language, text = CASES[name]
    return segment_file(path, language, text.encode(), max_input_chars=budget,
                        group_chars=group), text


def _body_lines(sf: SegmentedFile, slice_text: str) -> list[tuple[int, str]]:
    """The (line number, text) rows of a rendered slice, header dropped."""
    rows = []
    for row in slice_text.split("\n")[1:]:
        m = re.fullmatch(r"\s*(\d+)\| ?(.*)", row)
        assert m, row
        rows.append((int(m.group(1)), m.group(2)))
    return rows


def _assert_exactly_once(sf: SegmentedFile, text: str) -> None:
    """Every line of the file is in one slice or in a test range; nothing is in two."""
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    seen: dict[int, int] = {}
    for s in sf.slices:
        for n in range(s.start, s.end + 1):
            seen[n] = seen.get(n, 0) + 1
    test = {n for a, b in sf.test_ranges for n in range(a, b + 1)}
    for n in range(1, len(lines) + 1):
        assert seen.get(n, 0) + (1 if n in test else 0) == 1, f"line {n}"
    assert sf.lines_total == len(lines)
    # and the rendered text carries each line's characters unchanged
    rebuilt: dict[int, str] = {}
    for s in sf.slices:
        for n, t in _body_lines(sf, render_slice(sf, s)):
            assert n not in rebuilt
            rebuilt[n] = t
    for n, t in rebuilt.items():
        assert t == lines[n - 1]


@pytest.mark.parametrize("name", list(CASES))
@pytest.mark.parametrize("budget", [60000, 400])
def test_every_line_of_non_test_code_is_in_exactly_one_slice(name: str, budget: int) -> None:
    sf, text = _cut(name, budget=budget, group=300)
    _assert_exactly_once(sf, text)
    for s in sf.slices:
        assert s.chars == len(render_slice(sf, s))  # the planner sums these, so they are exact


@pytest.mark.parametrize("name", list(CASES))
def test_a_request_block_is_the_length_the_planner_counted(name: str) -> None:
    sf, _ = _cut(name, group=300)
    assert file_block_chars(sf, sf.slices) == len(render_file_block(sf, sf.slices))
    part = sf.slices[:1]
    assert file_block_chars(sf, part) == len(render_file_block(sf, part))


def test_slices_start_and_end_at_item_edges() -> None:
    sf, text = _cut("python", group=40)  # a tiny group budget: one item per slice
    assert sf.segmentation == SEGMENT_SYMBOLS
    lines = text.split("\n")
    starts = [lines[s.start - 1] for s in sf.slices]
    assert any(x.startswith("def alpha") for x in starts)
    assert any(x.startswith("@decorator") for x in starts)  # a decorator travels with its item
    assert any(x.startswith("class Gamma") for x in starts)
    for s in sf.slices:
        assert not lines[s.start - 1].startswith("        "), "a slice began inside a body"
    beta = next(s for s in sf.slices if "beta" in s.symbols)
    assert "def beta" in "\n".join(lines[beta.start - 1:beta.end])
    assert "class Gamma" not in "\n".join(lines[beta.start - 1:beta.end])


def test_a_long_rust_file_with_a_test_module_is_cut_without_crashing_the_interpreter() -> None:
    """tree-sitter 0.26.0 reads freed memory on `node.end_point.row` (the attribute of a Point).
    A long file made `rr draft plan` die with a segmentation fault; tuple indexing is safe."""
    body = "".join(
        f"/// doc {i}\nfn f{i}(a: bool, b: bool) -> bool {{\n    a && b\n}}\n\n" for i in range(300)
    )
    text = body + "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() {}\n}\n"
    sf = segment_file("long.rs", "rust", text.encode(), max_input_chars=60_000)
    lines = text.split("\n")
    assert sf.segmentation == SEGMENT_SYMBOLS
    [(a, b)] = sf.test_ranges
    assert lines[a - 1] == "#[cfg(test)]" and lines[b - 1] == "}"


def test_rust_inline_test_module_is_left_out_with_real_line_numbers() -> None:
    pytest.importorskip("tree_sitter_rust", reason="install the rust extra: uv sync --extra rust")
    sf, text = _cut("rust", group=300)
    lines = text.split("\n")
    [(a, b)] = sf.test_ranges
    assert lines[a - 1] == "#[cfg(test)]" and lines[b - 1] == "}"
    rendered = "\n".join(render_slice(sf, s) for s in sf.slices)
    assert "assert!" not in rendered
    assert f'tests_omitted="{a}-{b}"' in render_file_block(sf, sf.slices)
    after = next(s for s in sf.slices if "after" in s.symbols)
    assert f"{after.end:>5}| pub fn after() {{}}" in render_slice(sf, after)
    assert lines[after.end - 1] == "pub fn after() {}"


def test_an_oversized_function_is_split_at_statements_and_marked_partial() -> None:
    body = "".join(f"    total += compute({i})  # {'x' * 60}\n" for i in range(40))
    text = f"def big(a):\n    total = 0\n{body}    return total\n\n\ndef small():\n    return 1\n"
    sf = segment_file("app/big.py", "python", text.encode(), max_input_chars=1500)
    parts = [s for s in sf.slices if "big" in s.symbols]
    assert len(parts) > 2 and all(s.partial for s in parts)
    lines = text.split("\n")
    assert lines[parts[0].start - 1].startswith("def big")
    for s in parts:
        assert s.chars < 1500  # each part fits a request
        assert "PARTIAL" in render_slice(sf, s).split("\n")[0]
    small = next(s for s in sf.slices if "small" in s.symbols)
    assert not small.partial
    _assert_exactly_once(sf, text)


def test_a_single_line_longer_than_a_request_is_kept_whole_not_cut() -> None:
    text = "x = 1\ny = '" + "z" * 5000 + "'\nw = 2\n"
    sf = segment_file("app/long.py", "python", text.encode(), max_input_chars=1000)
    assert max(s.chars for s in sf.slices) > 1000  # the planner marks it too-large; nothing is cut
    _assert_exactly_once(sf, text)


@pytest.mark.parametrize("name", list(CASES))
def test_line_numbers_and_quotes_match_the_file(name: str) -> None:
    sf, text = _cut(name, group=300)
    for s in sf.slices:
        for n, shown in _body_lines(sf, render_slice(sf, s)):
            if not shown.strip():
                continue
            # the quote check the validators use finds a shown line at its own line number
            found = _locate(normalize_text(shown), text)
            assert found is not None
            assert text.split("\n")[n - 1] == shown


def test_decision_lines_are_one_based_and_counted_per_slice() -> None:
    path, language, text = CASES["python"]
    lines = text.split("\n")
    guard = next(i for i, x in enumerate(lines, 1) if "if a > b" in x)
    sf = segment_file(path, language, text.encode(), max_input_chars=60000, group_chars=40,
                      decision_lines=(guard,))
    holders = [s for s in sf.slices if s.decisions]
    assert len(holders) == 1 and holders[0].start <= guard <= holders[0].end


def test_a_file_that_cannot_be_parsed_falls_back_to_line_blocks() -> None:
    text = "def broken(:\n    pass\n\n\nx = (\n"
    sf = segment_file("app/bad.py", "python", text.encode(), max_input_chars=60000)
    assert sf.segmentation == SEGMENT_PARSE_FAILED
    _assert_exactly_once(sf, text)


def test_a_language_without_a_parser_is_cut_into_blocks_at_blank_lines() -> None:
    sf, text = _cut("text", group=40)
    assert sf.segmentation == SEGMENT_LINES
    assert len(sf.slices) >= 3
    _assert_exactly_once(sf, text)


def test_secrets_are_redacted_without_moving_line_numbers() -> None:
    pem = "-----BEGIN PRIVATE KEY-----\nAAAA\nBBBB\n-----END PRIVATE KEY-----\n"
    text = f"a = 1\n{pem}b = 2\n"
    sf = segment_file("app/k.py", "python", text.encode(), max_input_chars=60000)
    rendered = "\n".join(render_slice(sf, s) for s in sf.slices)
    assert "AAAA" not in rendered and "BBBB" not in rendered
    assert sf.lines_total == 6
    assert any(n == 6 and t == "b = 2" for n, t in _body_lines(sf, rendered))


def test_cutting_is_deterministic() -> None:
    first, _ = _cut("rust", budget=400, group=200)
    second, _ = _cut("rust", budget=400, group=200)
    assert first == second


def test_empty_file_has_no_slices() -> None:
    sf = segment_file("app/e.py", "python", b"", max_input_chars=60000)
    assert sf.slices == () and sf.lines_total == 0
