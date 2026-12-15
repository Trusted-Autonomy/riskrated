"""Symbol-level slices of a source file: what `rr draft` shows a model instead of a file prefix.

A SLICE is a run of whole lines. It is one top-level item (a function, a class, a block of
`#include` lines) with the doc comments, attributes and decorators that lead it, or a group of small
neighbouring items, up to a slice budget. An item too big for a request is split at the statements
inside it (or, with no structure to follow, at blank lines, then at any line) and each piece is
marked `partial`. Every slice keeps the real 1-based line numbers of the file.

The slices of one file partition its lines: each line of non-test code is in exactly one slice.
Nothing is dropped and nothing is repeated, so a plan can say exactly which lines a model read and
which it did not. The only lines left out are Rust code compiled for tests only (`#[cfg(test)]`);
those are listed in `SegmentedFile.test_ranges` and told to the model.

Structure comes from a parser: `ast` for Python, tree-sitter for Rust, TypeScript, JavaScript, C and
C++ (the grammars the decision scan already uses). A file in any other language, or one the parser
cannot read, falls back to blocks split at blank lines; `SegmentedFile.segmentation` says which.

Text is scrubbed of likely secrets (`llm/egress.py`) before it is cut, so every character counted
here is a character that would be sent. The result is deterministic. Parsers are shared global
objects: segment in one thread.
"""

from __future__ import annotations

import ast
import bisect
import hashlib
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from typing import Any

from riskrated.errors import GrammarMissingError
from riskrated.llm.egress import scrub

SEGMENT_SYMBOLS = "symbols"  # cut at the items the parser found
SEGMENT_LINES = "lines"  # no parser for this language: blocks split at blank lines
SEGMENT_NO_GRAMMAR = "lines-no-grammar"  # a parser exists but its grammar is not installed
SEGMENT_PARSE_FAILED = "lines-parse-failed"  # the parser could not read the file

DEFAULT_GROUP_CHARS = 8000  # small neighbours are grouped up to this many characters
_WRAPPER_RESERVE = 500  # room per file for the `<source>` tag and each slice header
_MAX_DEPTH = 12  # how deep to look inside an oversized item
_MAX_SYMBOLS = 40  # kept per slice (the header shows the first few)
_HEADER_SYMBOLS = 6
_MAX_NAME = 80

# Tree-sitter nodes that lead the item after them: they stay with it, not with the item before.
_LEADING = frozenset({"line_comment", "block_comment", "comment", "attribute_item", "decorator"})
_CONTAINERS = frozenset({
    "impl_item", "trait_item", "mod_item", "foreign_mod_item",
    "class_declaration", "abstract_class_declaration", "class", "interface_declaration",
    "enum_declaration", "record_declaration",
    "internal_module", "module",
    "preproc_if", "preproc_ifdef", "preproc_else", "preproc_elif", "preproc_elifdef",
    "linkage_specification", "namespace_definition", "class_specifier", "struct_specifier",
    "union_specifier",
})
_BODYLESS_CONTAINERS = frozenset({
    "preproc_if", "preproc_ifdef", "preproc_else", "preproc_elif", "preproc_elifdef",
})
_FUNC_LIKE = frozenset({"arrow_function", "function_expression", "function", "class"})
_DECLARATOR_NAMES = frozenset({
    "identifier", "field_identifier", "qualified_identifier", "destructor_name", "operator_name",
    "type_identifier",
})
_CFG_TEST = re.compile(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]")
_RUST_TEST_MOD = re.compile(r"mod \w+ \{\s*$")


# ---------------------------------------------------------------------------------------------
# The result
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Slice:
    """Lines `start` to `end` (1-based, inclusive) of `path`."""

    path: str
    start: int
    end: int
    symbols: tuple[str, ...]  # what the slice defines, e.g. "Server::handle"
    chars: int  # the exact length of `render_slice` (header and numbered lines)
    decisions: int  # compound decisions (from the decision scan) that start in these lines
    sha256: str  # of the whole file's bytes
    partial: bool = False  # part of an item too big to send whole, or a trimmed item
    context: str = ""  # the container a partial slice sits in, e.g. "impl Server"

    @property
    def key(self) -> str:
        return f"{self.path}:{self.start}-{self.end}"

    @property
    def lines(self) -> int:
        return self.end - self.start + 1


@dataclass(frozen=True)
class SegmentedFile:
    path: str
    language: str
    sha256: str
    lines_total: int
    slices: tuple[Slice, ...]
    test_ranges: tuple[tuple[int, int], ...]  # 1-based inclusive lines left out as test code
    segmentation: str  # one of the SEGMENT_* modes
    lines: tuple[str, ...]  # the scrubbed lines, kept to render slices
    redactions: tuple[tuple[str, int], ...] = ()  # (kind, count) the scrubber replaced in the file

    @property
    def lines_test(self) -> int:
        return sum(b - a + 1 for a, b in self.test_ranges)

    @property
    def tests_omitted(self) -> str:
        return ",".join(f"{a}-{b}" for a, b in self.test_ranges)


def slice_limit(max_input_chars: int, path: str) -> int:
    """The most characters of numbered lines one slice may hold, for a request that may carry
    `max_input_chars` of source: what is left once the file's tag and the slice header are paid."""
    return max(200, max_input_chars - _WRAPPER_RESERVE - len(path))


def _line_chars(number: int, line: str) -> int:
    """Length of one rendered line, newline included: `{number:>5}| {line}` and a newline."""
    return max(5, len(str(number))) + 2 + len(line) + 1


def _header(
    start: int, end: int, total: int, symbols: Sequence[str], context: str, partial: bool
) -> str:
    parts = [f"lines {start}-{end} of {total}"]
    if context:
        parts.append(f"in {context[:_MAX_NAME]}")
    if symbols:
        shown = ", ".join(s[:_MAX_NAME] for s in symbols[:_HEADER_SYMBOLS])
        more = len(symbols) - _HEADER_SYMBOLS
        parts.append(f"symbols: {shown}" + (f" and {more} more" if more > 0 else ""))
    if partial:
        parts.append("PARTIAL: part of a larger item")
    return "[" + "; ".join(parts) + "]"


def slice_header(sf: SegmentedFile, s: Slice) -> str:
    return _header(s.start, s.end, sf.lines_total, s.symbols, s.context, s.partial)


def render_slice(sf: SegmentedFile, s: Slice) -> str:
    body = "\n".join(f"{i:>5}| {sf.lines[i - 1]}" for i in range(s.start, s.end + 1))
    return slice_header(sf, s) + "\n" + body


def open_tag(sf: SegmentedFile) -> str:
    omitted = f' tests_omitted="{sf.tests_omitted}"' if sf.test_ranges else ""
    return f'<source path="{sf.path}" language="{sf.language}"{omitted}>'


_CLOSE_TAG = "\n</source>"


def file_block_chars(sf: SegmentedFile, slices: Sequence[Slice]) -> int:
    """Length of `render_file_block(sf, slices)` without building it."""
    return len(open_tag(sf)) + 1 + sum(s.chars for s in slices) + max(0, len(slices) - 1) + len(
        _CLOSE_TAG
    )


def render_file_block(sf: SegmentedFile, slices: Sequence[Slice]) -> str:
    """One `<source>` block: the given slices of one file, in file order."""
    body = "\n".join(render_slice(sf, s) for s in sorted(slices, key=lambda x: x.start))
    return f"{open_tag(sf)}\n{body}{_CLOSE_TAG}"


# ---------------------------------------------------------------------------------------------
# Items and backends
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Item:
    start: int  # 1-based first line, leading comments and attributes included
    end: int
    name: str  # the symbol this item defines ("" when it defines none)
    prefix: str  # what its members' names are qualified with
    container: bool
    node: Any


@dataclass(frozen=True)
class _Unit:
    start: int
    end: int
    symbols: tuple[str, ...] = ()
    ctx: str = ""
    partial: bool = False
    origin: int = 0  # units cut from one oversized item share an origin and may be grouped


class _Backend:
    sep = "."

    def top(self) -> list[_Item]:  # pragma: no cover - interface
        raise NotImplementedError

    def members(self, item: _Item) -> list[_Item]:  # pragma: no cover - interface
        raise NotImplementedError

    def test_ranges(self) -> list[tuple[int, int]]:
        return []


def _clip(text: str) -> str:
    return " ".join(text.split())[:_MAX_NAME]


def _qualify(prefix: str, name: str, sep: str) -> str:
    return f"{prefix}{sep}{name}" if prefix and name else name


# --- Python (ast) -----------------------------------------------------------------------------


class _PyBackend(_Backend):
    sep = "."

    def __init__(self, tree: ast.Module, lines: Sequence[str]) -> None:
        self._tree = tree
        self._lines = lines

    def _start(self, node: ast.AST, floor: int) -> int:
        decorators = getattr(node, "decorator_list", [])
        first: int
        if isinstance(node, ast.match_case):
            first = int(node.pattern.lineno)
        else:
            first = int(getattr(node, "lineno", 1))
        start: int = min([first] + [d.lineno for d in decorators])
        while start - 1 > floor and self._lines[start - 2].lstrip().startswith("#"):
            start -= 1
        return start

    def _items(self, nodes: Sequence[ast.AST], prefix: str, floor: int) -> list[_Item]:
        out: list[_Item] = []
        for node in sorted(nodes, key=lambda n: self._start(n, 0)):
            end_raw = getattr(node, "end_lineno", None)
            end = int(end_raw) if end_raw else int(getattr(node, "lineno", 1))
            start = self._start(node, floor)
            name, child_prefix, container = "", "", False
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                name = _qualify(prefix, node.name, ".") or node.name
                child_prefix = name
            elif isinstance(node, ast.ClassDef):
                name = _qualify(prefix, node.name, ".") or node.name
                child_prefix, container = name, True
            elif (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
            ):
                name = _qualify(prefix, node.targets[0].id, ".") or node.targets[0].id
            out.append(_Item(start, end, name, child_prefix, container, node))
            floor = end
        return out

    def top(self) -> list[_Item]:
        return self._items(self._tree.body, "", 0)

    def members(self, item: _Item) -> list[_Item]:
        kids = [
            c
            for c in ast.iter_child_nodes(item.node)
            if isinstance(c, ast.stmt | ast.excepthandler | ast.match_case)
        ]
        return self._items(kids, item.prefix, item.start - 1)


# --- tree-sitter ------------------------------------------------------------------------------


def _text(node: Any) -> str:
    raw = node.text
    return raw.decode("utf-8", "replace") if raw is not None else ""


class _TsBackend(_Backend):
    def __init__(self, language: str, tree: Any) -> None:
        self._tree = tree  # nodes do not keep the tree alive in every binding version
        self._language = language
        self._root = tree.root_node
        self.sep = "::" if language in ("rust", "cpp") else "."

    # -- sibling runs: an item and the comments and attributes that lead it
    @staticmethod
    def _runs(nodes: Sequence[Any]) -> list[tuple[Any, int, list[Any]]]:
        """(node, first row, attached leading nodes) for each non-leading named node. Rows are
        0-based. A comment or attribute leads the item after it when no blank line separates them
        and it does not share a line with the end of the item before."""
        out: list[tuple[Any, int, list[Any]]] = []
        run: list[Any] = []
        prev_end = -1
        for node in nodes:
            if not node.is_named:
                continue
            row = node.start_point.row
            if node.type in _LEADING:
                if row <= prev_end and not run:
                    continue  # a trailing comment on the line the previous item ended on
                if run and row - run[-1].end_point.row > 1:
                    run = []
                run.append(node)
                continue
            attached = bool(
                run and row - run[-1].end_point.row <= 1 and run[0].start_point.row > prev_end
            )
            out.append((node, run[0].start_point.row if attached else row, run if attached else []))
            run = []
            prev_end = node.end_point.row
        return out

    def _unwrap(self, node: Any) -> Any:
        """The node whose body holds the members: through `export`, templates and declarations."""
        for _ in range(6):
            kind = node.type
            if kind == "export_statement":
                nxt = node.child_by_field_name("declaration") or node.child_by_field_name("value")
                if nxt is None:
                    return node
                node = nxt
            elif kind == "template_declaration":
                named = [
                    c for c in node.named_children
                    if c.type not in _LEADING and c.type != "template_parameter_list"
                ]
                if not named:
                    return node
                node = named[-1]
            elif kind in ("declaration", "type_definition", "field_declaration"):
                ty = node.child_by_field_name("type")
                if ty is not None and ty.type in _CONTAINERS and ty.child_by_field_name("body"):
                    node = ty
                else:
                    return node
            elif kind in ("lexical_declaration", "variable_declaration"):
                decl = next(
                    (c for c in node.named_children if c.type == "variable_declarator"), None
                )
                value = decl.child_by_field_name("value") if decl is not None else None
                if value is not None and value.type in _FUNC_LIKE:
                    node = value
                else:
                    return node
            else:
                return node
        return node

    def _name_of(self, node: Any) -> tuple[str, str, bool]:
        """(display name, member prefix, container) of an item node."""
        inner = self._unwrap(node)
        kind = inner.type
        container = kind in _CONTAINERS
        if kind == "impl_item":
            ty = inner.child_by_field_name("type")
            tr = inner.child_by_field_name("trait")
            type_text = _clip(_text(ty)) if ty is not None else ""
            trait = f"{_clip(_text(tr))} for " if tr is not None else ""
            shown = f"impl {trait}{type_text}"
            return _clip(shown), type_text.split("<", 1)[0], True
        name = self._plain_name(node, inner)
        bare = name
        if container and kind in ("mod_item", "trait_item"):
            display = f"{kind.split('_', 1)[0]} {name}"
        else:
            display = name
        return display, bare, container

    def _plain_name(self, node: Any, inner: Any) -> str:
        probe = inner
        declared = node
        if declared.type == "export_statement":
            declared = declared.child_by_field_name("declaration") or declared
        if declared.type in ("lexical_declaration", "variable_declaration"):
            decl = next(
                (c for c in declared.named_children if c.type == "variable_declarator"), None
            )
            probe = decl if decl is not None else inner
        field = probe.child_by_field_name("name")
        if field is not None:
            return _clip(_text(field))
        if probe.type in ("function_definition", "declaration", "field_declaration",
                          "type_definition"):
            chain = probe.child_by_field_name("declarator")
            for _ in range(8):
                if chain is None:
                    break
                if chain.type in _DECLARATOR_NAMES:
                    return _clip(_text(chain))
                chain = chain.child_by_field_name("declarator")
        return ""

    def _build(self, nodes: Sequence[Any], prefix: str) -> list[_Item]:
        out: list[_Item] = []
        for node, first_row, _leading in self._runs(nodes):
            display, child_prefix, container = self._name_of(node)
            name = display if container else _qualify(prefix, display, self.sep)
            if container and prefix and child_prefix:
                child_prefix = f"{prefix}{self.sep}{child_prefix}"
            out.append(
                _Item(first_row + 1, node.end_point.row + 1, name, child_prefix, container, node)
            )
        return out

    def top(self) -> list[_Item]:
        return self._build(self._root.named_children, "")

    def _child_nodes(self, node: Any) -> list[Any]:
        inner = self._unwrap(node)
        body = inner.child_by_field_name("body")
        if body is not None:
            return list(body.named_children)
        if inner.type in _BODYLESS_CONTAINERS:
            return [c for c in inner.named_children if c.start_point.row > inner.start_point.row]
        return []

    def members(self, item: _Item) -> list[_Item]:
        return self._build(self._child_nodes(item.node), item.prefix)

    # -- Rust code compiled only for tests
    def test_ranges(self) -> list[tuple[int, int]]:
        if self._language != "rust":
            return []
        out: list[tuple[int, int]] = []
        for node in self._root.named_children:
            if node.type == "inner_attribute_item" and _CFG_TEST.search(
                _text(node).replace("#!", "#", 1)
            ):
                return [(1, self._root.end_point.row + 1)]
        self._walk_tests(self._root.named_children, out, 0)
        return sorted(out)

    def _walk_tests(self, nodes: Sequence[Any], out: list[tuple[int, int]], depth: int) -> None:
        for node, first_row, leading in self._runs(nodes):
            if any(_CFG_TEST.search(_text(a)) for a in leading if a.type == "attribute_item"):
                out.append((first_row + 1, node.end_point.row + 1))
            elif depth < _MAX_DEPTH and node.type in ("mod_item", "impl_item", "trait_item"):
                self._walk_tests(self._child_nodes(node), out, depth + 1)


def _inline_test_ranges(lines: Sequence[str]) -> list[tuple[int, int]]:
    """1-based inclusive ranges of top-level Rust `#[cfg(test)] mod x { ... }` blocks, ended by the
    next `}` in column 0 (rustfmt layout). Used only when the file cannot be parsed."""
    out: list[tuple[int, int]] = []
    i = 0
    while i < len(lines):
        if (
            lines[i].rstrip() == "#[cfg(test)]"
            and i + 1 < len(lines)
            and _RUST_TEST_MOD.match(lines[i + 1])
        ):
            j = i + 2
            while j < len(lines) and lines[j].rstrip() != "}":
                j += 1
            if j < len(lines):
                out.append((i + 1, j + 1))
                i = j + 1
                continue
        i += 1
    return out


def _parse(language: str, path: str, text: str) -> tuple[_Backend | None, str]:
    """A backend for the file, or None with the fallback mode that explains why."""
    if language == "python":
        if re.search(r"\r(?!\n)", text):
            return None, SEGMENT_PARSE_FAILED  # `ast` counts a lone CR as a line break
        try:
            return _PyBackend(ast.parse(text), text.split("\n")), SEGMENT_SYMBOLS
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return None, SEGMENT_PARSE_FAILED
    parser_for: dict[str, Callable[[], Any]] = {}
    if language == "rust":
        from riskrated.decisions import analyzer_rust

        parser_for["rust"] = analyzer_rust._parser
    elif language in ("typescript", "javascript"):
        from riskrated.decisions import analyzer_typescript

        grammar = "typescript" if PurePosixPath(path).suffix.lower() in (
            ".ts", ".mts", ".cts"
        ) else "tsx"
        parser_for[language] = lambda: analyzer_typescript._parser(grammar)
    elif language == "java":
        from riskrated.decisions import analyzer_java

        parser_for["java"] = analyzer_java._parser
    elif language == "c":
        from riskrated.decisions import analyzer_c

        parser_for["c"] = analyzer_c._parser
    elif language == "cpp":
        from riskrated.decisions import analyzer_cpp

        parser_for["cpp"] = analyzer_cpp._parser
    else:
        return None, SEGMENT_LINES
    try:
        parser = parser_for[language]()
    except GrammarMissingError:
        return None, SEGMENT_NO_GRAMMAR
    try:
        tree = parser.parse(text.encode("utf-8"))
    except Exception:  # noqa: BLE001 - a parser bug must not stop planning
        return None, SEGMENT_PARSE_FAILED
    if tree.root_node.has_error:
        return None, SEGMENT_PARSE_FAILED
    return _TsBackend(language, tree), SEGMENT_SYMBOLS


# ---------------------------------------------------------------------------------------------
# Cutting
# ---------------------------------------------------------------------------------------------


class _Cutter:
    def __init__(
        self, lines: Sequence[str], backend: _Backend | None, limit: int, group: int
    ) -> None:
        self.lines = lines
        self.backend = backend
        self.limit = limit
        self.group = group
        self.cum = [0]
        for i, line in enumerate(lines, 1):
            self.cum.append(self.cum[-1] + _line_chars(i, line))
        self._origin = 0

    def cost(self, a: int, b: int) -> int:
        return self.cum[b] - self.cum[a - 1]

    def blank(self, a: int, b: int) -> bool:
        return all(not self.lines[i - 1].strip() for i in range(a, b + 1))

    def _new_origin(self) -> int:
        self._origin += 1
        return self._origin

    # -- items to units
    def units(self) -> list[_Unit]:
        n = len(self.lines)
        if self.backend is None:
            return self._block_units(1, n)
        return self._partition(self.backend.top(), 1, n, "", (), False, 0, 0)

    def _partition(
        self, items: Sequence[_Item], lo: int, hi: int, ctx: str, inherit: tuple[str, ...],
        partial: bool, origin: int, depth: int,
    ) -> list[_Unit]:
        kept: list[_Item] = []
        for it in sorted(items, key=lambda x: (x.start, x.end)):
            if it.start > hi or it.start <= (kept[-1].start if kept else lo - 1):
                continue  # starts are strictly increasing, so units partition the lines
            kept.append(it)
        if not kept:
            return self._leaf(lo, hi, inherit, ctx, partial, origin)
        out: list[_Unit] = []
        for i, it in enumerate(kept):
            s = lo if i == 0 else it.start
            e = hi if i == len(kept) - 1 else kept[i + 1].start - 1
            out.extend(self._fit(it, s, e, ctx, inherit, partial, origin, depth))
        return out

    def _leaf(
        self, s: int, e: int, symbols: tuple[str, ...], ctx: str, partial: bool, origin: int
    ) -> list[_Unit]:
        if self.cost(s, e) <= self.limit:
            return [_Unit(s, e, symbols, ctx, partial, origin)]
        return self._split_lines(s, e, symbols, ctx)

    def _fit(
        self, it: _Item, s: int, e: int, ctx: str, inherit: tuple[str, ...], partial: bool,
        origin: int, depth: int,
    ) -> list[_Unit]:
        assert self.backend is not None
        symbols = (it.name,) if it.name else inherit
        threshold = self.group if it.container else self.limit
        kids: list[_Item] = []
        if self.cost(s, e) <= threshold:
            if it.container:
                names = [k.name for k in self.backend.members(it) if k.name]
                symbols = tuple(dict.fromkeys((*symbols, *names)))[:_MAX_SYMBOLS]
            return [_Unit(s, e, symbols, ctx, partial, origin)]
        if depth < _MAX_DEPTH:
            kids = [k for k in self.backend.members(it) if s <= k.start <= e]
        if not kids:
            return self._leaf(s, e, symbols, ctx, partial, origin)
        nctx = f"{ctx} > {it.name}" if ctx and it.name else (it.name or ctx)
        return self._partition(kids, s, e, nctx, symbols, True, self._new_origin(), depth + 1)

    # -- no structure: blocks at blank lines, then any line
    def _block_units(self, lo: int, hi: int) -> list[_Unit]:
        out: list[_Unit] = []
        i = lo
        while i <= hi:
            j = i
            while j <= hi and self.lines[j - 1].strip():
                j += 1
            while j <= hi and not self.lines[j - 1].strip():
                j += 1
            out.extend(self._leaf(i, j - 1, (), "", False, 0))
            i = j
        return out

    def _split_lines(self, lo: int, hi: int, symbols: tuple[str, ...], ctx: str) -> list[_Unit]:
        origin = self._new_origin()
        out: list[_Unit] = []
        s = lo
        while s <= hi:
            e = s
            blank_at = 0
            while e <= hi and (e == s or self.cost(s, e) <= self.limit):
                if not self.lines[e - 1].strip():
                    blank_at = e
                e += 1
            e -= 1
            if e < hi and blank_at > s and self.cost(s, blank_at) * 4 >= self.limit:
                e = blank_at
            out.append(_Unit(s, e, symbols, ctx, True, origin))
            s = e + 1
        return out

    # -- test ranges, whitespace, grouping
    def trim_tests(self, units: list[_Unit], tests: Sequence[tuple[int, int]]) -> list[_Unit]:
        if not tests:
            return units
        out: list[_Unit] = []
        for u in units:
            pieces = [(u.start, u.end)]
            for a, b in tests:
                nxt: list[tuple[int, int]] = []
                for s, e in pieces:
                    if b < s or a > e:
                        nxt.append((s, e))
                        continue
                    if s < a:
                        nxt.append((s, a - 1))
                    if e > b:
                        nxt.append((b + 1, e))
                pieces = nxt
            trimmed = pieces != [(u.start, u.end)]
            for s, e in pieces:
                out.append(replace(u, start=s, end=e, partial=u.partial or trimmed))
        return out

    def merge_blank(self, units: list[_Unit]) -> list[_Unit]:
        out: list[_Unit] = []
        for idx, u in enumerate(units):
            if not self.blank(u.start, u.end):
                out.append(u)
                continue
            if out and out[-1].end + 1 == u.start:
                out[-1] = replace(out[-1], end=u.end)
            elif idx + 1 < len(units) and u.end + 1 == units[idx + 1].start:
                units[idx + 1] = replace(units[idx + 1], start=u.start)
            else:
                out.append(u)
        return out

    def group_units(self, units: list[_Unit]) -> list[_Unit]:
        out: list[_Unit] = []
        for u in units:
            if out:
                last = out[-1]
                if (
                    last.end + 1 == u.start
                    and last.origin == u.origin
                    and last.partial == u.partial
                    and self.cost(last.start, u.end) <= self.group
                ):
                    syms = tuple(dict.fromkeys((*last.symbols, *u.symbols)))[:_MAX_SYMBOLS]
                    out[-1] = replace(last, end=u.end, symbols=syms)
                    continue
            out.append(u)
        return out


def segment_file(
    path: str,
    language: str,
    raw: bytes,
    *,
    max_input_chars: int,
    decision_lines: Sequence[int] = (),
    group_chars: int = DEFAULT_GROUP_CHARS,
) -> SegmentedFile:
    """Cut one file into slices. `raw` is the file's bytes (UTF-8); `max_input_chars` is the source
    budget of one request; `decision_lines` are the 1-based lines where decisions start."""
    sha = hashlib.sha256(raw).hexdigest()
    text = raw.decode("utf-8", errors="replace").removeprefix("\ufeff")
    clean, counts = scrub(text, keep_lines=True)
    lines = clean.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    lines = [x.removesuffix("\r") for x in lines]
    total = len(lines)
    if total == 0:
        return SegmentedFile(path, language, sha, 0, (), (), SEGMENT_LINES, ())

    backend, mode = _parse(language, path, text)
    tests: list[tuple[int, int]] = []
    if language == "rust":
        tests = backend.test_ranges() if backend is not None else _inline_test_ranges(lines)
    limit = slice_limit(max_input_chars, path)
    cutter = _Cutter(lines, backend, limit, min(limit, group_chars))
    units = cutter.units()
    units = cutter.trim_tests(units, tests)
    units = cutter.merge_blank(units)
    units = cutter.group_units(units)

    where = sorted(decision_lines)
    slices: list[Slice] = []
    for u in units:
        head = _header(u.start, u.end, total, u.symbols, u.ctx, u.partial)
        slices.append(
            Slice(
                path=path, start=u.start, end=u.end, symbols=u.symbols,
                chars=len(head) + cutter.cost(u.start, u.end),
                decisions=bisect.bisect_right(where, u.end) - bisect.bisect_left(where, u.start),
                sha256=sha, partial=u.partial, context=u.ctx,
            )
        )
    return SegmentedFile(
        path=path, language=language, sha256=sha, lines_total=total, slices=tuple(slices),
        test_ranges=tuple(tests), segmentation=mode, lines=tuple(lines),
        redactions=tuple(sorted(counts.items())),
    )
