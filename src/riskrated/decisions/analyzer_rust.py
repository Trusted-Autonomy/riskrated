"""Rust decision analyzer on tree-sitter-rust (plan 02, T4/T4s/T5).

Needs the optional ``rust`` extra (``tree-sitter`` and ``tree-sitter-rust``). Without it, any Rust
file in an enabled scan raises ``GrammarMissingError`` (exit 2): a missing grammar never turns
into a skipped file.

What it reports as a *decision*: every boolean expression with at least one of

* ``&&`` / ``||`` (short circuit), wherever it appears: ``if`` / ``else if`` / ``while`` conditions,
  ``match`` guards, value-position ``if`` (ternary-like), ``return`` values and function tails,
  assignments, call and macro arguments, closure bodies, ``assert!`` and friends;
* ``!`` over a compound (``!`` is a ``Not`` node, also around a plain operand inside a decision);
* a ``let`` chain (``if let Some(x) = f() && x > 1``, edition 2024) or ``if let ... && cond``: each
  ``let`` scrutinee is one opaque condition (its pattern bindings are not modelled);
* a non-short-circuit ``&`` / ``|`` whose two operands are both boolean-valued by syntax alone (a
  comparison, ``&&`` / ``||``, ``!``, ``true`` / ``false``, ``matches!`` or a nested ``&`` / ``|``
  of those). ``flags & MASK`` is not a decision. Both operands are always evaluated; the decision
  carries ``_BIT_NOTE``. Its ids use the ``bit<k>`` counter.

A single ``if x {`` or ``let ok = x;`` is not a decision. Comparisons are leaves.

Macros (token trees are not expressions, so the analyzer re-parses what it can):

* ``assert!`` / ``debug_assert!``: the first argument is the condition (form ``assert``); the
  message arguments are re-parsed and searched for nested decisions.
* ``assert_eq!`` / ``assert_ne!`` / ``debug_assert_eq!`` / ``debug_assert_ne!``: the equality is a
  leaf; every argument is re-parsed and searched, so only operands containing ``&&`` / ``||``
  yield decisions.
* ``matches!``: the first argument is searched; an optional ``if`` guard in the second is a
  decision (form ``match-guard``); the pattern is not analyzed.
* Every other macro whose token tree contains a binary ``&&`` / ``||`` at any depth (``println!``,
  ``format!``, ``vec!``, ``write!``, ``panic!``, user macros...) yields ONE decision for the
  outermost invocation, marked unanalyzable with the reason "inside macro <name>!". A
  ``macro_rules!`` definition containing them is handled the same way ("inside macro_rules!
  <name>"). The decision is a single opaque condition whose text is the whole invocation, so the
  hash covers the invocation. ``&&x`` (reference) and ``|| x`` (closure) are not binary uses.

Assigned booleans use the same conservative single-assignment rule as the Python analyzer: ``let
ok = a && b;`` followed by ``if ok`` is merged into the consuming decision when ``ok`` is bound
exactly once (shadowing and re-assignment count as a re-bind), read exactly once, read in a later
statement of the same block, not inside a closure or nested fn, and no name in the expression is
re-bound in between. Otherwise the decision is kept and marked unanalyzable. Mutation through
``&mut`` borrows is counted as a re-bind; mutation through method calls is invisible.

Ids: ``<path>::<function>::<ordinal>``. Functions are ``name`` (free fn), ``Type::name``
(inherent method), ``Type::Trait::name`` (trait impl method), ``Trait::name`` (trait default
method) and ``mod::name`` inside modules. A nested ``fn`` item is its own function
(``outer::inner``). Closure decisions belong to the enclosing function and use the ``closure<k>``
counter. Decisions outside any function (``const``, ``static``, item-level macros) are in
``<module>``. ``#[cfg(test)]`` / ``#[test]`` context is recorded as a semantic note; nothing is
special-cased by path.

Parse policy: any ERROR or MISSING node makes the file a ``ParseFailure``, with one repair. Rust
allows an attribute on a struct-pattern field (``Ev::Job { id, #[cfg(windows)] handle, .. }``) and
the grammar does not, which used to fail the whole file. After a failed parse only, such attributes
are blanked with spaces (same bytes, same lines), the file is parsed again, and each blanked
attribute is reported (``parsegaps``). Anything else that fails still fails the file. See
``_repair_field_attributes``.
"""

from __future__ import annotations

import importlib
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from typing import Any

from riskrated.decisions import parsegaps
from riskrated.decisions.coupling import classify
from riskrated.decisions.fold import build as fold_build
from riskrated.decisions.fold import constant_reason, facts_of
from riskrated.decisions.ir import (
    And,
    Cond,
    Decision,
    Expr,
    Not,
    Or,
    Span,
    condition_label,
    expression_hash,
    make_decision_id,
    normalize,
)
from riskrated.decisions.literals import bool_const
from riskrated.decisions.reads import RustReader, tree_reads
from riskrated.decisions.solver import DEFAULT_CONDITION_CAP, EvalModel
from riskrated.errors import GrammarMissingError

LANGUAGE = "rust"
SEMANTICS = EvalModel.SHORT_CIRCUIT
ANALYZER_ID = "rust-ts-v1"
GRAMMAR_PACKAGE = "tree-sitter-rust"
INSTALL_HINT = "pip install 'riskrated[rust]'  (or: uv sync --extra rust)"

_MAX_DEPTH = 250  # nesting of one expression tree; deeper is a per-file failure, not a traceback

_BIT_NOTE = (
    "bitwise & / | between boolean-valued operands: both operands are always evaluated (no short "
    "circuit), and U means the operand cannot change the outcome, not that it was skipped. If an "
    "operand is an integer (a `!x` that is bitwise not) the operator is not boolean logic"
)
_LET_NOTE = (
    "let chain / if-let: each `let` scrutinee is one opaque condition; pattern bindings and the "
    "fallibility of the pattern are not modelled. let chains need edition 2024"
)
_CFG_TEST_NOTE = "inside #[cfg(test)] code (compiled only for tests; not special-cased)"
_TEST_FN_NOTE = "inside a #[test] function (not special-cased)"

_COMMENTS = frozenset({"line_comment", "block_comment"})
_SKIP = frozenset({"attribute_item", "inner_attribute_item", "line_comment", "block_comment"})
_ATOMIC = frozenset({"string_literal", "raw_string_literal", "char_literal"})
_COMPARISON_OPS = frozenset({"==", "!=", "<", ">", "<=", ">="})
_ASSERT_MACROS = frozenset({"assert", "debug_assert"})
_ASSERT_EQ_MACROS = frozenset({"assert_eq", "assert_ne", "debug_assert_eq", "debug_assert_ne"})
_PANIC_MACROS = frozenset({"panic", "unreachable", "todo", "unimplemented"})
# Macros whose arguments are ordinary expressions (read by re-parsing the token tree); those that
# read no variable; anything else is unknown to the coupling reader.
_READ_MACROS = (
    _ASSERT_MACROS
    | _ASSERT_EQ_MACROS
    | _PANIC_MACROS
    | frozenset(
        {
            "dbg",
            "vec",
            "format",
            "format_args",
            "print",
            "println",
            "eprint",
            "eprintln",
            "write",
            "writeln",
        }
    )
)
_NO_READ_MACROS = frozenset(
    {
        "cfg",
        "line",
        "column",
        "file",
        "module_path",
        "stringify",
        "concat",
        "env",
        "option_env",
        "include_str",
        "include_bytes",
        "compile_error",
    }
)
_INLINE_CAPTURE = re.compile(r"(?<!\{)\{[A-Za-z_]")
_OPERAND_END = frozenset(
    {
        "identifier",
        "integer_literal",
        "float_literal",
        "string_literal",
        "raw_string_literal",
        "char_literal",
        "boolean_literal",
        "token_tree",
        "self",
        "crate",
        "super",
        "metavariable",
        "primitive_type",
        "?",
    }
)
_PATTERN_OWNERS = frozenset({"let_declaration", "let_condition", "parameter", "for_expression"})
_ASSIGN_KINDS = frozenset({"assignment_expression", "compound_assignment_expr"})
_BRANCH_FORMS = frozenset({"if", "while", "ternary", "assert", "match-guard", "return"})


class ParseFailure(Exception):
    """The source could not be parsed. Callers must fail closed for in-scope files."""


# --------------------------------------------------------------------------------------------
# grammar loading
# --------------------------------------------------------------------------------------------

_PARSER: Any = None


def grammar_version() -> str | None:
    """The installed tree-sitter-rust version, or None when the extra is not installed."""
    from importlib import metadata

    try:
        return metadata.version(GRAMMAR_PACKAGE)
    except metadata.PackageNotFoundError:
        return None


def _parser() -> Any:
    global _PARSER
    if _PARSER is None:
        try:
            ts = importlib.import_module("tree_sitter")
            rust = importlib.import_module("tree_sitter_rust")
            _PARSER = ts.Parser(ts.Language(rust.language()))
        except ImportError as exc:
            raise GrammarMissingError(
                "cannot read Rust files: the optional grammar packages (tree-sitter, "
                f"tree-sitter-rust) are not installed. Install them with: {INSTALL_HINT}. "
                "Rust files are never skipped silently; to scan Python only, drop rust from "
                "--languages or [scan] languages"
            ) from exc
    return _PARSER


# --------------------------------------------------------------------------------------------
# raw trees
# --------------------------------------------------------------------------------------------


@dataclass(slots=True)
class _L:
    text: str
    norm: str
    ident: str | None  # the name when the leaf is a bare identifier (a possible variable read)
    off: int  # original byte offset of the leaf
    const: bool | None = None  # the condition's value when the operand is a boolean literal
    reads: tuple[str, ...] | None = None  # variables the leaf reads (None: unreadable)
    unread: str = ""  # why `reads` is None


@dataclass(slots=True)
class _N:
    child: _T


@dataclass(slots=True)
class _A:
    children: list[_T]


@dataclass(slots=True)
class _O:
    children: list[_T]


_T = _L | _N | _A | _O

Pos = tuple[int, int]


@dataclass(slots=True)
class _Raw:
    node: Any  # the peeled root node (main tree only meaningful for data flow)
    span: Span
    scope: str
    form: str
    tree: _T
    consequence: str
    unanalyzable: str | None = None
    merged_from: list[Span] = field(default_factory=list)
    guards: list[tuple[str, int]] = field(default_factory=list)
    assign_var: str | None = None
    assign_stmt: Any = None
    dropped: bool = False
    kind: str = ""
    bit: bool = False
    let: bool = False
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FunctionInfo:
    """A ``fn`` item as the analyzer names it: ``qualified`` is the decision-id function part
    (``Type::Trait::name``), ``name`` the bare identifier, lines are 1-based, and ``start_line``
    is the line of the ``fn`` item itself (not its attributes)."""

    qualified: str
    name: str
    start_line: int
    end_line: int
    is_test: bool


@dataclass(slots=True)
class _Scope:
    name: str
    node: Any
    kind: str  # module | function
    raws: list[_Raw] = field(default_factory=list)
    pending: list[_Raw] = field(default_factory=list)


@dataclass(slots=True)
class _Cx:
    """One parsed tree being walked: the file, or a re-parsed macro argument."""

    src: bytes
    shift: int  # original offset = offset in this tree + shift
    parents: dict[int, Any]
    fields: dict[int, str | None]
    wrapper: Any = None  # the synthetic `let _ = (...)` of a re-parsed argument
    form: str = "argument"
    consequence: str = ""
    keep: Any = None  # the parsed tree, kept alive while its nodes are in use


def _collapse(text: str) -> str:
    return " ".join(text.split())


def _leaves(tree: _T) -> list[_L]:
    out: list[_L] = []
    stack: list[_T] = [tree]
    while stack:
        cur = stack.pop()
        if isinstance(cur, _L):
            out.append(cur)
        elif isinstance(cur, _N):
            stack.append(cur.child)
        else:
            stack.extend(reversed(cur.children))
    return out


def _has_not(expr: Expr) -> bool:
    if isinstance(expr, Not):
        return True
    if isinstance(expr, Cond):
        return False
    return any(_has_not(child) for child in expr.children)


def _index(root: Any) -> tuple[dict[int, Any], dict[int, str | None]]:
    parents: dict[int, Any] = {}
    fields: dict[int, str | None] = {}
    stack = [root]
    while stack:
        node = stack.pop()
        for i, child in enumerate(node.children):
            parents[child.id] = node
            fields[child.id] = node.field_name_for_child(i)
            stack.append(child)
    return parents, fields


def _first_error(root: Any) -> Any:
    stack = [root]
    found = root
    while stack:
        node = stack.pop()
        if node.type == "ERROR" or node.is_missing:
            return node
        for child in reversed(node.children):
            if child.has_error or child.is_missing:
                stack.append(child)
    return found


# --------------------------------------------------------------------------------------------
# the one repair: an attribute on a struct-pattern field (grammar gap)
# --------------------------------------------------------------------------------------------

_TEXTUAL = frozenset(
    {"line_comment", "block_comment", "string_literal", "raw_string_literal", "char_literal"}
)
_ATTR_OPEN = re.compile(rb"#[ \t\r\n]*\[")
# What may follow the attribute: a field pattern (`name`, `ref mut name`, `name: pat`, `0: pat`).
# Not `..`: rustc rejects an attribute there. Shapes that are not struct patterns (a struct
# definition's field, an enum variant) also match here; the check on the repaired tree throws
# those out.
_FIELD_START = re.compile(
    rb"(?:ref[ \t\r\n]+)?(?:mut[ \t\r\n]+)?[A-Za-z_][A-Za-z0-9_]*[ \t\r\n]*[:,}]"
    rb"|[0-9]+[ \t\r\n]*:"
)
_MAX_REPAIR_ATTRIBUTES = 200  # a file with more than this is not a one-off gap: it fails as before
_SPACE = b" \t\r\n"


@dataclass(frozen=True, slots=True)
class StrippedAttribute:
    start: int  # byte offset of `#`
    end: int  # byte offset after `]`
    line: int
    text: str


def _textual_ranges(root: Any) -> list[tuple[int, int]]:
    """Byte ranges of comments and literals in a (possibly broken) tree, sorted."""
    out: list[tuple[int, int]] = []
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type in _TEXTUAL:
            out.append((node.start_byte, node.end_byte))
            continue
        stack.extend(node.children)
    out.sort()
    return out


def _in_ranges(ranges: list[tuple[int, int]], pos: int) -> bool:
    k = bisect_right(ranges, (pos, 1 << 62)) - 1
    return k >= 0 and ranges[k][0] <= pos < ranges[k][1]


def _attribute_end(data: bytes, open_at: int) -> int | None:
    """Offset after the `]` that closes the `[` at `open_at`, skipping string literals."""
    depth = 0
    i = open_at
    n = len(data)
    while i < n:
        ch = data[i]
        if ch == 0x22:  # a string literal: `\"` does not end it
            i += 1
            while i < n and data[i] != 0x22:
                i += 2 if data[i] == 0x5C else 1
        elif ch == 0x5B:
            depth += 1
        elif ch == 0x5D:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _field_attribute_candidates(
    data: bytes, line_starts: list[int], textual: list[tuple[int, int]]
) -> list[StrippedAttribute]:
    """Outer attributes `#[...]` written where a struct-pattern field could start: right after a
    `,` or `{` (other attributes and comments in between are skipped) and right before a field
    pattern. Text inside comments and literals is never a candidate."""
    found: list[StrippedAttribute] = []
    for m in _ATTR_OPEN.finditer(data):
        if _in_ranges(textual, m.start()):
            continue
        end = _attribute_end(data, m.end() - 1)
        if end is None:
            continue
        found.append(StrippedAttribute(m.start(), end, 0, ""))
    spans = [(a.start, a.end) for a in found]
    starts = {a.start for a in found}
    ends = {a.end for a in found}
    out: list[StrippedAttribute] = []
    for a in found:
        before = a.start
        while before > 0:  # back over white space, comments, and attributes just before this one
            p = before - 1
            if data[p] in _SPACE:
                before = p
            elif _in_ranges(textual, p):
                before = next(lo for lo, hi in textual if lo <= p < hi)
            elif before in ends:
                before = next(lo for lo, hi in spans if hi == before)
            else:
                break
        if before == 0 or data[before - 1] not in b",{":
            continue
        after = a.end
        while after < len(data):  # forward over white space, comments and attributes
            if data[after] in _SPACE:
                after += 1
            elif _in_ranges(textual, after):
                after = next(hi for lo, hi in textual if lo <= after < hi)
            elif after in starts:
                after = next(hi for lo, hi in spans if lo == after)
            else:
                break
        if _FIELD_START.match(data, after) is None:
            continue
        line = bisect_right(line_starts, a.start)
        raw = data[a.start : a.end].decode("utf-8", errors="replace")
        out.append(StrippedAttribute(a.start, a.end, line, " ".join(raw.split())))
    return out


def _blank(data: bytes, attrs: list[StrippedAttribute]) -> bytes:
    """`data` with each attribute replaced by spaces; line breaks stay, so every offset, line and
    column outside the attributes is unchanged."""
    out = bytearray(data)
    for a in attrs:
        for i in range(a.start, a.end):
            if out[i] not in b"\r\n":
                out[i] = 0x20
    return bytes(out)


def _only_in_struct_patterns(root: Any, attrs: list[StrippedAttribute]) -> list[StrippedAttribute]:
    """The attributes whose blanked place is directly inside a `struct_pattern` of `root`."""
    return [
        a
        for a in attrs
        if (node := root.descendant_for_byte_range(a.start, a.end)) is not None
        and node.type == "struct_pattern"
    ]


def _repair_field_attributes(
    parser: Any, data: bytes, line_starts: list[int], failed_root: Any
) -> tuple[bytes, Any, list[StrippedAttribute]] | None:
    """The one repair, tried only on a file that failed to parse: blank every attribute that sits
    on a struct-pattern field, parse again, and accept only if the file then has no error and each
    blanked attribute lies directly inside a struct pattern. Two extra parses at most. None when
    nothing qualifies or the file still fails (the caller reports the original error)."""
    candidates = _field_attribute_candidates(data, line_starts, _textual_ranges(failed_root))
    if not candidates or len(candidates) > _MAX_REPAIR_ATTRIBUTES:
        return None
    for _attempt in range(2):
        blanked = _blank(data, candidates)
        tree = parser.parse(blanked)
        root = tree.root_node
        if root.has_error or root.is_missing:
            return None
        kept = _only_in_struct_patterns(root, candidates)
        if len(kept) == len(candidates):
            return blanked, tree, candidates
        if not kept:
            return None
        candidates = kept  # a look-alike that is valid code stays as written; parse once more
    return None


class _Extractor:
    def __init__(self, source: str, path: str, condition_cap: int) -> None:
        self.path = path
        self.cap = condition_cap
        if source.startswith("﻿"):
            source = source[1:]
        data = source.encode("utf-8")
        parser = _parser()
        tree = parser.parse(data)
        root = tree.root_node
        self.stripped: list[StrippedAttribute] = []
        self.line_starts = [0]
        for m in re.finditer(b"\n", data):
            self.line_starts.append(m.end())
        if root.has_error or root.is_missing:
            repaired = _repair_field_attributes(parser, data, self.line_starts, root)
            if repaired is None:
                bad = _first_error(root)
                line, col = bad.start_point
                what = "missing token" if bad.is_missing else "syntax error"
                raise ParseFailure(
                    f"{path}: {what} near line {line + 1}, column {col + 1} "
                    f"(tree-sitter-rust {grammar_version()}); the file was not analyzed"
                )
            data, tree, self.stripped = repaired
            root = tree.root_node
        self.tree = tree  # keep the tree alive: nodes refer into it
        self.root = root
        parents, fields = _index(root)
        self.cx = _Cx(data, 0, parents, fields)
        self.main = self.cx
        self.all_raws: list[_Raw] = []
        self.fn_info: list[FunctionInfo] = []
        self.stack: list[str] = []
        self.closure_depth = 0
        self.cfg_test = 0
        self.test_fn = 0
        self.keep: list[Any] = []
        self.reader = RustReader(self._macro_roots)
        self.used_bit = False
        self.used_let = False
        self._idents: dict[int, dict[str, list[Any]]] = {}
        self._strings: dict[int, list[str]] = {}

    # ---------------------------------------------------------------- helpers

    def _text(self, node: Any) -> str:
        return self.cx.src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    def _lc(self, off: int) -> Pos:
        k = bisect_right(self.line_starts, off) - 1
        return (k + 1, off - self.line_starts[k])

    def _span(self, node: Any) -> Span:
        return Span(
            *self._lc(node.start_byte + self.cx.shift), *self._lc(node.end_byte + self.cx.shift)
        )

    def _parent(self, node: Any) -> Any:
        return self.cx.parents.get(node.id)

    def _field(self, node: Any) -> str | None:
        return self.cx.fields.get(node.id)

    @staticmethod
    def _named(node: Any) -> list[Any]:
        return [c for c in node.named_children if c.type not in _COMMENTS]

    def _peel(self, node: Any) -> Any:
        while node.type == "parenthesized_expression":
            inner = self._named(node)
            if not inner:
                break
            node = inner[0]
        return node

    def _guard(self, depth: int) -> None:
        if depth > _MAX_DEPTH:
            raise ParseFailure(
                f"{self.path}: expression nesting deeper than {_MAX_DEPTH}; the file was not "
                "analyzed"
            )

    def _norm(self, node: Any) -> str:
        out: list[str] = []
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.type in _COMMENTS:
                continue
            if cur.type in _ATOMIC or cur.child_count == 0:
                out.append(self._text(cur))
                continue
            stack.extend(reversed(cur.children))
        return " ".join(out)

    def _leaf(self, node: Any) -> _L:
        ident = self._text(node) if node.type == "identifier" else None
        reads, unread = tree_reads(self.reader, node)
        return _L(
            _collapse(self._text(node)),
            self._norm(node),
            ident,
            node.start_byte + self.cx.shift,
            bool_const(node),
            reads,
            unread,
        )

    # ---------------------------------------------------------------- operator classification

    @staticmethod
    def _operator(node: Any) -> str | None:
        op = node.child_by_field_name("operator")
        return None if op is None else str(op.type)

    def _bang_operand(self, node: Any) -> Any:
        """The operand of a `!` unary expression, else None."""
        if node.type != "unary_expression" or node.children[0].type != "!":
            return None
        rest = self._named(node)
        return rest[-1] if rest else None

    def _strict_bool(self, node: Any) -> bool:
        """Boolean-valued by syntax alone: lets `a & b` be read as logic, not bit maths."""
        n = self._peel(node)
        t = n.type
        if t == "boolean_literal":
            return True
        if t == "binary_expression":
            op = self._operator(n)
            if op in _COMPARISON_OPS or op in ("&&", "||"):
                return True
            if op in ("&", "|"):
                return self._strict_bool(n.child_by_field_name("left")) and self._strict_bool(
                    n.child_by_field_name("right")
                )
            return False
        if t == "unary_expression":
            return self._bang_operand(n) is not None
        if t == "macro_invocation":
            return self._macro_name(n) == "matches"
        return False

    def _compound(self, node: Any) -> bool:
        n = self._peel(node)
        t = n.type
        if t == "binary_expression":
            op = self._operator(n)
            if op in ("&&", "||"):
                return True
            if op in ("&", "|"):
                return self._strict_bool(n.child_by_field_name("left")) and self._strict_bool(
                    n.child_by_field_name("right")
                )
            return False
        if t == "unary_expression":
            operand = self._bang_operand(n)
            return operand is not None and self._compound(operand)
        return bool(t == "let_chain")

    def _kind(self, node: Any) -> str:
        if self.closure_depth:
            return "closure"
        base = self._peel(node)
        while (operand := self._bang_operand(base)) is not None:
            base = self._peel(operand)
        if base.type == "binary_expression" and self._operator(base) in ("&", "|"):
            return "bit"
        return ""

    # ---------------------------------------------------------------- traversal

    def run(self) -> list[Decision]:
        scope = _Scope("<module>", None, "module")
        self._walk(self.root, scope)
        self._close(scope)
        return self._finalize()

    def _walk(self, start: Any, scope: _Scope) -> None:
        stack = [start]
        while stack:
            node = stack.pop()
            t = node.type
            if t in _SKIP:
                continue
            if t == "function_item":
                self._function(node, scope)
            elif t == "closure_expression":
                self._closure(node, scope)
            elif t in ("impl_item", "trait_item", "mod_item"):
                self._container(node, scope)
            elif t == "macro_invocation":
                self._macro(node, scope)
            elif t == "macro_definition":
                self._macro_definition(node, scope)
            elif self._compound(node):
                self._root(node, scope)
            else:
                stack.extend(reversed(node.children))

    def _qualified(self, name: str) -> str:
        return "::".join([*self.stack, name])

    def _function(self, node: Any, scope: _Scope) -> None:
        name_node = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        if name_node is None or body is None:
            return
        name = self._text(name_node)
        inner = _Scope(self._qualified(name), node, "function")
        saved = self.closure_depth
        self.closure_depth = 0
        flags = self._enter_item(node)
        self.fn_info.append(
            FunctionInfo(
                inner.name,
                name,
                node.start_point[0] + 1,
                node.end_point[0] + 1,
                bool(flags[1]),
            )
        )
        self.stack.append(name)
        self._walk(body, inner)
        self.stack.pop()
        self._leave_item(flags)
        self.closure_depth = saved
        self._close(inner)

    def _closure(self, node: Any, scope: _Scope) -> None:
        body = node.child_by_field_name("body")
        if body is None:
            return
        self.closure_depth += 1
        self._walk(body, scope)
        self.closure_depth -= 1

    def _type_name(self, node: Any) -> str:
        t = node.type
        if t == "generic_type":
            inner = node.child_by_field_name("type")
            return self._type_name(inner) if inner is not None else _collapse(self._text(node))
        if t == "scoped_type_identifier":
            name = node.child_by_field_name("name")
            return self._text(name) if name is not None else _collapse(self._text(node))
        if t == "reference_type":
            inner = node.child_by_field_name("type")
            return "&" + (self._type_name(inner) if inner is not None else "")
        return _collapse(self._text(node))

    def _container(self, node: Any, scope: _Scope) -> None:
        body = node.child_by_field_name("body")
        parts: list[str] = []
        if node.type == "impl_item":
            typ = node.child_by_field_name("type")
            trait = node.child_by_field_name("trait")
            if typ is not None:
                parts.append(self._type_name(typ))
            if trait is not None:
                parts.append(self._type_name(trait))
        else:
            name = node.child_by_field_name("name")
            if name is not None:
                parts.append(self._text(name))
        if body is None:
            return
        flags = self._enter_item(node)
        self.stack.extend(parts)
        self._walk(body, scope)
        del self.stack[len(self.stack) - len(parts) :]
        self._leave_item(flags)

    def _enter_item(self, node: Any) -> tuple[int, int]:
        cfg = test = 0
        sib = node.prev_sibling
        while sib is not None and (sib.type == "attribute_item" or sib.type in _COMMENTS):
            if sib.type == "attribute_item":
                attr = re.sub(r"\s+", "", self._text(sib))
                inner = re.fullmatch(r"#\[cfg\((.*)\)\]", attr)
                if inner and re.search(r"\btest\b", inner.group(1)) and "not(test)" not in attr:
                    cfg = 1
                if re.fullmatch(r"#\[(?:[\w:]+::)?test(?:\(.*\))?\]", attr):
                    test = 1
            sib = sib.prev_sibling
        self.cfg_test += cfg
        self.test_fn += test
        return cfg, test

    def _leave_item(self, flags: tuple[int, int]) -> None:
        self.cfg_test -= flags[0]
        self.test_fn -= flags[1]

    def _context_notes(self) -> tuple[str, ...]:
        notes: list[str] = []
        if self.cfg_test:
            notes.append(_CFG_TEST_NOTE)
        if self.test_fn:
            notes.append(_TEST_FN_NOTE)
        return tuple(notes)

    # ---------------------------------------------------------------- tree building

    def _build(self, node: Any, wl: list[Any], depth: int = 0) -> _T:
        self._guard(depth)
        n = self._peel(node)
        t = n.type
        if t == "binary_expression":
            op = self._operator(n)
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if op in ("&&", "||"):
                pair_ = [self._build(left, wl, depth + 1), self._build(right, wl, depth + 1)]
                return _A(pair_) if op == "&&" else _O(pair_)
            if op in ("&", "|") and self._strict_bool(left) and self._strict_bool(right):
                self.used_bit = True
                pair = [self._build(left, wl, depth + 1), self._build(right, wl, depth + 1)]
                return _A(pair) if op == "&" else _O(pair)
        if t == "unary_expression":
            operand = self._bang_operand(n)
            if operand is not None:
                return _N(self._build(operand, wl, depth + 1))
        if t == "let_chain":
            self.used_let = True
            kids: list[_T] = []
            for item in self._named(n):
                if item.type == "let_condition":
                    wl.append(item)
                    kids.append(self._leaf(item))
                else:
                    kids.append(self._build(item, wl, depth + 1))
            return _A(kids)
        wl.append(n)
        return self._leaf(n)

    # ---------------------------------------------------------------- roots

    def _if_form(self, node: Any) -> str:
        outer = node
        while True:
            up = self._parent(outer)
            if up is not None and up.type == "else_clause":
                grand = self._parent(up)
                if grand is None:
                    break
                outer = grand
            else:
                break
        up = self._parent(outer)
        has_alt = outer.child_by_field_name("alternative") is not None
        if (
            has_alt
            and up is not None
            and (up.type != "expression_statement" or self._is_tail_statement(up))
        ):
            return "ternary"
        return "if"

    def _is_tail_statement(self, stmt: Any) -> bool:
        """tree-sitter wraps a block's final `if`/`match` in an expression_statement even when it
        has no `;` and so is the block's value. Such a statement is a value-position expression."""
        kids = stmt.children
        if not kids or kids[-1].type == ";":
            return False
        block = self._parent(stmt)
        named = self._named(block) if block is not None else []
        return block is not None and block.type == "block" and bool(named) and named[-1] == stmt

    def _form(self, node: Any, parent: Any, fld: str | None) -> str:
        if parent is None:
            return "other"
        if self.cx.wrapper is not None and parent == self.cx.wrapper:
            return self.cx.form
        pt = parent.type
        if pt == "if_expression":
            return self._if_form(parent) if fld == "condition" else "other"
        if pt == "while_expression":
            return "while" if fld == "condition" else "other"
        if pt == "match_pattern":
            return "match-guard" if fld == "condition" else "other"
        if pt == "return_expression":
            return "return"
        if pt == "closure_expression":
            return "return" if fld == "body" else "other"
        if pt == "let_declaration":
            if fld != "value":
                return "other"
            return "let-else" if parent.child_by_field_name("alternative") else "assign"
        if pt in _ASSIGN_KINDS:
            return "assign" if fld == "right" else "other"
        if pt in ("const_item", "static_item"):
            return "assign" if fld == "value" else "other"
        if pt == "expression_statement":
            return "expression-statement"
        if pt == "block":
            named = self._named(parent)
            up = self._parent(parent)
            if named and named[-1] == node and up is not None:
                if up.type in ("function_item", "closure_expression"):
                    return "return"
            return "other"
        if pt == "arguments":
            return "argument"
        return "other"

    def _describe(self, node: Any) -> str:
        if node is None:
            return "nothing"
        t = node.type
        if t in ("block", "unsafe_block", "async_block"):
            items = self._named(node)
            return self._describe(items[0]) if items else "nothing"
        if t == "expression_statement":
            items = self._named(node)
            return self._describe(items[0]) if items else "nothing"
        if t == "return_expression":
            return "return"
        if t == "break_expression":
            return "break"
        if t == "continue_expression":
            return "continue"
        if t == "macro_invocation":
            name = self._macro_name(node)
            return f"panic via {name}!" if name in _PANIC_MACROS else f"call {name}!"
        if t == "call_expression":
            fn = node.child_by_field_name("function")
            return f"call {_collapse(self._text(fn))}" if fn is not None else "call"
        if t in _ASSIGN_KINDS or t == "let_declaration":
            return "assign"
        return str(t).removesuffix("_expression")

    def _consequence(self, form: str, node: Any, parent: Any) -> str:
        if self.cx.wrapper is not None and parent == self.cx.wrapper:
            return self.cx.consequence
        pt = parent.type if parent is not None else ""
        if form in ("if", "ternary") and pt == "if_expression":
            then = parent.child_by_field_name("consequence")
            if form == "ternary":
                return "selects one of two expressions"
            return f"then: {self._describe(then)}"
        if form == "while" and pt == "while_expression":
            return f"loop body: {self._describe(parent.child_by_field_name('body'))}"
        if form == "match-guard" and pt == "match_pattern":
            arm = self._parent(parent)
            value = arm.child_by_field_name("value") if arm is not None else None
            return f"arm body: {self._describe(value)}"
        if form == "return":
            return "returned to caller"
        if form in ("assign", "let-else"):
            target = None
            if pt == "let_declaration":
                target = parent.child_by_field_name("pattern")
            elif pt in _ASSIGN_KINDS:
                target = parent.child_by_field_name("left")
            elif pt in ("const_item", "static_item"):
                target = parent.child_by_field_name("name")
            text = f"assigned to {_collapse(self._text(target))}" if target is not None else ""
            if form == "let-else":
                return (text or "bound") + "; the else block runs when the pattern fails"
            return text or "assigned"
        if form == "argument" and pt == "arguments":
            call = self._parent(parent)
            fn = call.child_by_field_name("function") if call is not None else None
            return f"passed to {_collapse(self._text(fn))}" if fn is not None else "passed"
        if form == "expression-statement":
            return "evaluated for side effects (short-circuit control flow)"
        return "used as a value"

    def _root(self, node: Any, scope: _Scope) -> None:
        inner = self._peel(node)
        parent = self._parent(node)
        form = self._form(node, parent, self._field(node))
        wl: list[Any] = []
        self.used_bit = self.used_let = False
        tree = self._build(inner, wl)
        raw = _Raw(
            node=inner,
            span=self._span(inner),
            scope=scope.name,
            form=form,
            tree=tree,
            consequence=self._consequence(form, node, parent),
            kind=self._kind(inner),
            bit=self.used_bit,
            let=self.used_let,
            notes=self._context_notes(),
        )
        self._register(raw, scope, parent)
        for child in wl:
            self._walk(child, scope)

    def _register(self, raw: _Raw, scope: _Scope, parent: Any) -> None:
        scope.raws.append(raw)
        self.all_raws.append(raw)
        if raw.form != "assign":
            return
        pt = parent.type if parent is not None else ""
        if self.cx.wrapper is not None:
            raw.unanalyzable = "assigned inside a macro argument; data flow is not followed"
            return
        if pt in ("const_item", "static_item"):
            raw.unanalyzable = (
                "assigned to a const or static; its consumers are outside this expression's "
                "data flow"
            )
            return
        if pt in _ASSIGN_KINDS:
            raw.unanalyzable = (
                "assigned by `=` or a compound assignment to an existing place; data flow is not "
                "followed"
            )
            return
        target = parent.child_by_field_name("pattern") if parent is not None else None
        if target is None or target.type != "identifier":
            raw.unanalyzable = (
                "bound by a destructuring pattern; its consumers are outside this expression's "
                "data flow"
            )
            return
        if self.closure_depth:
            raw.unanalyzable = (
                f"assigned to `{self._text(target)}` inside a closure; data flow is not followed"
            )
            return
        if scope.kind != "function":
            raw.unanalyzable = (
                f"assigned to `{self._text(target)}` at module level; consumers may be in other "
                "scopes"
            )
            return
        raw.assign_var = self._text(target)
        raw.assign_stmt = parent
        scope.pending.append(raw)

    # ---------------------------------------------------------------- macros

    def _macro_roots(self, node: Any) -> list[Any] | None:
        """Expression roots a macro invocation reads, re-parsed from its token tree; None when
        the macro is not one whose arguments are known to be expressions (so its reads are
        unknown), or a format string captures a variable inline (`{name}`)."""
        name = self._macro_name(node)
        tt = next((c for c in node.children if c.type == "token_tree"), None)
        if tt is None:
            return None
        if name in _NO_READ_MACROS:
            return []
        args = self._split_args(tt)
        if name == "matches":
            groups = args[:1]
            if len(args) >= 2:
                kinds = [t.type for t in args[1]]
                if "if" in kinds:
                    groups.append(args[1][kinds.index("if") + 1 :])
        elif name in _READ_MACROS:
            groups = args
            for group in args:
                for tok in group:
                    if tok.type == "string_literal" and _INLINE_CAPTURE.search(self._text(tok)):
                        return None
        else:
            return None
        parsed = [self._reparse(g) for g in groups if g]
        if any(p is None for p in parsed):
            return None
        got = [p for p in parsed if p is not None]
        self.keep.extend(got)  # the re-parsed trees must outlive the nodes read from them
        return [node for node, _ in got]

    def _macro_name(self, node: Any) -> str:
        macro = node.child_by_field_name("macro")
        if macro is None:
            return "?"
        if macro.type == "scoped_identifier":
            name = macro.child_by_field_name("name")
            if name is not None:
                return str(self._text(name))
        return str(self._text(macro))

    def _has_binary_op(self, root: Any) -> bool:
        stack = [root]
        while stack:
            node = stack.pop()
            prev: Any = None
            for child in node.children:
                if child.type in ("&&", "||"):
                    if prev is not None and prev.type in _OPERAND_END:
                        return True
                elif child.child_count:
                    stack.append(child)
                if child.type not in _COMMENTS:
                    prev = child
        return False

    @staticmethod
    def _split_args(tt: Any) -> list[list[Any]]:
        args: list[list[Any]] = [[]]
        for child in tt.children[1:-1]:
            if child.type == ",":
                args.append([])
            elif child.type not in _COMMENTS:
                args[-1].append(child)
        return [a for a in args if a]

    def _reparse(self, nodes: list[Any]) -> tuple[Any, _Cx] | None:
        """Parse the tokens of a macro argument as an expression, or None when they are not one."""
        start, end = nodes[0].start_byte, nodes[-1].end_byte
        prefix, suffix = b"fn __rr() { let _ = (", b"\n); }"
        data = prefix + self.cx.src[start:end] + suffix
        tree = _parser().parse(data)
        root = tree.root_node
        if root.has_error or root.is_missing:
            return None
        try:
            fn = root.named_children[0]
            block = fn.child_by_field_name("body")
            let = block.named_children[0]
            value = let.child_by_field_name("value")
        except (IndexError, AttributeError):
            return None
        if value is None or value.type != "parenthesized_expression" or len(root.children) != 1:
            return None
        parents, fields = _index(root)
        cx = _Cx(data, self.cx.shift + start - len(prefix), parents, fields, wrapper=let, keep=tree)
        return value, cx

    def _walk_in(self, parsed: tuple[Any, _Cx], scope: _Scope, form: str, because: str) -> None:
        node, cx = parsed
        cx.form, cx.consequence = form, because
        saved, self.cx = self.cx, cx
        try:
            self._walk(node, scope)
        finally:
            self.cx = saved

    def _opaque(self, node: Any, scope: _Scope, reason: str) -> None:
        """One unanalyzable decision for a whole macro invocation or definition."""
        parent = self._parent(node)
        form = self._form(node, parent, self._field(node))
        leaf = _L(
            _collapse(self._text(node)), self._norm(node), None, node.start_byte + self.cx.shift
        )
        raw = _Raw(
            node=node,
            span=self._span(node),
            scope=scope.name,
            form=form,
            tree=leaf,
            consequence=self._consequence(form, node, parent),
            unanalyzable=reason,
            kind="closure" if self.closure_depth else "",
            notes=self._context_notes(),
        )
        scope.raws.append(raw)
        self.all_raws.append(raw)

    def _macro(self, node: Any, scope: _Scope) -> None:
        name = self._macro_name(node)
        tt = next((c for c in node.children if c.type == "token_tree"), None)
        if tt is None:
            return
        args = self._split_args(tt)
        plan: list[tuple[list[Any], str, str]] = []  # (tokens, form, consequence)
        if name in _ASSERT_MACROS and args:
            when = "panic when false" + (" (debug builds only)" if name == "debug_assert" else "")
            plan.append((args[0], "assert", when))
            plan.extend((a, "argument", f"passed to {name}!") for a in args[1:])
        elif name in _ASSERT_EQ_MACROS:
            plan.extend((a, "argument", f"passed to {name}!") for a in args)
        elif name == "matches" and args:
            plan.append((args[0], "argument", "passed to matches!"))
            if len(args) >= 2:
                kinds = [t.type for t in args[1]]
                if "if" in kinds:
                    guard = args[1][kinds.index("if") + 1 :]
                    if guard:
                        plan.append((guard, "match-guard", "matches! is false when this fails"))
        else:
            if self._has_binary_op(tt):
                self._opaque(node, scope, f"inside macro {name}!")
            return
        parsed = [self._reparse(tokens) for tokens, _, _ in plan]
        if any(p is None for p in parsed):
            if self._has_binary_op(tt):
                self._opaque(
                    node,
                    scope,
                    f"inside macro {name}!: the arguments could not be parsed as expressions",
                )
            return
        for (_, form, because), got in zip(plan, parsed, strict=True):
            assert got is not None
            self._walk_in(got, scope, form, because)

    def _macro_definition(self, node: Any, scope: _Scope) -> None:
        if not self._has_binary_op(node):
            return
        name_node = node.child_by_field_name("name")
        name = self._text(name_node) if name_node is not None else "?"
        self._opaque(node, scope, f"inside macro_rules! {name}")

    # ---------------------------------------------------------------- assigned booleans

    def _fn_idents(self, fn: Any) -> dict[str, list[Any]]:
        cached = self._idents.get(fn.id)
        if cached is not None:
            return cached
        found: dict[str, list[Any]] = {}
        strings: list[str] = []
        stack = [fn]
        while stack:
            node = stack.pop()
            t = node.type
            if t in ("identifier", "shorthand_field_identifier"):
                up = self.main.parents.get(node.id)
                if up is None or up.type != "scoped_identifier":
                    found.setdefault(self._text(node), []).append(node)
            elif t == "string_literal":
                strings.append(self._text(node))
            stack.extend(node.children)
        self._idents[fn.id] = found
        self._strings[fn.id] = strings
        return found

    def _is_binding(self, ident: Any) -> bool:
        parents, fields = self.main.parents, self.main.fields
        if ident.type == "shorthand_field_identifier":
            up = parents.get(ident.id)
            return up is not None and up.type == "field_pattern"
        cur = ident
        while True:
            parent = parents.get(cur.id)
            if parent is None:
                return False
            fld = fields.get(cur.id)
            pt = parent.type
            if pt in _PATTERN_OWNERS and fld == "pattern":
                return True
            if pt == "match_pattern" and fld != "condition":
                return True
            if pt == "closure_parameters":
                return True
            if pt in _ASSIGN_KINDS and fld == "left" and cur == ident:
                return True
            if pt == "reference_expression" and any(
                c.type == "mutable_specifier" for c in parent.children
            ):
                return True
            if pt in ("block", "function_item", "source_file"):
                return False
            cur = parent

    def _bindings(self, fn: Any, name: str) -> list[Any]:
        return [n for n in self._fn_idents(fn).get(name, []) if self._is_binding(n)]

    def _close(self, scope: _Scope) -> None:
        for raw in scope.pending:
            reason = self._try_merge(raw, scope)
            if reason is not None:
                raw.unanalyzable = reason

    def _index_in(self, block: Any, node: Any) -> int | None:
        for k, item in enumerate(block.children):
            if item == node:
                return k
        return None

    def _try_merge(self, raw: _Raw, scope: _Scope) -> str | None:
        var = raw.assign_var
        stmt = raw.assign_stmt
        fn = scope.node
        assert var is not None and stmt is not None and fn is not None
        binds = self._bindings(fn, var)
        if len(binds) != 1:
            return f"`{var}` is bound {len(binds)} times in the function; data flow not followed"
        loads: list[Any] = [n for n in self._fn_idents(fn).get(var, []) if not self._is_binding(n)]
        in_format = [s for s in self._strings[fn.id] if f"{{{var}}}" in s or f"{{{var}:" in s]
        total = len(loads) + len(in_format)
        if total == 0:
            return f"`{var}` is never read in this function (may be unused or read elsewhere)"
        if total > 1:
            return f"`{var}` is read {total} times; only a single read is followed"
        if in_format:
            return f"`{var}` is read inside a format string; the read is not followed"
        load = loads[0]

        parents, fields = self.main.parents, self.main.fields
        cur: Any = parents.get(load.id)
        while cur is not None and cur != fn:
            if cur.type in ("closure_expression", "function_item"):
                return f"`{var}` is read inside a nested function or closure"
            cur = parents.get(cur.id)

        block = parents.get(stmt.id)
        if block is None or block.type != "block":
            return f"cannot locate the assignment of `{var}` in its block"
        index = self._index_in(block, stmt)
        container: Any = load
        use_index: int | None = None
        while container is not None:
            up = parents.get(container.id)
            if up is not None and up == block:
                use_index = self._index_in(block, container)
                break
            container = up
        if index is None or use_index is None or use_index <= index:
            return f"the read of `{var}` is not in a block that follows its assignment"

        assigned_at = stmt.end_byte
        rhs: set[str] = set()
        stack = [raw.node]
        while stack:
            n = stack.pop()
            if n.type == "identifier":
                up = parents.get(n.id)
                if up is None or up.type != "scoped_identifier":
                    rhs.add(self._text(n))
            stack.extend(n.children)
        guards = [*raw.guards, *((name, assigned_at) for name in sorted(rhs))]
        for name, since in guards:
            for site in self._bindings(fn, name):
                if since < site.start_byte < load.start_byte:
                    return f"`{name}` is re-bound between the assignment of `{var}` and its read"

        # Case B: the read is a leaf of another decision
        for other in scope.raws:
            if other is raw or other.dropped:
                continue
            for leaf in _leaves(other.tree):
                if leaf.ident == var and leaf.off == load.start_byte:
                    other.tree = self._substitute(other.tree, leaf, raw.tree)
                    other.merged_from.append(raw.span)
                    other.merged_from.extend(raw.merged_from)
                    other.guards.extend(guards)
                    other.bit = other.bit or raw.bit
                    other.let = other.let or raw.let
                    raw.dropped = True
                    return None
        # Case A: the read is the whole consumer (branch test, loop test, return value)
        slot: Any = load
        parity = 0
        while True:
            up = parents.get(slot.id)
            if up is None:
                break
            if up.type == "parenthesized_expression":
                slot = up
                continue
            if self._bang_operand(up) is not None:
                slot, parity = up, parity + 1
                continue
            break
        up = parents.get(slot.id)
        form = self._form(slot, up, fields.get(slot.id))
        if form in _BRANCH_FORMS:
            if parity % 2 == 1:
                raw.tree = _N(raw.tree)
            raw.form = form
            raw.consequence = self._consequence(form, slot, up) + f" (via `{var}`)"
            raw.merged_from.append(self._span(load))
            return None
        return f"`{var}` escapes: its single read is used as {form}, not as a branch or return"

    def _substitute(self, tree: _T, target: _L, replacement: _T) -> _T:
        if isinstance(tree, _L):
            return replacement if tree is target else tree
        if isinstance(tree, _N):
            return _N(self._substitute(tree.child, target, replacement))
        kids = [self._substitute(c, target, replacement) for c in tree.children]
        return _A(kids) if isinstance(tree, _A) else _O(kids)

    # ---------------------------------------------------------------- finalization

    def _finalize(self) -> list[Decision]:
        live = [r for r in self.all_raws if not r.dropped]
        live.sort(key=lambda r: (r.span.start_line, r.span.start_col, r.span.end_line))
        counters: dict[tuple[str, str], int] = {}
        decisions: list[Decision] = []
        for raw in live:
            ordinal = counters.get((raw.scope, raw.kind), 0) + 1
            counters[(raw.scope, raw.kind)] = ordinal
            decisions.append(self._to_decision(raw, ordinal))
        return decisions

    def _to_decision(self, raw: _Raw, ordinal: int) -> Decision:
        ids: dict[str, str] = {}
        first_text: dict[str, str] = {}
        counts: dict[str, int] = {}

        first_leaf: dict[str, _L] = {}

        def conv(tree: _T) -> Expr:
            if isinstance(tree, _L):
                if tree.norm not in ids:
                    ids[tree.norm] = condition_label(len(ids))
                    first_text[tree.norm] = tree.text
                    first_leaf[tree.norm] = tree
                counts[tree.norm] = counts.get(tree.norm, 0) + 1
                return Cond(ids[tree.norm])
            if isinstance(tree, _N):
                return Not(conv(tree.child))
            kids = tuple(conv(c) for c in tree.children)
            return And(kids) if isinstance(tree, _A) else Or(kids)

        expr = normalize(conv(raw.tree))
        leaves = {n: facts_of(first_leaf[n], first_text[n], counts[n]) for n in ids}
        built = fold_build(expr, ids, leaves, value_select=False)
        expr, conditions = built.expression, built.conditions
        texts = {c.id: c.normalized for c in conditions}
        reason = raw.unanalyzable
        if reason is None and built.constant is not None:
            reason = constant_reason(built, leaves)
        if reason is None and len(conditions) > self.cap:
            reason = f"{len(conditions)} conditions exceed the configured cap of {self.cap}"
        notes: list[str] = []
        if raw.bit:
            notes.append(_BIT_NOTE)
        if raw.let:
            notes.append(_LET_NOTE)
        notes.extend(raw.notes)
        notes.extend(built.notes)
        return Decision(
            id=make_decision_id(self.path, raw.scope, ordinal, raw.kind),
            language=LANGUAGE,
            path=self.path,
            span=raw.span,
            function=raw.scope,
            ordinal=ordinal,
            form=raw.form,
            expression=expr,
            conditions=conditions,
            consequence=raw.consequence,
            coupling_class=classify(conditions).coupling_class,
            analyzable=reason is None,
            unanalyzable_reason=reason,
            source_hash=expression_hash(expr, texts, built.folded),
            merged_from=tuple(raw.merged_from),
            semantic_notes=tuple(notes),
            folded=built.folded,
        )


def extract(
    source: str, path: str, *, condition_cap: int = DEFAULT_CONDITION_CAP
) -> list[Decision]:
    """Analyzer plugin entry point: ``extract(source, path) -> list[Decision]``.

    Raises `ParseFailure` for source that cannot be parsed *or analyzed* (any ERROR or MISSING
    node; expression nesting beyond the guard; interpreter recursion exhausted) and
    `GrammarMissingError` when the ``rust`` extra is not installed."""
    try:
        extractor = _Extractor(source, path, condition_cap)
        found = extractor.run()
        for attr in extractor.stripped:
            parsegaps.report(parsegaps.ParserGap(path, attr.line, attr.text))
        return found
    except RecursionError as exc:
        raise ParseFailure(
            f"{path}: nesting too deep to analyze (RecursionError); the file was not scanned"
        ) from exc


def functions(source: str, path: str) -> list[FunctionInfo]:
    """Every ``fn`` item with a body, named the way decision ids name them. Same errors as
    `extract`."""
    try:
        ex = _Extractor(source, path, DEFAULT_CONDITION_CAP)
        ex.run()
        return sorted(ex.fn_info, key=lambda f: (f.start_line, f.qualified))
    except RecursionError as exc:
        raise ParseFailure(
            f"{path}: nesting too deep to analyze (RecursionError); the file was not scanned"
        ) from exc
