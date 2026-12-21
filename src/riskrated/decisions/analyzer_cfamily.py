"""Shared decision extractor for C and C++ on tree-sitter (`analyzer_c`, `analyzer_cpp`).

The two language modules own what differs (grammar package, parser loading, analyzer id, failure
class); everything that walks a tree lives here. Needs the optional grammar extras (`c` or `cpp`).
Without them any C or C++ file in an enabled scan raises ``GrammarMissingError`` (exit 2): a missing
grammar never turns into a skipped file.

What it reports as a *decision*: every boolean expression with at least one of

* ``&&`` / ``||`` (short circuit; C++ ``and`` / ``or`` are the same tokens), wherever it appears:
  ``if`` / ``else if`` / ``while`` / ``do-while`` / ``for`` conditions, ``?:`` tests, ``switch``
  heads, ``return`` values, initializers and assignments, call arguments, expression statements;
* ``!`` (C++ ``not``) over a compound (``!`` is a ``Not`` node, also around a plain operand
  inside a decision);
* a non-short-circuit ``&`` / ``|`` whose two operands are both boolean-valued by syntax alone (a
  comparison, ``&&`` / ``||``, ``!``, ``true`` / ``false`` or a nested such ``&`` / ``|``).
  ``flags & MASK`` is not a decision. Both operands are always evaluated; the decision carries
  ``_BIT_NOTE``. Its ids use the ``bit<k>`` counter.

A lone ``if (x)``, ``x ? a : b`` or ``int ok = x;`` is not a decision, and ``switch`` is not a
boolean decision (``case`` labels are constants). Comparisons are leaves.

Not runtime decisions, never reported (the walk still looks inside them for lambdas): ``if
constexpr`` conditions, ``constexpr`` / ``consteval`` / ``constinit`` declarations,
``static_assert`` / ``_Static_assert``, template arguments and parameters, ``requires`` clauses and
concepts, ``noexcept(...)``, ``sizeof`` / ``alignof`` / ``decltype`` operands, enumerator values,
array sizes, bit-field widths, ``case`` labels, attribute arguments and ``#if`` conditions.

The preprocessor is not run. Consequences, all stated in the decision rather than guessed:

* ``#if`` / ``#ifdef`` / ``#elif`` / ``#else`` regions: every branch is read as written. Each
  decision inside one carries a note naming the directive. A directive that cuts through an
  expression is a syntax error for the grammar and fails the file.
* ``#define`` bodies are not parsed. A body containing ``&&`` / ``||`` is one decision marked
  unanalyzable ("inside #define NAME").
* A call whose callee is ALL_CAPS or a known macro (``assert``, ``likely``, ``unlikely``) is
  taken to be a macro. If its arguments contain ``&&`` / ``||`` it is ONE unanalyzable decision
  (the whole call is its single opaque condition). A macro-like call that is itself an operand of
  a decision makes that decision unanalyzable. Lower-case function-like macros look exactly like
  function calls and cannot be told apart.

Assigned booleans use the single-assignment rule of the Rust analyzer: ``int ok = a && b;`` followed
by ``if (ok)`` is merged into the consuming decision when ``ok`` is bound exactly once (assignment,
``++`` and taking its address count as a bind), read exactly once, read in a later statement of the
same block, not inside a lambda or nested function, not in a function that uses labels, and no name
in the expression is re-bound in between. Otherwise the assignment is its own decision, marked
unanalyzable with the reason.

Ids: ``<path>::<function>::<ordinal>``. C: the function name. C++: ``ns::Class::name`` (template
arguments stripped), a lambda's decisions belong to the enclosing function on the ``closure<k>``
counter, anything outside a function is ``<module>``.

Parse policy: any ERROR or MISSING node makes the file a ``ParseFailure``.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from typing import Any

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
from riskrated.decisions.literals import c_const
from riskrated.decisions.reads import CReader, tree_reads
from riskrated.decisions.solver import DEFAULT_CONDITION_CAP

_MAX_DEPTH = 250  # nesting of one expression tree; deeper is a per-file failure, not a traceback

_BIT_NOTE = (
    "bitwise & / | between boolean-valued operands: both operands are always evaluated (no short "
    "circuit), and U means the operand cannot change the outcome, not that it was skipped. If an "
    "operand is an integer the operator is not boolean logic"
)
_OVERLOAD_NOTE = (
    "this file declares operator&& or operator||: for operands of a class type that overload is a "
    "function call, so both operands are evaluated and the short-circuit model may not hold. Types "
    "are not available, so every && / || here is read as the built-in operator"
)

_COMMENTS = frozenset({"comment"})
_ATOMIC = frozenset({"string_literal", "char_literal", "raw_string_literal", "system_lib_string"})
_AND = frozenset({"&&", "and"})
_OR = frozenset({"||", "or"})
_NOT = frozenset({"!", "not"})
_BIT_AND = frozenset({"&", "bitand"})
_BIT_OR = frozenset({"|", "bitor"})
_COMPARISON_OPS = frozenset({"==", "!=", "<", ">", "<=", ">=", "not_eq"})
_PP_BRANCH = frozenset(
    {"preproc_if", "preproc_ifdef", "preproc_elif", "preproc_elifdef", "preproc_else"}
)
_PP_ANY = _PP_BRANCH | frozenset(
    {"preproc_def", "preproc_function_def", "preproc_call", "preproc_include"}
)
_CONTAINERS = frozenset(
    {"namespace_definition", "class_specifier", "struct_specifier", "union_specifier"}
)
# the walk looks inside these for lambdas but reports no decision (compile-time or unevaluated)
_COMPILE_TIME = frozenset(
    {
        "static_assert_declaration",
        "template_argument_list",
        "template_parameter_list",
        "requires_clause",
        "requires_expression",
        "concept_definition",
        "noexcept",
        "sizeof_expression",
        "alignof_expression",
        "decltype",
        "enumerator",
        "bitfield_clause",
        "attribute_declaration",
        "attribute_specifier",
        "attribute",
        "alignas_qualifier",
    }
)
_COMPILE_TIME_CALLS = frozenset({"static_assert", "_Static_assert"})
_CONSTANT_QUALIFIERS = frozenset({"constexpr", "consteval", "constinit"})
_STATIC_STORAGE = frozenset({"static", "extern", "thread_local"})
_KNOWN_MACROS = frozenset({"assert", "likely", "unlikely"})
_MACRO_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")
_DECL_CHAIN = frozenset(
    {
        "pointer_declarator",
        "array_declarator",
        "reference_declarator",
        "parenthesized_declarator",
        "function_declarator",
        "structured_binding_declarator",
        "attributed_declarator",
    }
)
_DECL_OWNERS = frozenset(
    {
        "init_declarator",
        "declaration",
        "parameter_declaration",
        "optional_parameter_declaration",
        "for_range_loop",
        "field_declaration",
    }
)
_NAME_TYPES = frozenset(
    {
        "identifier",
        "field_identifier",
        "qualified_identifier",
        "destructor_name",
        "operator_name",
        "operator_cast",
        "template_function",
        "template_method",
        "type_identifier",
        "namespace_identifier",
    }
)
_BRANCH_FORMS = frozenset({"if", "while", "do-while", "for", "ternary", "return"})
_STRING_OR_COMMENT = re.compile(
    r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.DOTALL
)
_LOGIC_TOKENS_C = re.compile(r"&&|\|\|")
_LOGIC_TOKENS_CPP = re.compile(r"&&|\|\||\band\b|\bor\b")


# The standard header idiom that opens and closes `extern "C" {` under `#ifdef __cplusplus`. C never
# compiles it and the C grammar cannot read the split braces, so it is overwritten with spaces
# (same length, newlines kept: every offset and line number stays true).
_CPP_GUARD = re.compile(
    r"^[ \t]*#[ \t]*(?:ifdef[ \t]+__cplusplus|if[ \t]+defined[ \t]*\(?[ \t]*__cplusplus[ \t]*\)?)"
    r"[ \t]*\n[ \t]*(?:extern[ \t]+\"C\"[ \t]*\{|\})[ \t]*\n[ \t]*#[ \t]*endif[^\n]*",
    re.MULTILINE,
)


@dataclass(frozen=True)
class Dialect:
    """What differs between the C and the C++ module."""

    language: str
    analyzer_id: str
    package: str
    cpp: bool
    parser: Callable[[], Any]
    grammar_version: Callable[[], str | None]
    failure: type[Exception]
    header_hint: str = ""
    blank_cpp_guards: bool = False  # C: blank `#ifdef __cplusplus` / `extern "C" {` / `#endif`


# --------------------------------------------------------------------------------------------
# raw trees
# --------------------------------------------------------------------------------------------


_READER = CReader()


@dataclass(slots=True)
class _L:
    text: str
    norm: str
    ident: str | None  # the name when the leaf is a bare identifier (a possible variable read)
    off: int  # byte offset of the leaf
    const: bool | None = None  # the condition's value when the operand is a literal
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


@dataclass(slots=True)
class _Raw:
    node: Any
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
    notes: tuple[str, ...] = ()


@dataclass(slots=True)
class _Scope:
    name: str
    node: Any
    kind: str  # module | function
    raws: list[_Raw] = field(default_factory=list)
    pending: list[_Raw] = field(default_factory=list)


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


def _strip_templates(name: str) -> str:
    """``Foo<T>::bar`` -> ``Foo::bar``. Anything from the first ``operator`` on is kept as written
    (``operator<`` is not a template list)."""
    head, sep, tail = name.partition("operator")
    out: list[str] = []
    depth = 0
    for ch in head:
        if ch == "<":
            depth += 1
        elif ch == ">" and depth:
            depth -= 1
        elif not depth:
            out.append(ch)
    return "".join(out) + sep + tail


class _Extractor:
    def __init__(self, dialect: Dialect, source: str, path: str, condition_cap: int) -> None:
        self.d = dialect
        self.path = path
        self.cap = condition_cap
        if source.startswith("﻿"):
            source = source[1:]
        if dialect.blank_cpp_guards:
            source = _CPP_GUARD.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), source)
        data = source.encode("utf-8")
        tree = dialect.parser().parse(data)
        root = tree.root_node
        if root.has_error or root.is_missing:
            bad = _first_error(root)
            line, col = bad.start_point
            what = "missing token" if bad.is_missing else "syntax error"
            hint = f" {dialect.header_hint}" if dialect.header_hint and path.endswith(".h") else ""
            raise dialect.failure(
                f"{path}: {what} near line {line + 1}, column {col + 1} "
                f"({dialect.package} {dialect.grammar_version()}); the file was not "
                f"analyzed.{hint}"
            )
        self.tree = tree  # keep the tree alive: nodes refer into it
        self.root = root
        self.src = data
        self.parents, self.fields = _index(root)
        self.line_starts = [0]
        for m in re.finditer(b"\n", data):
            self.line_starts.append(m.end())
        self.all_raws: list[_Raw] = []
        self.stack: list[str] = []
        self.closure_depth = 0
        self.ct = 0  # >0 while inside a compile-time or unevaluated construct
        self.pp: list[str] = []
        self.used_bit = False
        self.macro_leaf: str | None = None
        self._idents: dict[int, dict[str, list[Any]]] = {}
        self._labels: dict[int, bool] = {}
        self.overloads_logic = dialect.cpp and self._declares_logic_operator()

    # ---------------------------------------------------------------- helpers

    def _text(self, node: Any) -> str:
        return self.src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    def _lc(self, off: int) -> tuple[int, int]:
        k = bisect_right(self.line_starts, off) - 1
        return (k + 1, off - self.line_starts[k])

    def _span(self, node: Any, end_byte: int | None = None) -> Span:
        return Span(*self._lc(node.start_byte), *self._lc(end_byte or node.end_byte))

    def _parent(self, node: Any) -> Any:
        return self.parents.get(node.id)

    def _field(self, node: Any) -> str | None:
        return self.fields.get(node.id)

    @staticmethod
    def _named(node: Any) -> list[Any]:
        return [c for c in node.named_children if c.type not in _COMMENTS]

    def _peel(self, node: Any) -> Any:
        while node.type == "parenthesized_expression":
            inner = self._named(node)
            if len(inner) != 1:
                break
            node = inner[0]
        return node

    def _guard(self, depth: int) -> None:
        if depth > _MAX_DEPTH:
            raise self.d.failure(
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
        reads, unread = tree_reads(_READER, node)
        return _L(
            _collapse(self._text(node)),
            self._norm(node),
            ident,
            node.start_byte,
            c_const(node),
            reads,
            unread,
        )

    def _descendants(self, node: Any) -> Iterator[Any]:
        stack = [node]
        while stack:
            cur = stack.pop()
            yield cur
            stack.extend(cur.children)

    def _declares_logic_operator(self) -> bool:
        for node in self._descendants(self.root):
            if node.type == "operator_name" and any(c.type in _AND | _OR for c in node.children):
                return True
        return False

    # ---------------------------------------------------------------- operator classification

    @staticmethod
    def _operator(node: Any) -> str | None:
        op = node.child_by_field_name("operator")
        return None if op is None else str(op.type)

    def _bang_operand(self, node: Any) -> Any:
        """The operand of a `!` / `not` unary expression, else None."""
        if node.type != "unary_expression" or self._operator(node) not in _NOT:
            return None
        return node.child_by_field_name("argument")

    def _strict_bool(self, node: Any) -> bool:
        """Boolean-valued by syntax alone: lets `a & b` be read as logic, not bit maths."""
        n = self._peel(node)
        t = n.type
        if t in ("true", "false"):
            return True
        if t == "binary_expression":
            op = self._operator(n)
            if op in _COMPARISON_OPS or op in _AND or op in _OR:
                return True
            if op in _BIT_AND or op in _BIT_OR:
                return self._strict_bool(n.child_by_field_name("left")) and self._strict_bool(
                    n.child_by_field_name("right")
                )
            return False
        return self._bang_operand(n) is not None

    def _compound(self, node: Any) -> bool:
        n = self._peel(node)
        t = n.type
        if t == "binary_expression":
            op = self._operator(n)
            if op in _AND or op in _OR:
                return True
            if op in _BIT_AND or op in _BIT_OR:
                return self._strict_bool(n.child_by_field_name("left")) and self._strict_bool(
                    n.child_by_field_name("right")
                )
            return False
        if t == "unary_expression":
            operand = self._bang_operand(n)
            return operand is not None and self._compound(operand)
        return False

    def _kind(self, node: Any) -> str:
        if self.closure_depth:
            return "closure"
        base = self._peel(node)
        while (operand := self._bang_operand(base)) is not None:
            base = self._peel(operand)
        if base.type == "binary_expression" and self._operator(base) in _BIT_AND | _BIT_OR:
            return "bit"
        return ""

    def _callee(self, node: Any) -> str | None:
        """The name of a call to a plain identifier (`f(...)`), else None."""
        if node.type != "call_expression":
            return None
        fn = node.child_by_field_name("function")
        return self._text(fn) if fn is not None and fn.type == "identifier" else None

    def _macro_like(self, name: str) -> bool:
        if name in _KNOWN_MACROS:
            return True
        return bool(_MACRO_NAME.fullmatch(name)) and any(c.isalpha() for c in name)

    def _macro_call(self, node: Any) -> str | None:
        name = self._callee(self._peel(node))
        return name if name is not None and self._macro_like(name) else None

    def _has_logic(self, node: Any) -> bool:
        for n in self._descendants(node):
            if n.type == "binary_expression" and self._operator(n) in _AND | _OR:
                return True
        return False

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
            if t in _COMMENTS:
                continue
            if t == "function_definition":
                self._function(node, scope)
            elif t == "lambda_expression":
                self._lambda(node, scope)
            elif t in _PP_BRANCH:
                self._preproc(node, scope, None)
            elif t in ("preproc_def", "preproc_function_def"):
                self._define(node, scope)
            elif t in _PP_ANY:
                continue
            elif self.d.cpp and t in _CONTAINERS and node.child_by_field_name("body") is not None:
                self._container(node, scope)
            elif t == "if_statement" and any(c.type == "constexpr" for c in node.children):
                self._children(node, scope, ct_fields=("condition",))
            elif t == "case_statement":
                self._children(node, scope, ct_fields=("value",))
            elif t == "array_declarator":
                self._children(node, scope, ct_fields=("size",))
            elif t == "declaration" and self._constant_declaration(node):
                self._compile_time(node, scope)
            elif t in _COMPILE_TIME:
                self._compile_time(node, scope)
            elif t == "call_expression" and self._call(node, scope):
                continue
            elif t == "fold_expression" and self._operator(node) in _AND | _OR:
                if not self.ct:
                    self._opaque(
                        node,
                        scope,
                        "fold expression over a parameter pack: the number of operands is the "
                        "pack size, which is not known to the analyzer",
                    )
                stack.extend(reversed(node.children))
            elif self._compound(node):
                self._root(node, scope)
            else:
                stack.extend(reversed(node.children))

    def _children(self, node: Any, scope: _Scope, ct_fields: tuple[str, ...]) -> None:
        for child in node.children:
            if self._field(child) in ct_fields:
                self._compile_time(child, scope)
            else:
                self._walk(child, scope)

    def _compile_time(self, node: Any, scope: _Scope) -> None:
        """Walk a compile-time or unevaluated construct: no decision is reported inside it, but a
        lambda in it is still code."""
        self.ct += 1
        try:
            for child in node.children:
                self._walk(child, scope)
        finally:
            self.ct -= 1

    def _constant_declaration(self, node: Any) -> bool:
        return any(
            c.type == "type_qualifier" and self._text(c) in _CONSTANT_QUALIFIERS
            for c in node.children
        )

    def _call(self, node: Any, scope: _Scope) -> bool:
        """Handle a call that is compile-time or a macro. True when it was consumed."""
        name = self._callee(node)
        if name is None:
            return False
        if name in _COMPILE_TIME_CALLS:
            self._compile_time(node, scope)
            return True
        if self._macro_like(name) and self._has_logic(node):
            if self.ct:
                return False
            why = (
                "a macro that compiles to nothing when NDEBUG is defined; "
                if name == "assert"
                else ""
            )
            self._opaque(
                node,
                scope,
                f"inside macro-like call {name}(...): {why}the macro definition is not visible, "
                "so how its arguments are evaluated (zero, one or several times) is unknown",
            )
            return True
        return False

    def _qualified(self, name: str) -> str:
        return "::".join([*self.stack, name])

    def _name_text(self, node: Any) -> str:
        """The declared name as written; a conversion operator is `operator <type>` (the node
        also spans its parameter list)."""
        if node.type == "operator_cast":
            return f"operator {_collapse(self._text(node.child_by_field_name('type')))}"
        if node.type == "qualified_identifier":
            tail = node.child_by_field_name("name")
            scope = node.child_by_field_name("scope")
            if tail is not None and scope is not None and tail.type == "operator_cast":
                head = _strip_templates(_collapse(self._text(scope)))
                return f"{head}::{self._name_text(tail)}"
        return _strip_templates(_collapse(self._text(node)))

    def _declared_name(self, decl: Any) -> str:
        cur = decl
        while cur is not None:
            if cur.type in _NAME_TYPES:
                return self._name_text(cur)
            nxt = cur.child_by_field_name("declarator")
            if nxt is None:
                named = self._named(cur)
                nxt = named[0] if named else None
            cur = nxt
        return "<anonymous>"

    def _function(self, node: Any, scope: _Scope) -> None:
        body = node.child_by_field_name("body")
        decl = node.child_by_field_name("declarator")
        if body is None or decl is None:
            return
        name = self._declared_name(decl)
        inner = _Scope(self._qualified(name), node, "function")
        saved = self.closure_depth, self.ct
        self.closure_depth, self.ct = 0, 0
        self._walk(decl, scope)  # default arguments belong to the caller's scope
        self.stack.append(name)
        for child in node.children:
            if child != decl and self._field(child) != "type":
                self._walk(child, inner)
        self.stack.pop()
        self.closure_depth, self.ct = saved
        self._close(inner)

    def _lambda(self, node: Any, scope: _Scope) -> None:
        body = node.child_by_field_name("body")
        for child in node.children:
            if child != body:
                self._walk(child, scope)
        if body is None:
            return
        saved = self.ct
        self.ct = 0
        self.closure_depth += 1
        self._walk(body, scope)
        self.closure_depth -= 1
        self.ct = saved

    def _container(self, node: Any, scope: _Scope) -> None:
        body = node.child_by_field_name("body")
        name = node.child_by_field_name("name")
        part = _strip_templates(_collapse(self._text(name))) if name is not None else None
        if part is None and node.type == "namespace_definition":
            part = "<anonymous>"
        if part is not None:
            self.stack.append(part)
        self._walk(body, scope)
        if part is not None:
            self.stack.pop()

    # ---------------------------------------------------------------- preprocessor

    def _directive_label(self, node: Any) -> str:
        t = node.type
        if t == "preproc_else":
            return "#else"
        if t in ("preproc_if", "preproc_elif"):
            cond = node.child_by_field_name("condition")
            word = "#if" if t == "preproc_if" else "#elif"
            return f"{word} {_collapse(self._text(cond))}" if cond is not None else word
        name = node.child_by_field_name("name")
        word = self._text(node.children[0]) if node.children else "#ifdef"
        return f"{word} {self._text(name)}" if name is not None else word

    def _is_include_guard(self, node: Any) -> bool:
        """`#ifndef X` / `#define X` wrapping a whole file is the include guard idiom, not a
        conditional that decides whether code is built."""
        if node.type != "preproc_ifdef" or self._text(node.children[0]) != "#ifndef":
            return False
        parent = self._parent(node)
        name = node.child_by_field_name("name")
        first = next((c for c in self._named(node) if c != name), None)
        return (
            parent is not None
            and parent.type == "translation_unit"
            and first is not None
            and first.type == "preproc_def"
            and name is not None
            and self._text(first.child_by_field_name("name")) == self._text(name)
        )

    def _preproc(self, node: Any, scope: _Scope, opener: str | None) -> None:
        label = self._directive_label(node)
        guard = opener is None and self._is_include_guard(node)
        if opener is None:
            opener = label
            shown = label
        else:
            shown = f"{label}, the alternative of {opener}"
        if not guard:
            self.pp.append(shown)
        try:
            for child in node.children:
                if self._field(child) in ("condition", "name", "alternative"):
                    continue
                if child.type.startswith("#"):
                    continue
                self._walk(child, scope)
        finally:
            if not guard:
                self.pp.pop()
        alt = node.child_by_field_name("alternative")
        if alt is not None:
            self._preproc(alt, scope, opener)

    def _define(self, node: Any, scope: _Scope) -> None:
        value = node.child_by_field_name("value")
        if value is None or self.ct:
            return
        stripped = _STRING_OR_COMMENT.sub(" ", self._text(value))
        pattern = _LOGIC_TOKENS_CPP if self.d.cpp else _LOGIC_TOKENS_C
        if not pattern.search(stripped):
            return
        name = node.child_by_field_name("name")
        label = self._text(name) if name is not None else "?"
        raw = self._text(node)
        end = node.end_byte - (len(raw) - len(raw.rstrip()))
        leaf = _L(_collapse(raw), self._norm(node), None, node.start_byte)
        reason = (
            f"inside #define {label}: macro bodies are not parsed, and the expression is "
            "evaluated wherever the macro is used (possibly several times, or not compiled)"
        )
        self._add_opaque(
            node, scope, leaf, "other", "macro body, expanded at each use", reason, end
        )

    # ---------------------------------------------------------------- tree building

    def _build(self, node: Any, wl: list[Any], depth: int = 0) -> _T:
        self._guard(depth)
        n = self._peel(node)
        t = n.type
        if t == "binary_expression":
            op = self._operator(n)
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if op in _AND or op in _OR:
                pair = [self._build(left, wl, depth + 1), self._build(right, wl, depth + 1)]
                return _A(pair) if op in _AND else _O(pair)
            if (
                (op in _BIT_AND or op in _BIT_OR)
                and self._strict_bool(left)
                and self._strict_bool(right)
            ):
                self.used_bit = True
                pair = [self._build(left, wl, depth + 1), self._build(right, wl, depth + 1)]
                return _A(pair) if op in _BIT_AND else _O(pair)
        if t == "unary_expression":
            operand = self._bang_operand(n)
            if operand is not None:
                return _N(self._build(operand, wl, depth + 1))
        if self.macro_leaf is None:
            self.macro_leaf = self._macro_call(n)
        wl.append(n)
        return self._leaf(n)

    # ---------------------------------------------------------------- roots

    def _context(self, node: Any) -> tuple[Any, Any, str | None]:
        """The node that stands for the expression in its statement (parentheses and a C++
        condition clause are climbed), its parent and the field it fills."""
        cur = node
        while True:
            parent = self._parent(cur)
            if parent is None:
                return cur, None, None
            t = parent.type
            fld = self._field(cur)
            if t == "parenthesized_expression":
                cur = parent
            elif t == "condition_clause" and fld == "value":
                cur = parent
            elif t == "declaration" and fld == "value":
                up = self._parent(parent)
                if up is None or up.type != "condition_clause":
                    return cur, parent, fld
                cur = parent
            else:
                return cur, parent, fld

    def _form(self, parent: Any, fld: str | None) -> str:
        if parent is None:
            return "other"
        pt = parent.type
        if pt == "if_statement":
            return "if" if fld == "condition" else "other"
        if pt == "while_statement":
            return "while" if fld == "condition" else "other"
        if pt == "do_statement":
            return "do-while" if fld == "condition" else "other"
        if pt == "for_statement":
            return "for" if fld == "condition" else "other"
        if pt == "switch_statement":
            return "switch" if fld == "condition" else "other"
        if pt == "conditional_expression":
            return "ternary" if fld == "condition" else "other"
        if pt in ("return_statement", "co_return_statement"):
            return "return"
        if pt == "init_declarator":
            return "assign" if fld == "value" else "other"
        if pt == "assignment_expression":
            return "assign" if fld == "right" else "other"
        if pt == "field_declaration":
            return "assign" if fld == "default_value" else "other"
        if pt == "expression_statement":
            return "expression-statement"
        if pt == "argument_list":
            return "argument"
        return "other"

    def _describe(self, node: Any) -> str:
        if node is None:
            return "nothing"
        t = node.type
        if t == "attributed_statement":
            items = self._named(node)
            return self._describe(items[-1]) if items else "nothing"
        if t in ("compound_statement", "expression_statement", "else_clause"):
            items = self._named(node)
            return self._describe(items[0]) if items else "nothing"
        simple = {
            "return_statement": "return",
            "break_statement": "break",
            "continue_statement": "continue",
            "goto_statement": "goto",
            "throw_statement": "throw",
            "co_return_statement": "return",
        }
        if t in simple:
            return simple[t]
        if t == "call_expression":
            fn = node.child_by_field_name("function")
            return f"call {_collapse(self._text(fn))}" if fn is not None else "call"
        if t in ("assignment_expression", "declaration"):
            return "assign"
        return str(t).removesuffix("_statement").removesuffix("_expression")

    def _consequence(self, form: str, parent: Any) -> str:
        pt = parent.type if parent is not None else ""
        if form == "if" and pt == "if_statement":
            then = parent.child_by_field_name("consequence")
            return f"then: {self._describe(then)}"
        if form in ("while", "for") and pt in ("while_statement", "for_statement"):
            return f"loop body: {self._describe(parent.child_by_field_name('body'))}"
        if form == "do-while" and pt == "do_statement":
            return f"loop body: {self._describe(parent.child_by_field_name('body'))}"
        if form == "ternary":
            return "selects one of two expressions"
        if form == "switch":
            return "selects a case label"
        if form == "return":
            return "returned to caller"
        if form == "assign":
            target = None
            if pt == "init_declarator":
                target = parent.child_by_field_name("declarator")
            elif pt == "assignment_expression":
                target = parent.child_by_field_name("left")
            elif pt == "field_declaration":
                target = parent.child_by_field_name("declarator")
            text = f"assigned to {_collapse(self._text(target))}" if target is not None else ""
            return text or "assigned"
        if form == "argument":
            call = self._parent(parent) if parent is not None else None
            fn = call.child_by_field_name("function") if call is not None else None
            if fn is not None:
                return f"passed to {_collapse(self._text(fn))}"
            return "passed as an initializer argument"
        if form == "expression-statement":
            return "evaluated for side effects (short-circuit control flow)"
        return "used as a value"

    def _context_notes(self) -> tuple[str, ...]:
        notes = [
            f"inside `{label}`: preprocessor conditionals are not evaluated; every branch is "
            "read as written, so this code may not be compiled"
            for label in self.pp
        ]
        if self.overloads_logic:
            notes.append(_OVERLOAD_NOTE)
        return tuple(notes)

    def _root(self, node: Any, scope: _Scope) -> None:
        if self.ct:
            for child in node.children:
                self._walk(child, scope)
            return
        inner = self._peel(node)
        outer, parent, fld = self._context(node)
        form = self._form(parent, fld)
        wl: list[Any] = []
        self.used_bit = False
        self.macro_leaf = None
        tree = self._build(inner, wl)
        raw = _Raw(
            node=inner,
            span=self._span(inner),
            scope=scope.name,
            form=form,
            tree=tree,
            consequence=self._consequence(form, parent),
            kind=self._kind(inner),
            bit=self.used_bit,
            notes=self._context_notes(),
        )
        if self.macro_leaf is not None:
            raw.unanalyzable = (
                f"an operand is a macro-like call {self.macro_leaf}(...): its expansion is not "
                "visible and may contain further && / || or evaluate its arguments more than once"
            )
        elif any(n.type in _PP_ANY for n in self._descendants(inner)):
            raw.unanalyzable = "a preprocessor directive sits inside the expression"
        self._register(raw, scope, parent)
        for child in wl:
            self._walk(child, scope)

    def _declaration_of(self, parent: Any) -> Any:
        up = self._parent(parent)
        return up if up is not None and up.type == "declaration" else None

    def _register(self, raw: _Raw, scope: _Scope, parent: Any) -> None:
        scope.raws.append(raw)
        self.all_raws.append(raw)
        if raw.form != "assign" or raw.unanalyzable is not None:
            return
        pt = parent.type if parent is not None else ""
        if pt != "init_declarator":
            raw.unanalyzable = (
                "assigned by `=` or a compound assignment to an existing place, or as a member "
                "initializer; data flow is not followed"
            )
            return
        target = parent.child_by_field_name("declarator")
        decl = self._declaration_of(parent)
        if target is None or target.type != "identifier" or decl is None:
            raw.unanalyzable = (
                "bound to a declarator that is not a plain name; its consumers are outside this "
                "expression's data flow"
            )
            return
        name = self._text(target)
        if scope.kind != "function":
            raw.unanalyzable = (
                f"assigned to `{name}` at file or namespace level; consumers may be in other "
                "scopes"
            )
            return
        if any(
            (c.type == "storage_class_specifier" and self._text(c) in _STATIC_STORAGE)
            or (c.type == "type_qualifier" and self._text(c) in _CONSTANT_QUALIFIERS)
            for c in decl.children
        ):
            raw.unanalyzable = (
                f"`{name}` has static storage: its initializer runs once, not on each call"
            )
            return
        if self.closure_depth:
            raw.unanalyzable = f"assigned to `{name}` inside a lambda; data flow is not followed"
            return
        block = self._parent(decl)
        if block is None or block.type != "compound_statement":
            raw.unanalyzable = f"the declaration of `{name}` is not directly in a block"
            return
        raw.assign_var = name
        raw.assign_stmt = decl
        scope.pending.append(raw)

    def _add_opaque(
        self,
        node: Any,
        scope: _Scope,
        leaf: _L,
        form: str,
        consequence: str,
        reason: str,
        end_byte: int | None = None,
    ) -> None:
        raw = _Raw(
            node=node,
            span=self._span(node, end_byte),
            scope=scope.name,
            form=form,
            tree=leaf,
            consequence=consequence,
            unanalyzable=reason,
            kind="closure" if self.closure_depth else "",
            notes=self._context_notes(),
        )
        scope.raws.append(raw)
        self.all_raws.append(raw)

    def _opaque(self, node: Any, scope: _Scope, reason: str) -> None:
        """One unanalyzable decision for a whole macro-like call."""
        if self.ct:
            return
        _, parent, fld = self._context(node)
        form = self._form(parent, fld)
        leaf = _L(_collapse(self._text(node)), self._norm(node), None, node.start_byte)
        self._add_opaque(node, scope, leaf, form, self._consequence(form, parent), reason)

    # ---------------------------------------------------------------- assigned booleans

    def _fn_idents(self, fn: Any) -> dict[str, list[Any]]:
        cached = self._idents.get(fn.id)
        if cached is not None:
            return cached
        found: dict[str, list[Any]] = {}
        labels = False
        for node in self._descendants(fn):
            if node.type == "identifier":
                up = self.parents.get(node.id)
                if up is None or up.type != "qualified_identifier":
                    found.setdefault(self._text(node), []).append(node)
            elif node.type == "labeled_statement":
                labels = True
        self._idents[fn.id] = found
        self._labels[fn.id] = labels
        return found

    def _is_binding(self, ident: Any) -> bool:
        cur = ident
        while True:
            parent = self.parents.get(cur.id)
            if parent is None:
                return False
            fld = self.fields.get(cur.id)
            pt = parent.type
            if pt in _DECL_CHAIN:
                if fld in ("size", "parameters"):
                    return False
                cur = parent
                continue
            if pt in _DECL_OWNERS:
                return fld in ("declarator", "name") or (
                    pt == "for_range_loop" and fld == "declarator"
                )
            if pt == "assignment_expression":
                return fld == "left" and cur == ident
            if pt == "update_expression":
                return True
            if pt == "pointer_expression" and self._operator(parent) == "&":
                return True
            return False

    def _bindings(self, fn: Any, name: str) -> list[Any]:
        return [n for n in self._fn_idents(fn).get(name, []) if self._is_binding(n)]

    def _close(self, scope: _Scope) -> None:
        for raw in scope.pending:
            reason = self._try_merge(raw, scope)
            if reason is not None:
                raw.unanalyzable = reason

    @staticmethod
    def _index_in(block: Any, node: Any) -> int | None:
        for k, item in enumerate(block.children):
            if item == node:
                return k
        return None

    def _try_merge(self, raw: _Raw, scope: _Scope) -> str | None:
        var = raw.assign_var
        stmt = raw.assign_stmt
        fn = scope.node
        assert var is not None and stmt is not None and fn is not None
        idents = self._fn_idents(fn)
        if self._labels[fn.id]:
            return "the function uses labels (goto); data flow is not followed"
        binds = self._bindings(fn, var)
        if len(binds) != 1:
            return f"`{var}` is bound {len(binds)} times in the function; data flow not followed"
        loads = [n for n in idents.get(var, []) if not self._is_binding(n)]
        if not loads:
            return f"`{var}` is never read in this function (may be unused or read elsewhere)"
        if len(loads) > 1:
            return f"`{var}` is read {len(loads)} times; only a single read is followed"
        load = loads[0]

        cur: Any = self.parents.get(load.id)
        while cur is not None and cur != fn:
            if cur.type in ("lambda_expression", "function_definition"):
                return f"`{var}` is read inside a nested function or lambda"
            cur = self.parents.get(cur.id)

        block = self.parents.get(stmt.id)
        if block is None or block.type != "compound_statement":
            return f"cannot locate the assignment of `{var}` in its block"
        index = self._index_in(block, stmt)
        container: Any = load
        use_index: int | None = None
        while container is not None:
            up = self.parents.get(container.id)
            if up is not None and up == block:
                use_index = self._index_in(block, container)
                break
            container = up
        if index is None or use_index is None or use_index <= index:
            return f"the read of `{var}` is not in a block that follows its assignment"

        assigned_at = stmt.end_byte
        rhs: set[str] = set()
        for n in self._descendants(raw.node):
            if n.type == "identifier":
                up = self.parents.get(n.id)
                if up is None or up.type != "qualified_identifier":
                    rhs.add(self._text(n))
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
                    raw.dropped = True
                    return None
        # Case A: the read is the whole consumer (branch test, loop test, return value)
        slot: Any = load
        parity = 0
        while True:
            up = self.parents.get(slot.id)
            if up is None:
                break
            if up.type == "parenthesized_expression":
                slot = up
                continue
            if self._bang_operand(up) is not None:
                slot, parity = up, parity + 1
                continue
            break
        _, up, fld = self._context(slot)
        form = self._form(up, fld)
        if form in _BRANCH_FORMS:
            if parity % 2 == 1:
                raw.tree = _N(raw.tree)
            raw.form = form
            raw.consequence = self._consequence(form, up) + f" (via `{var}`)"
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
        if self.overloads_logic:
            # a class type may overload `&&` / `||`: they then evaluate both operands and a
            # literal operand does not decide the result, so nothing is folded in this file
            leaves = {n: replace(f, const=None) for n, f in leaves.items()}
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
        notes.extend(raw.notes)
        return Decision(
            id=make_decision_id(self.path, raw.scope, ordinal, raw.kind),
            language=self.d.language,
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
            semantic_notes=(*notes, *built.notes),
            folded=built.folded,
        )


def extract_with(
    dialect: Dialect,
    source: str,
    path: str,
    condition_cap: int = DEFAULT_CONDITION_CAP,
) -> list[Decision]:
    """Raises the dialect's ParseFailure for source that cannot be parsed *or analyzed* (any ERROR
    or MISSING node; expression nesting beyond the guard; interpreter recursion exhausted)."""
    try:
        return _Extractor(dialect, source, path, condition_cap).run()
    except RecursionError as exc:
        raise dialect.failure(
            f"{path}: nesting too deep to analyze (RecursionError); the file was not scanned"
        ) from exc
