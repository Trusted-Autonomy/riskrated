"""Kotlin decision analyzer on tree-sitter-kotlin (analyzer id ``kotlin-ts-v1``).

Needs the optional ``kotlin`` extra (``tree-sitter`` and ``tree-sitter-kotlin``). Without it, any
Kotlin file in an enabled scan raises ``GrammarMissingError`` (exit 2): a missing grammar never
turns into a skipped file.

Files: ``.kt``. Kotlin scripts (``.kts``) are **not** mapped to this analyzer: ``rr scan`` reports
them as source files it did not read. Files under a ``build`` or ``generated`` directory are
skipped with a scope note (`skip_note`). Test sources (``src/test/``, ``src/<x>Test/``,
``*Test.kt``, ``*Tests.kt``) are analyzed and every decision in them carries a semantic note;
nothing is special-cased beyond that (the Rust analyzer treats ``#[cfg(test)]`` the same way).

What it reports as a *decision*: every boolean expression with at least one of

* ``&&`` / ``||`` (short circuit), wherever it appears: ``if`` / ``else if`` / ``while`` /
  ``do ... while`` conditions, value-position ``if`` (form ``ternary``), the conditions of a
  ``when`` *without a subject*, ``return`` values (also labelled ``return@f``), expression bodies
  (``fun f() = a && b``), getters, lambda bodies, property initializers and assignments, call
  arguments, string template substitutions (``"${a && b}"``) and ``require`` / ``check`` /
  ``assert`` arguments (form ``assert``);
* ``!`` over a compound (``!`` is a ``Not`` node, also around a plain operand inside a decision);
* the infix functions ``and`` / ``or`` on Boolean. They do NOT short circuit (both operands are
  always evaluated), exactly like ``&`` / ``|`` in the C and Rust analyzers: they are modelled as
  ``and`` / ``or`` nodes, carry `_BIT_NOTE`, and their decisions use the ``bit<k>`` id counter.
  ``and`` / ``or`` also name bitwise operations on integers, and the grammar has no types, so the
  infix call is read as Boolean logic only when it is certain: an operand is Boolean by syntax
  alone (a comparison, ``&&``, ``||``, ``!``, ``true`` / ``false``, ``is``, ``in``, or a nested
  Boolean ``and`` / ``or``), or the call is itself a branch test or an operand of ``&&`` / ``||`` /
  ``!``. ``flags and MASK`` and ``a and b`` between two plain names in a value position are NOT
  decisions (and are not reported; a limit, see docs/languages.md);
* an infix ``xor`` that is Boolean by the same rule and is a whole branch test or operand: one
  decision marked unanalyzable (a two-operand function without short circuit that the IR cannot
  express as and / or / not). Inside a larger decision it is one opaque condition.

Not decisions: comparisons, ``is`` / ``!is``, ``in`` / ``!in``, ``==`` / ``===``, a lone ``!x``,
``a?.b``, ``a ?: b`` (the elvis operator picks a value on null; it is not Boolean logic, its
operands are still searched), ``for`` (it has no condition), ``a.and(b)`` (method-call form) and
``when (x) { 1, 2 -> ...; in 3..4 -> ...; is T -> ... }``: with a subject, each branch condition is
matched against the subject (equality, range, type), and the commas are "any of". Nothing in it is
read as a decision, but ``&&`` / ``||`` inside a branch expression or in the subject is found as
usual.

``when`` without a subject is an if / else-if chain. Each branch condition is its own decision
(form ``if``); a branch with several comma-separated conditions is one decision, the ``or`` of
them (short circuit, in order).

``kotlin.contracts`` effect expressions (``contract { returns(true) implies (x != null && y) }``)
are declarative, not executed. They are listed and marked unanalyzable.

Assigned booleans use the Rust / TypeScript single-binding rule: ``val ok = a && b`` followed by
``if (ok)`` is merged into the consuming decision when ``ok`` is bound exactly once in the
function, read exactly once, read in a later statement of the same block, not inside a nested
function or lambda, and no name in the expression is re-bound in between. Otherwise the decision is
kept and marked unanalyzable. A lambda is its own data-flow scope.

Smart casts: the text of every condition is kept as written, so ``x != null && x.y`` and
``x is String && x.length > 1`` are two conditions whose second operand relies on the first.

Ids: ``<path>::<function>::<ordinal>``. Functions are ``name``, members ``Class.name``, nested
classes ``Outer.Inner.name``, a companion object ``Class.Companion.name`` (``Class.<Name>.name``
when it is named), an ``object`` declaration ``Obj.name``, extension functions
``Receiver.name`` (type arguments dropped), property accessors ``Class.get:name`` /
``Class.set:name`` (``Receiver.get:name`` for an extension property), constructors, ``init``
blocks and primary constructor defaults ``Class.<init>``, a property initializer ``Class.name``
(top level: ``<module>``), a local function ``outer.inner``, an anonymous object ``val o = object
: T {}`` named after the property (else ``<anonymous>``). A lambda or anonymous function assigned
to a ``val`` / ``var`` uses that name; any other lambda belongs to the enclosing named function and
uses the ``closure<k>`` counter. Outside any function: ``<module>``.

Parse policy: any ERROR or MISSING node makes the file a ``ParseFailure``, and so does a ``+`` /
``-`` that starts a line and is read by the grammar as a binary operator (Kotlin reads it as a
unary operator of a new statement). The grammar's gaps are listed in docs/languages.md.
"""

from __future__ import annotations

import importlib
import re
from bisect import bisect_right
from dataclasses import dataclass, field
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
from riskrated.decisions.literals import bool_const
from riskrated.decisions.reads import KotlinReader, tree_reads
from riskrated.decisions.solver import DEFAULT_CONDITION_CAP, EvalModel
from riskrated.errors import GrammarMissingError

LANGUAGE = "kotlin"
SEMANTICS = EvalModel.SHORT_CIRCUIT
ANALYZER_ID = "kotlin-ts-v1"
GRAMMAR_PACKAGE = "tree-sitter-kotlin"
INSTALL_HINT = "pip install 'riskrated[kotlin]'  (or: uv sync --extra kotlin)"
EXTENSIONS = (".kt",)

_MAX_DEPTH = 250  # nesting of one expression tree; deeper is a per-file failure, not a traceback

_BIT_NOTE = (
    "infix `and` / `or` on Boolean: both operands are always evaluated (no short circuit), and U "
    "means the operand cannot change the outcome, not that it was skipped. On integers the same "
    "names are bitwise operations; this one is read as Boolean because of its operands or its "
    "position"
)
_XOR_REASON = (
    "infix `xor` is a two-operand Boolean function with no short circuit; the IR has no xor node, "
    "so it is not modelled (listed as one opaque condition)"
)
_CONTRACT_REASON = (
    "inside a `contract { }` block: a declarative effect description for the compiler, not "
    "executed code"
)
_TEST_SOURCE_NOTE = (
    "inside test source (src/test, a *Test source set, *Test.kt or *Tests.kt; not special-cased)"
)
_TEST_FN_NOTE = "inside a @Test-annotated function (not special-cased)"

_COMMENTS = frozenset({"line_comment", "block_comment"})
_SKIP = frozenset(
    {
        "line_comment",
        "block_comment",
        "package_header",
        "import",
        "annotation",
        "user_type",
        "nullable_type",
        "function_type",
        "type_arguments",
        "type_parameters",
        "type_constraints",
        "type_alias",
    }
)
_ATOMIC = frozenset({"string_literal", "character_literal"})
_COMPARISON_OPS = frozenset({"==", "!=", "===", "!==", "<", ">", "<=", ">="})
_BOOL_TESTS = frozenset({"is_expression", "in_expression"})
_INFIX_LOGIC = frozenset({"and", "or"})
_FUNCTIONS = frozenset(
    {
        "function_declaration",
        "anonymous_function",
        "lambda_literal",
        "getter",
        "setter",
        "secondary_constructor",
        "anonymous_initializer",
        "class_declaration",
        "object_declaration",
        "object_literal",
        "companion_object",
    }
)
_CLASSES = frozenset({"class_declaration", "object_declaration", "companion_object"})
_BRANCH_FORMS = frozenset({"if", "while", "ternary", "assert", "return"})
_STMT_CONTAINERS = frozenset({"block", "source_file", "lambda_literal"})
_ASSERT_CALLS = {
    "require": "raises IllegalArgumentException when false",
    "check": "raises IllegalStateException when false",
    "assert": "raises AssertionError when false (only when JVM assertions are enabled)",
}
_TEST_ANNOTATIONS = frozenset(
    {"Test", "ParameterizedTest", "RepeatedTest", "TestFactory", "TestTemplate"}
)
_VALUE_PARENTS = frozenset(
    {
        "property_declaration",
        "assignment",
        "return_expression",
        "function_body",
        "value_argument",
        "binary_expression",
        "unary_expression",
        "parenthesized_expression",
        "navigation_expression",
        "interpolation",
        "index_expression",
        "as_expression",
        "infix_expression",
    }
)
_DECLARING_NAMES = frozenset(
    {"function_declaration", "class_declaration", "object_declaration", "companion_object"}
)
_BINDING_PARENTS = frozenset(
    {"variable_declaration", "parameter", "class_parameter", "catch_block"}
)


class ParseFailure(Exception):
    """The source could not be parsed. Callers must fail closed for in-scope files."""


# --------------------------------------------------------------------------------------------
# grammar loading and scope
# --------------------------------------------------------------------------------------------

_PARSER: Any = None


def grammar_version() -> str | None:
    """The installed tree-sitter-kotlin version, or None when the extra is not installed."""
    from importlib import metadata

    try:
        return metadata.version(GRAMMAR_PACKAGE)
    except metadata.PackageNotFoundError:
        return None


_TEST_SET_RE = re.compile(r"(^|/)src/[A-Za-z0-9_]*[tT]est/")


def is_test_source(path: str) -> bool:
    norm = path.replace("\\", "/")
    stem = norm.rsplit("/", 1)[-1].removesuffix(".kt")
    return bool(_TEST_SET_RE.search(norm)) or stem.endswith(("Test", "Tests"))


def skip_note(path: str) -> str | None:
    """Why a file in this language's extensions is not analyzed, or None when it is."""
    parts = path.replace("\\", "/").split("/")[:-1]
    for part in parts:
        if part in ("build", "generated"):
            return (
                f"{path}: Kotlin file under a `{part}` directory skipped: build output and "
                "generated code is not authored source"
            )
    return None


def _parser() -> Any:
    global _PARSER
    if _PARSER is None:
        try:
            ts = importlib.import_module("tree_sitter")
            mod = importlib.import_module("tree_sitter_kotlin")
            _PARSER = ts.Parser(ts.Language(mod.language()))
        except ImportError as exc:
            raise GrammarMissingError(
                "cannot read Kotlin files: the optional grammar packages (tree-sitter, "
                f"tree-sitter-kotlin) are not installed. Install them with: {INSTALL_HINT}. "
                "Kotlin files are never skipped silently; to scan without them, drop kotlin "
                "from --languages or [scan] languages"
            ) from exc
    return _PARSER


# --------------------------------------------------------------------------------------------
# raw trees
# --------------------------------------------------------------------------------------------


_READER = KotlinReader()


@dataclass(slots=True)
class _L:
    text: str
    norm: str
    ident: str | None  # the name when the leaf is a bare identifier (a possible variable read)
    off: int  # byte offset of the leaf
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
    kind: str  # module | function | member
    raws: list[_Raw] = field(default_factory=list)
    pending: list[_Raw] = field(default_factory=list)


def _collapse(text: str) -> str:
    return " ".join(text.split())


def _safe(name: str) -> str:
    """Names go into ``dec:`` tags, which cannot contain whitespace, ``,``, ``@`` or ``#``."""
    return re.sub(r"[\s,@#]+", "_", name)


def _strip_type_args(text: str) -> str:
    out: list[str] = []
    depth = 0
    for ch in text:
        if ch == "<":
            depth += 1
        elif ch == ">" and depth:
            depth -= 1
        elif not depth:
            out.append(ch)
    return "".join(out)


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


class _Extractor:
    def __init__(self, source: str, path: str, condition_cap: int) -> None:
        self.path = path
        self.cap = condition_cap
        if source.startswith("﻿"):
            source = source[1:]
        self.src = source.encode("utf-8")
        tree = _parser().parse(self.src)
        root = tree.root_node
        if root.has_error or root.is_missing:
            bad = _first_error(root)
            line, col = bad.start_point
            what = "missing token" if bad.is_missing else "syntax error"
            raise ParseFailure(
                f"{path}: {what} near line {line + 1}, column {col + 1} "
                f"(tree-sitter-kotlin {grammar_version()}); the file was not analyzed"
            )
        self.tree = tree  # keep the tree alive: nodes refer into it
        self.root = root
        self.parents, self.fields = _index(root)
        self._reject_leading_sign()
        self.line_starts = [0]
        for m in re.finditer(b"\n", self.src):
            self.line_starts.append(m.end())
        self.all_raws: list[_Raw] = []
        self.stack: list[str] = []
        self.closure_depth = 0
        self.contract_depth = 0
        self.test_fn_depth = 0
        self.test_source = is_test_source(path)
        self.used_bit = False
        self._idents: dict[int, dict[str, list[Any]]] = {}

    def _reject_leading_sign(self) -> None:
        """Kotlin ends a statement at a newline, so a line that starts with ``+`` or ``-`` is a
        new statement with a unary operator. tree-sitter-kotlin joins it to the line before as a
        binary operator, which changes the structure (a decision on either line would be read
        wrongly). The file fails closed."""
        stack = [self.root]
        while stack:
            node = stack.pop()
            if node.type == "binary_expression":
                op = node.child_by_field_name("operator")
                left = node.child_by_field_name("left")
                if (
                    op is not None
                    and left is not None
                    and op.type in ("+", "-")
                    and op.start_point[0] > left.end_point[0]
                ):
                    raise ParseFailure(
                        f"{self.path}: line {op.start_point[0] + 1}: a line starts with "
                        f"`{op.type}`, which Kotlin reads as a unary operator of a new statement "
                        f"but tree-sitter-kotlin {grammar_version()} reads as a binary operator "
                        "continuing the line before; the file was not analyzed. Put the operator "
                        "at the end of the previous line or wrap the expression in parentheses"
                    )
            stack.extend(node.children)

    # ---------------------------------------------------------------- helpers

    def _text(self, node: Any) -> str:
        return self.src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    def _lc(self, off: int) -> Pos:
        k = bisect_right(self.line_starts, off) - 1
        return (k + 1, off - self.line_starts[k])

    def _span(self, node: Any) -> Span:
        return Span(*self._lc(node.start_byte), *self._lc(node.end_byte))

    def _parent(self, node: Any) -> Any:
        return self.parents.get(node.id)

    def _field(self, node: Any) -> str | None:
        return self.fields.get(node.id)

    @staticmethod
    def _named(node: Any) -> list[Any]:
        return [c for c in node.named_children if c.type not in _COMMENTS]

    def _peel(self, node: Any) -> Any:
        """Strip parentheses."""
        while node.type == "parenthesized_expression":
            kids = self._named(node)
            if not kids:
                break
            node = kids[0]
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
        reads, unread = tree_reads(_READER, node)
        return _L(
            _collapse(self._text(node)),
            self._norm(node),
            ident,
            node.start_byte,
            bool_const(node, keyword_identifiers=True),
            reads,
            unread,
        )

    # ---------------------------------------------------------------- operator classification

    @staticmethod
    def _operator(node: Any) -> str | None:
        op = node.child_by_field_name("operator")
        return None if op is None else str(op.type)

    def _bang_operand(self, node: Any) -> Any:
        """The operand of a boolean-not ``!x``, else None."""
        if node.type != "unary_expression" or self._operator(node) != "!":
            return None
        return node.child_by_field_name("argument")

    def _infix(self, node: Any) -> tuple[Any, str, Any] | None:
        """``(left, operator name, right)`` of an infix function call, else None."""
        if node.type != "infix_expression":
            return None
        kids = self._named(node)
        if len(kids) != 3 or kids[1].type != "identifier":
            return None
        return kids[0], self._text(kids[1]), kids[2]

    def _bool_syntax(self, node: Any) -> bool:
        """Boolean-valued by syntax alone: lets an infix ``and`` / ``or`` be read as logic, not
        as a bit operation."""
        n = self._peel(node)
        t = n.type
        if t == "identifier":
            return self._text(n) in ("true", "false")
        if t == "binary_expression":
            return self._operator(n) in _COMPARISON_OPS or self._operator(n) in ("&&", "||")
        if t in _BOOL_TESTS:
            return True
        if t == "unary_expression":
            return self._bang_operand(n) is not None
        parts = self._infix(n)
        if parts is not None and parts[1] in ("and", "or", "xor"):
            return self._bool_syntax(parts[0]) or self._bool_syntax(parts[2])
        return False

    def _branch_test(self, node: Any) -> bool:
        """The node is a whole branch test (an ``if`` / ``while`` / ``do`` condition or a
        condition of a subject-less ``when``): it must be Boolean."""
        cur = node
        while True:
            up = self._parent(cur)
            if up is None:
                return False
            if up.type == "parenthesized_expression":
                cur = up
                continue
            fld = self._field(cur)
            if up.type in ("if_expression", "while_statement", "do_while_statement"):
                return fld == "condition"
            if up.type == "when_entry":
                return fld == "condition" and not self._has_subject(up)
            return False

    def _has_subject(self, entry: Any) -> bool:
        when = self._parent(entry)
        return when is not None and any(c.type == "when_subject" for c in when.children)

    def _logic(self, node: Any, ctx: bool) -> bool:
        """``&&`` / ``||`` / Boolean ``and`` / ``or``, or ``!`` over one."""
        n = self._peel(node)
        if n.type == "binary_expression":
            return self._operator(n) in ("&&", "||")
        parts = self._infix(n)
        if parts is not None and parts[1] in _INFIX_LOGIC:
            return ctx or self._bool_syntax(n)
        operand = self._bang_operand(n)
        return operand is not None and self._logic(operand, True)

    def _xor(self, node: Any, ctx: bool) -> bool:
        parts = self._infix(self._peel(node))
        return parts is not None and parts[1] == "xor" and (ctx or self._bool_syntax(node))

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
            if t == "function_declaration":
                self._function(node, scope)
            elif t in ("lambda_literal", "anonymous_function"):
                self._lambda(node, scope)
            elif t in _CLASSES:
                self._class(node, scope)
            elif t == "object_literal":
                self._object_literal(node, scope)
            elif t == "property_declaration":
                self._property(node, scope, in_class=False)
            elif t == "when_expression":
                self._when(node, scope)
            elif t == "call_expression":
                self._call(node, scope)
            elif self._xor(node, self._branch_test(node)):
                self._xor_root(node, scope)
            elif self._logic(node, self._branch_test(node)):
                self._root(node, scope)
            else:
                stack.extend(reversed(node.children))

    def _walk_all(self, nodes: list[Any], scope: _Scope) -> None:
        for n in nodes:
            self._walk(n, scope)

    def _qualified(self, name: str) -> str:
        return ".".join([*self.stack, name])

    # ---- names

    def _ident_child(self, node: Any) -> Any:
        for c in node.children:
            if c.type == "identifier":
                return c
        return None

    def _receiver(self, node: Any, name_node: Any) -> str:
        """The receiver type of an extension function, as ``Type.`` (type arguments dropped)."""
        kids = node.children
        for i, c in enumerate(kids):
            if c.id == name_node.id and i >= 2 and kids[i - 1].type == ".":
                return _safe(_strip_type_args(_collapse(self._text(kids[i - 2])))) + "."
        return ""

    def _context_name(self, node: Any) -> str | None:
        """The name a lambda, anonymous function or object literal takes from where it is
        written: the variable it initializes or the assignment target."""
        cur = node
        while True:
            up = self._parent(cur)
            if up is None:
                return None
            if up.type == "parenthesized_expression":
                cur = up
                continue
            if up.type == "property_declaration":
                var = next((c for c in up.children if c.type == "variable_declaration"), None)
                ident = self._ident_child(var) if var is not None else None
                return _safe(self._text(ident)) if ident is not None else None
            if up.type == "assignment" and self._field(cur) == "right":
                left = up.child_by_field_name("left")
                text = _collapse(self._text(left)) if left is not None else ""
                return _safe(text) if text and re.fullmatch(r"[\w.]+", text) else None
            return None

    def _annotation_names(self, node: Any) -> set[str]:
        names: set[str] = set()
        for mod in node.children:
            if mod.type != "modifiers":
                continue
            for ann in mod.children:
                if ann.type == "annotation":
                    m = re.match(r"@(?:\w+:)?([\w.]+)", self._text(ann))
                    if m:
                        names.add(m.group(1).rsplit(".", 1)[-1])
        return names

    def _context_notes(self) -> tuple[str, ...]:
        notes: list[str] = []
        if self.test_source:
            notes.append(_TEST_SOURCE_NOTE)
        if self.test_fn_depth:
            notes.append(_TEST_FN_NOTE)
        return tuple(notes)

    # ---- functions

    def _function(self, node: Any, scope: _Scope) -> None:
        name_node = node.child_by_field_name("name")
        name = _safe(self._text(name_node)) if name_node is not None else "<anonymous>"
        prefix = self._receiver(node, name_node) if name_node is not None else ""
        inner = _Scope(self._qualified(prefix + name), node, "function")
        is_test = bool(self._annotation_names(node) & _TEST_ANNOTATIONS)
        parts = [c for c in node.children if c.is_named and c.id != getattr(name_node, "id", -1)]
        saved, self.closure_depth = self.closure_depth, 0
        self.test_fn_depth += is_test
        self.stack.append(prefix + name)
        self._walk_all(parts, inner)
        self.stack.pop()
        self.test_fn_depth -= is_test
        self.closure_depth = saved
        self._close(inner)

    def _lambda(self, node: Any, scope: _Scope) -> None:
        """A lambda or anonymous function. Assigned to a variable it is named after it; otherwise
        its decisions belong to the enclosing named function (counter ``closure<k>``) but it is its
        own data-flow scope."""
        name = self._context_name(node)
        parts = [c for c in node.children if c.is_named]
        if name is not None:
            inner = _Scope(self._qualified(name), node, "function")
            saved, self.closure_depth = self.closure_depth, 0
            self.stack.append(name)
            self._walk_all(parts, inner)
            self.stack.pop()
            self.closure_depth = saved
        else:
            inner = _Scope(scope.name, node, "function")
            self.closure_depth += 1
            self._walk_all(parts, inner)
            self.closure_depth -= 1
        self._close(inner)

    def _class(self, node: Any, scope: _Scope) -> None:
        name_node = node.child_by_field_name("name")
        if name_node is not None:
            name = _safe(self._text(name_node))
        elif node.type == "companion_object":
            name = "Companion"
        else:
            name = "<anonymous>"
        body = next((c for c in node.children if c.type in ("class_body", "enum_class_body")), None)
        for child in node.children:  # supertypes (constructor arguments) run in the outer scope
            if child.type == "delegation_specifiers":
                self._walk(child, scope)
        self.stack.append(name)
        for child in node.children:
            if child.type == "primary_constructor":
                inner = _Scope(self._qualified("<init>"), child, "function")
                self._walk(child, inner)
                self._close(inner)
        if body is not None:
            self._class_body(body, scope)
        self.stack.pop()

    def _class_body(self, body: Any, scope: _Scope) -> None:
        for member in body.children:
            mt = member.type
            if mt == "property_declaration":
                self._property(member, scope, in_class=True)
            elif mt in ("anonymous_initializer", "secondary_constructor"):
                inner = _Scope(self._qualified("<init>"), member, "function")
                self._walk_all([c for c in member.children if c.is_named], inner)
                self._close(inner)
            elif mt == "enum_entry":
                self._enum_entry(member, scope)
            else:
                self._walk(member, scope)

    def _enum_entry(self, node: Any, scope: _Scope) -> None:
        name_node = self._ident_child(node)
        for child in node.children:
            if child.type == "value_arguments":
                self._walk(child, scope)
        for child in node.children:
            if child.type == "class_body":
                self.stack.append(_safe(self._text(name_node)) if name_node else "<entry>")
                self._class_body(child, scope)
                self.stack.pop()

    def _object_literal(self, node: Any, scope: _Scope) -> None:
        name = self._context_name(node) or "<anonymous>"
        for child in node.children:
            if child.type == "delegation_specifiers":
                self._walk(child, scope)
        self.stack.append(name)
        for child in node.children:
            if child.type == "class_body":
                self._class_body(child, scope)
        self.stack.pop()

    def _property(self, node: Any, scope: _Scope, *, in_class: bool) -> None:
        var = next((c for c in node.children if c.type == "variable_declaration"), None)
        ident = self._ident_child(var) if var is not None else None
        name = _safe(self._text(ident)) if ident is not None else "<destructured>"
        recv = ""
        if var is not None:
            kids = node.children
            k = kids.index(var)
            if k >= 2 and kids[k - 1].type == ".":
                recv = _safe(_strip_type_args(_collapse(self._text(kids[k - 2])))) + "."
        seen_eq = False
        for child in node.children:
            ct = child.type
            if ct in ("getter", "setter"):
                kind = "get" if ct == "getter" else "set"
                inner = _Scope(self._qualified(f"{recv}{kind}:{name}"), child, "function")
                self.stack.append(f"{recv}{kind}:{name}")
                saved, self.closure_depth = self.closure_depth, 0
                self._walk_all([c for c in child.children if c.is_named], inner)
                self.closure_depth = saved
                self.stack.pop()
                self._close(inner)
            elif ct == "=":
                seen_eq = True
            elif ct == "property_delegate" or (seen_eq and child.is_named and ct not in _COMMENTS):
                seen_eq = False
                if ct != "property_delegate" and self._peel(child).type in (
                    "lambda_literal",
                    "anonymous_function",
                ):
                    self._walk(child, scope)  # named after the property by _context_name
                elif in_class:
                    inner = _Scope(self._qualified(recv + name), node, "member")
                    self._walk(child, inner)
                    self._close(inner)
                else:
                    self._walk(child, scope)

    # ---- when

    def _when(self, node: Any, scope: _Scope) -> None:
        if any(c.type == "when_subject" for c in node.children):
            for child in node.children:
                self._walk(child, scope)
            return
        for child in node.children:
            if child.type != "when_entry":
                self._walk(child, scope)
                continue
            conds = [c for c in child.children if self._field(c) == "condition"]
            ids = {c.id for c in conds}
            if len(conds) >= 2:
                self._when_list(child, conds, scope)
            else:
                self._walk_all(conds, scope)
            self._walk_all([c for c in child.children if c.is_named and c.id not in ids], scope)

    def _when_list(self, entry: Any, conds: list[Any], scope: _Scope) -> None:
        """``when { a, b -> ... }``: the branch runs when ``a`` or ``b`` holds."""
        wl: list[Any] = []
        self.used_bit = False
        tree = _O([self._build(c, wl, True) for c in conds])
        first, last = conds[0], conds[-1]
        raw = _Raw(
            node=first,
            span=Span(*self._lc(first.start_byte), *self._lc(last.end_byte)),
            scope=scope.name,
            form="if",
            tree=tree,
            consequence=self._consequence("if", entry, "condition"),
            kind=self._kind(),
            bit=self.used_bit,
            unanalyzable=self._contract_reason(),
            notes=self._context_notes(),
        )
        scope.raws.append(raw)
        self.all_raws.append(raw)
        self._walk_all(wl, scope)

    # ---- calls

    def _call(self, node: Any, scope: _Scope) -> None:
        kids = node.children
        is_contract = (
            bool(kids)
            and kids[0].type == "identifier"
            and self._text(kids[0]) == "contract"
            and any(c.type == "annotated_lambda" for c in kids)
        )
        if is_contract:
            self.contract_depth += 1
        try:
            for child in kids:
                self._walk(child, scope)
        finally:
            if is_contract:
                self.contract_depth -= 1

    def _contract_reason(self) -> str | None:
        return _CONTRACT_REASON if self.contract_depth else None

    def _kind(self) -> str:
        return "closure" if self.closure_depth else ""

    # ---------------------------------------------------------------- tree building

    def _build(self, node: Any, wl: list[Any], ctx: bool, depth: int = 0) -> _T:
        """Expression tree. Anything that is not ``&&`` / ``||`` / ``!`` / Boolean ``and`` /
        ``or`` is one opaque condition; `wl` collects them so nested decisions are found."""
        self._guard(depth)
        n = self._peel(node)
        if n.type == "binary_expression":
            op = self._operator(n)
            if op in ("&&", "||"):
                pair = [
                    self._build(n.child_by_field_name("left"), wl, True, depth + 1),
                    self._build(n.child_by_field_name("right"), wl, True, depth + 1),
                ]
                return _A(pair) if op == "&&" else _O(pair)
        parts = self._infix(n)
        if parts is not None and parts[1] in _INFIX_LOGIC and (ctx or self._bool_syntax(n)):
            self.used_bit = True
            pair = [
                self._build(parts[0], wl, True, depth + 1),
                self._build(parts[2], wl, True, depth + 1),
            ]
            return _A(pair) if parts[1] == "and" else _O(pair)
        operand = self._bang_operand(n)
        if operand is not None:
            return _N(self._build(operand, wl, True, depth + 1))
        wl.append(n)
        return self._leaf(n)

    # ---------------------------------------------------------------- roots

    def _context(self, node: Any) -> tuple[Any, str | None]:
        """The real parent of ``node`` (skipping parentheses) and the field linking to it."""
        cur = node
        while True:
            up = self._parent(cur)
            if up is not None and up.type == "parenthesized_expression":
                cur = up
                continue
            return up, self._field(cur)

    def _is_value(self, node: Any) -> bool:
        """The expression's result is used as a value (so an ``if`` here is a ternary)."""
        cur = node
        while True:
            up = self._parent(cur)
            if up is None:
                return False
            ut = up.type
            if ut == "parenthesized_expression":
                cur = up
                continue
            if ut == "if_expression":
                if self._field(cur) == "condition":
                    return False
                cur = up
                continue
            if ut == "when_entry":
                if self._field(cur) == "condition":
                    return False
                cur = self._parent(up)
                continue
            if ut == "when_expression":
                cur = up
                continue
            return bool(ut in _VALUE_PARENTS)

    def _assert_call(self, arg: Any) -> str | None:
        """``require`` / ``check`` / ``assert`` when ``arg`` is the first positional argument."""
        args = self._parent(arg)
        call = self._parent(args) if args is not None else None
        if args is None or args.type != "value_arguments" or call is None:
            return None
        if call.type != "call_expression" or not call.children:
            return None
        callee = call.children[0]
        if callee.type != "identifier" or self._text(callee) not in _ASSERT_CALLS:
            return None
        first = next((c for c in args.children if c.type == "value_argument"), None)
        if first is None or first.id != arg.id or any(c.type == "=" for c in arg.children):
            return None
        return self._text(callee)

    def _form(self, node: Any, parent: Any, fld: str | None) -> str:
        if parent is None:
            return "other"
        pt = parent.type
        if pt == "if_expression":
            if fld != "condition":
                return "other"
            return "ternary" if self._is_value(parent) else "if"
        if pt in ("while_statement", "do_while_statement"):
            return "while" if fld == "condition" else "other"
        if pt == "when_entry":
            if fld == "condition" and not self._has_subject(parent):
                return "if"
            return "other"
        if pt == "return_expression" or pt == "function_body":
            return "return"
        if pt == "lambda_literal":
            last = [c for c in self._named(parent) if c.type != "lambda_parameters"]
            return "return" if last and last[-1].id == node.id else "expression-statement"
        if pt == "property_declaration":
            return "assign"
        if pt == "assignment":
            return "assign" if fld == "right" else "other"
        if pt == "interpolation":
            return "template"
        if pt == "value_argument":
            return "assert" if self._assert_call(parent) else "argument"
        if pt in ("block", "source_file"):
            return "expression-statement"
        return "other"

    def _describe(self, node: Any) -> str:
        if node is None:
            return "nothing"
        t = node.type
        if t in ("block", "control_structure_body"):
            items = self._named(node)
            return self._describe(items[0]) if items else "nothing"
        if t == "return_expression":
            return "return"
        if t == "throw_expression":
            return "throw"
        if t == "identifier" and self._text(node) in ("break", "continue"):
            return self._text(node)
        if t == "labeled_expression":
            return _collapse(self._text(node))
        if t == "call_expression" and node.children:
            return f"call {_collapse(self._text(node.children[0]))}"
        if t in ("assignment", "property_declaration"):
            return "assign"
        return str(t).removesuffix("_expression").removesuffix("_statement")

    def _after(self, parent: Any, marker: str) -> Any:
        """The first named child after the direct child token ``marker``."""
        seen = False
        for c in parent.children:
            if seen and c.is_named and c.type not in _COMMENTS:
                return c
            if c.type == marker:
                seen = True
        return None

    def _consequence(self, form: str, parent: Any, fld: str | None) -> str:
        pt = parent.type if parent is not None else ""
        if form == "if":
            if pt == "when_entry":
                return f"when branch: {self._describe(self._after(parent, '->'))}"
            return f"then: {self._describe(self._after(parent, ')'))}"
        if form == "ternary":
            return "selects one of two values"
        if form == "while":
            if pt == "do_while_statement":
                first = next((c for c in self._named(parent)), None)
                return f"do-while loop body: {self._describe(first)}"
            return f"while loop body: {self._describe(self._after(parent, ')'))}"
        if form == "return":
            label = parent.child_by_field_name("label") if pt == "return_expression" else None
            if label is not None:
                return f"returned from `{self._text(label)}`"
            return "returned to caller"
        if form == "assign":
            if pt == "property_declaration":
                var = next((c for c in parent.children if c.type == "variable_declaration"), None)
                target = self._ident_child(var) if var is not None else None
                return f"assigned to {self._text(target)}" if target is not None else "assigned"
            if pt == "assignment":
                left = parent.child_by_field_name("left")
                return f"assigned to {_collapse(self._text(left))}" if left is not None else ""
            return "assigned"
        if form in ("argument", "assert") and pt == "value_argument":
            args = self._parent(parent)
            call = self._parent(args) if args is not None else None
            callee = call.children[0] if call is not None and call.children else None
            if form == "assert" and callee is not None:
                return _ASSERT_CALLS[self._text(callee)]
            if callee is not None:
                return f"passed to {_collapse(self._text(callee))}"
            return "passed"
        if form == "template":
            return "interpolated into a string template"
        if pt in ("parameter", "class_parameter"):
            return "default value of a parameter"
        if form == "expression-statement":
            return "evaluated for side effects (short-circuit control flow)"
        if pt == "when_subject":
            return "when subject: compared against each branch"
        return "used as a value"

    def _root(self, node: Any, scope: _Scope) -> None:
        inner = self._peel(node)
        parent, fld = self._context(inner)
        form = self._form(inner, parent, fld)
        wl: list[Any] = []
        self.used_bit = False
        tree = self._build(inner, wl, self._branch_test(inner))
        raw = _Raw(
            node=inner,
            span=self._span(inner),
            scope=scope.name,
            form=form,
            tree=tree,
            consequence=self._consequence(form, parent, fld),
            kind=self._kind(),
            bit=self.used_bit,
            unanalyzable=self._contract_reason(),
            notes=self._context_notes(),
        )
        self._register(raw, scope, parent)
        for child in wl:
            self._walk(child, scope)

    def _xor_root(self, node: Any, scope: _Scope) -> None:
        inner = self._peel(node)
        parent, fld = self._context(inner)
        form = self._form(inner, parent, fld)
        raw = _Raw(
            node=inner,
            span=self._span(inner),
            scope=scope.name,
            form=form,
            tree=self._leaf(inner),
            consequence=self._consequence(form, parent, fld),
            unanalyzable=self._contract_reason() or _XOR_REASON,
            kind="closure" if self.closure_depth else "",
            notes=self._context_notes(),
        )
        scope.raws.append(raw)
        self.all_raws.append(raw)
        parts = self._infix(inner)
        assert parts is not None
        for child in (parts[0], parts[2]):
            self._walk(child, scope)

    def _register(self, raw: _Raw, scope: _Scope, parent: Any) -> None:
        scope.raws.append(raw)
        self.all_raws.append(raw)
        if raw.form != "assign" or raw.unanalyzable is not None:
            return
        pt = parent.type if parent is not None else ""
        if pt == "assignment":
            raw.unanalyzable = (
                "assigned by `=` to an existing variable or property; data flow is not followed"
            )
            return
        if any(c.type == "multi_variable_declaration" for c in parent.children):
            raw.unanalyzable = (
                "bound by a destructuring declaration; its consumers are outside this "
                "expression's data flow"
            )
            return
        var_node = next((c for c in parent.children if c.type == "variable_declaration"), None)
        target = self._ident_child(var_node) if var_node is not None else None
        if target is None:
            raw.unanalyzable = "assigned to a target the analyzer cannot name"
            return
        var = self._text(target)
        if scope.kind == "member":
            raw.unanalyzable = (
                f"initializes property `{var}` of a class; its consumers are outside this "
                "expression's data flow"
            )
            return
        if scope.kind != "function":
            raw.unanalyzable = (
                f"assigned to `{var}` outside any function; consumers may be in other scopes"
            )
            return
        raw.assign_var = var
        raw.assign_stmt = parent
        scope.pending.append(raw)

    # ---------------------------------------------------------------- assigned booleans

    def _fn_idents(self, fn: Any) -> dict[str, list[Any]]:
        cached = self._idents.get(fn.id)
        if cached is not None:
            return cached
        found: dict[str, list[Any]] = {}
        stack = [fn]
        while stack:
            node = stack.pop()
            if node.type == "identifier":
                found.setdefault(self._text(node), []).append(node)
            stack.extend(node.children)
        self._idents[fn.id] = found
        return found

    def _is_binding(self, ident: Any) -> bool:
        parent = self.parents.get(ident.id)
        if parent is None:
            return False
        pt = parent.type
        fld = self._field(ident)
        if pt in _BINDING_PARENTS:
            return bool(self._ident_child(parent) == ident)
        if pt == "assignment":
            return fld == "left"
        if pt == "unary_expression":
            return self._operator(parent) in ("++", "--")
        if pt in _DECLARING_NAMES:
            return fld == "name"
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
        binds = self._bindings(fn, var)
        if len(binds) != 1:
            return f"`{var}` is bound {len(binds)} times in the function; data flow not followed"
        loads = [n for n in self._fn_idents(fn).get(var, []) if not self._is_binding(n)]
        if not loads:
            return f"`{var}` is never read in this function (may be unused or read elsewhere)"
        if len(loads) > 1:
            return f"`{var}` is read {len(loads)} times; only a single read is followed"
        load = loads[0]

        parents, fields = self.parents, self.fields
        cur: Any = parents.get(load.id)
        while cur is not None and cur != fn:
            if cur.type in _FUNCTIONS:
                return f"`{var}` is read inside a nested function or lambda"
            cur = parents.get(cur.id)

        block = parents.get(stmt.id)
        if block is None or block.type not in _STMT_CONTAINERS:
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
            raw.consequence = self._consequence(form, up, fields.get(slot.id)) + f" (via `{var}`)"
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
            kind = raw.kind or ("bit" if raw.bit else "")
            ordinal = counters.get((raw.scope, kind), 0) + 1
            counters[(raw.scope, kind)] = ordinal
            decisions.append(self._to_decision(raw, kind, ordinal))
        return decisions

    def _to_decision(self, raw: _Raw, kind: str, ordinal: int) -> Decision:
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
        notes.extend(raw.notes)
        return Decision(
            id=make_decision_id(self.path, raw.scope, ordinal, kind),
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
            semantic_notes=(*notes, *built.notes),
            folded=built.folded,
        )


def extract(
    source: str, path: str, *, condition_cap: int = DEFAULT_CONDITION_CAP
) -> list[Decision]:
    """Analyzer plugin entry point: ``extract(source, path) -> list[Decision]``.

    Raises `ParseFailure` for source that cannot be parsed *or analyzed* (any ERROR or MISSING
    node; a line-leading ``+`` / ``-``; expression nesting beyond the guard; interpreter recursion
    exhausted) and `GrammarMissingError` when the ``kotlin`` extra is not installed."""
    try:
        return _Extractor(source, path, condition_cap).run()
    except RecursionError as exc:
        raise ParseFailure(
            f"{path}: nesting too deep to analyze (RecursionError); the file was not scanned"
        ) from exc
