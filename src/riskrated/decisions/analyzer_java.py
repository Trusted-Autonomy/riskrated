"""Java decision analyzer on tree-sitter-java.

Needs the optional ``java`` extra (``tree-sitter`` and ``tree-sitter-java``). Without it, any Java
file in an enabled scan raises ``GrammarMissingError`` (exit 2): a missing grammar never turns into
a skipped file.

What it reports as a *decision*: every boolean expression with at least one of

* ``&&`` / ``||`` (short circuit), wherever it appears: ``if`` / ``else if`` / ``while`` /
  ``do ... while`` / ``for (;cond;)`` conditions, the condition of a ternary ``?:``,
  ``case ... when`` guards of pattern switches, ``return`` values and lambda bodies,
  ``assert`` conditions,
  assignments and initializers, call and constructor arguments;
* ``!`` over a compound (``!`` is a ``Not`` node, also around a plain operand inside a
  decision);
* a non-short-circuit ``&`` / ``|`` whose two operands are both boolean-valued by syntax alone (a
  comparison, ``&&`` / ``||``, ``!``, ``true`` / ``false``, ``instanceof`` or a nested
  ``&`` / ``|`` / ``^`` of those). ``flags & MASK`` and ``a.isX() & b.isY()`` are not decisions
  (no types). Both operands are always evaluated; the decision carries ``_BIT_NOTE``. Its ids
  use the ``bit<k>`` counter. This matches the C analyzer;
* a boolean ``^`` (xor) between two boolean-valued operands: it is not And / Or / Not, so the
  decision is kept and marked unanalyzable.

A single ``if (x)`` or ``boolean ok = x;`` is not a decision. Comparisons and ``instanceof`` (with
or without a pattern binding: the text, binding included, is kept) are leaves. Method calls are
assumed pure and deterministic, so ``a && next() > 0`` is read as two conditions.

``assert c : msg`` is analyzable (form ``assert``, with a note that it runs only under ``-ea``). The
message is searched for nested decisions.

Assigned booleans use the same conservative single-assignment rule as the Rust analyzer:
``boolean ok = a && b;`` followed by ``if (ok)`` is merged into the consuming decision when ``ok``
is bound exactly once (a parameter, a pattern binding, a re-assignment, ``++`` or a compound
assignment each count as a binding), read exactly once, read in a later statement of the same block,
not inside a lambda or local / anonymous class, and no name in the expression is re-bound in
between. Otherwise the decision is kept and marked unanalyzable. A boolean assigned to a field or a
place (``this.f = a && b``) is unanalyzable.

Ids: ``<path>::<function>::<ordinal>``. Functions are ``Class.method`` (nested and inner classes
``Outer.Inner.method``, enum constants with a body ``Enum.CONSTANT.method``), constructors and
compact constructors ``Class.<init>``, instance initializers and instance field initializers
``Class.<init>``, static initializers, static field initializers, interface constants and enum
constant arguments ``Class.<clinit>``. Overloads share a name and number their decisions in source
order. An anonymous class is ``Outer.method.<anon1>`` (numbered per enclosing function), a local
class ``Outer.method.Local``; their members are their own functions. A decision inside a lambda
belongs to the enclosing function and uses the ``closure<k>`` counter (its data flow is its own).
Test sources and generated code are not analyzed: see `skip_note`.

Parse policy: any ERROR or MISSING node makes the file a ``ParseFailure``.
"""

from __future__ import annotations

import importlib
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import PurePosixPath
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
from riskrated.decisions.reads import JavaReader, tree_reads
from riskrated.decisions.solver import DEFAULT_CONDITION_CAP, EvalModel
from riskrated.errors import GrammarMissingError

LANGUAGE = "java"
SEMANTICS = EvalModel.SHORT_CIRCUIT
ANALYZER_ID = "java-ts-v1"
GRAMMAR_PACKAGE = "tree-sitter-java"
INSTALL_HINT = "pip install 'riskrated[java]'  (or: uv sync --extra java)"
EXTENSIONS = (".java",)

_MAX_DEPTH = 250  # nesting of one expression tree; deeper is a per-file failure, not a traceback

_BIT_NOTE = (
    "bitwise & / | between boolean-valued operands: both operands are always evaluated (no short "
    "circuit), and U means the operand cannot change the outcome, not that it was skipped"
)
_ASSERT_NOTE = (
    "assert: the statement runs only when assertions are enabled (-ea); by default it does "
    "nothing and this decision is never evaluated"
)
_PATTERN_NOTE = (
    "pattern binding: an instanceof or record pattern binds a variable; the binding stays in the "
    "condition text and its scope is not modelled"
)
_XOR_REASON = (
    "boolean ^ (xor) is not And / Or / Not; a decision containing it is not modelled (both "
    "operands are always evaluated)"
)

_COMMENTS = frozenset({"line_comment", "block_comment"})
_SKIP = frozenset(
    {
        "line_comment",
        "block_comment",
        "annotation",
        "marker_annotation",
        "import_declaration",
        "package_declaration",
    }
)
_ATOMIC = frozenset({"string_literal", "character_literal"})
_COMPARISON_OPS = frozenset({"==", "!=", "<", ">", "<=", ">="})
_TYPE_DECLS = frozenset(
    {
        "class_declaration",
        "interface_declaration",
        "enum_declaration",
        "record_declaration",
        "annotation_type_declaration",
    }
)
_METHODS = frozenset(
    {"method_declaration", "constructor_declaration", "compact_constructor_declaration"}
)
_STMT_LISTS = frozenset({"block", "constructor_body", "switch_block_statement_group"})
_NESTED_FUNCTIONS = frozenset(
    {
        "lambda_expression",
        "class_body",
        "method_declaration",
        "constructor_declaration",
        "compact_constructor_declaration",
    }
)
# an identifier under one of these parents is a name, label or type part, never a variable read
_NOT_A_VARIABLE = frozenset(
    {
        "scoped_identifier",
        "scoped_type_identifier",
        "method_reference",
        "labeled_statement",
        "break_statement",
        "continue_statement",
        "element_value_pair",
        "annotation",
        "marker_annotation",
        "record_pattern",
        "module_declaration",
    }
)
_BINDING_PARENTS = frozenset(
    {
        "variable_declarator",
        "formal_parameter",
        "catch_formal_parameter",
        "enhanced_for_statement",
        "resource",
        "record_pattern_component",
        "type_pattern",
        "inferred_parameters",
        "lambda_expression",
        "update_expression",
    }
)
_BRANCH_FORMS = frozenset(
    {"if", "while", "do-while", "for", "ternary", "assert", "match-guard", "return"}
)


class ParseFailure(Exception):
    """The source could not be parsed. Callers must fail closed for in-scope files."""


# --------------------------------------------------------------------------------------------
# scope: which files are read
# --------------------------------------------------------------------------------------------

_TEST_STEM = re.compile(r"(?:.*(?:Tests?|TestCase|[a-z0-9]IT|ITCase)|IT|IT[A-Z].*)")
_GENERATED_DIRS = frozenset({"target", "build", "generated"})


def skip_note(path: str) -> str | None:
    """Why a `.java` file is deliberately not analyzed, or None when it is. Test sources
    (``src/test/``, ``*Test.java``, ``*Tests.java``, ``*TestCase.java``, ``*IT.java``, ``IT.java``)
    and generated code (a ``target``, ``build`` or ``generated`` directory) are out of scope."""
    pure = PurePosixPath(path.replace("\\", "/"))
    dirs = pure.parts[:-1]
    for k in range(len(dirs) - 1):
        if dirs[k] == "src" and dirs[k + 1] == "test":
            return (
                f"{path}: Java test source (src/test/) skipped: tests are not analyzed as "
                "production decisions"
            )
    if _TEST_STEM.fullmatch(pure.stem):
        return (
            f"{path}: Java test source (name ends in Test, Tests, TestCase or IT) skipped: tests "
            "are not analyzed as production decisions"
        )
    gen = next((d for d in dirs if d in _GENERATED_DIRS), None)
    if gen is not None:
        return f"{path}: generated Java ({gen}/) skipped: it is rebuilt from other sources"
    return None


# --------------------------------------------------------------------------------------------
# grammar loading
# --------------------------------------------------------------------------------------------

_PARSER: Any = None


def grammar_version() -> str | None:
    """The installed tree-sitter-java version, or None when the extra is not installed."""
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
            java = importlib.import_module("tree_sitter_java")
            _PARSER = ts.Parser(ts.Language(java.language()))
        except ImportError as exc:
            raise GrammarMissingError(
                "cannot read Java files: the optional grammar packages (tree-sitter, "
                f"tree-sitter-java) are not installed. Install them with: {INSTALL_HINT}. "
                "Java files are never skipped silently; to scan other languages only, drop java "
                "from --languages or [scan] languages"
            ) from exc
    return _PARSER


# --------------------------------------------------------------------------------------------
# raw trees
# --------------------------------------------------------------------------------------------


_READER = JavaReader()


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
    xor: bool = False
    pattern: bool = False


@dataclass(slots=True)
class _Scope:
    name: str
    node: Any  # the method or initializer block, for data flow; None for a field initializer
    kind: str  # module | function | field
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
                f"(tree-sitter-java {grammar_version()}); the file was not analyzed"
            )
        self.tree = tree  # keep the tree alive: nodes refer into it
        self.root = root
        self.parents, self.fields = _index(root)
        self.line_starts = [0]
        for m in re.finditer(b"\n", self.src):
            self.line_starts.append(m.end())
        self.all_raws: list[_Raw] = []
        self.stack: list[str] = []
        self.anon: dict[str, int] = {}
        self.closure_depth = 0
        self.used_bit = False
        self.used_xor = False
        self.used_pattern = False
        self._idents: dict[int, dict[str, list[Any]]] = {}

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
        reads, unread = tree_reads(_READER, node)
        return _L(
            _collapse(self._text(node)),
            self._norm(node),
            ident,
            node.start_byte,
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
        if node.type != "unary_expression" or self._operator(node) != "!":
            return None
        rest = self._named(node)
        return rest[-1] if rest else None

    def _strict_bool(self, node: Any) -> bool:
        """Boolean-valued by syntax alone: lets `a & b` be read as logic, not bit maths."""
        n = self._peel(node)
        t = n.type
        if t in ("true", "false", "instanceof_expression"):
            return True
        if t == "binary_expression":
            op = self._operator(n)
            if op in _COMPARISON_OPS or op in ("&&", "||"):
                return True
            if op in ("&", "|", "^"):
                return self._strict_bool(n.child_by_field_name("left")) and self._strict_bool(
                    n.child_by_field_name("right")
                )
            return False
        if t == "unary_expression":
            return self._bang_operand(n) is not None
        return False

    def _logic_op(self, node: Any) -> str | None:
        """The boolean operator a binary expression stands for in a decision, else None."""
        op = self._operator(node)
        if op in ("&&", "||"):
            return op
        if op in ("&", "|", "^") and self._strict_bool(
            node.child_by_field_name("left")
        ) and self._strict_bool(node.child_by_field_name("right")):
            return op
        return None

    def _compound(self, node: Any) -> bool:
        n = self._peel(node)
        if n.type == "binary_expression":
            return self._logic_op(n) is not None
        operand = self._bang_operand(n)
        return operand is not None and self._compound(operand)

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
        return self._finalize()

    def _walk(self, start: Any, scope: _Scope) -> None:
        stack = [start]
        while stack:
            node = stack.pop()
            t = node.type
            if t in _SKIP:
                continue
            if t in _METHODS:
                self._method(node)
            elif t in _TYPE_DECLS:
                self._type_decl(node)
            elif t == "lambda_expression":
                self._lambda(node, scope)
            elif t == "object_creation_expression":
                self._creation(node, scope, stack)
            elif t == "enum_constant":
                self._enum_constant(node)
            elif self._compound(node):
                self._root(node, scope)
            else:
                stack.extend(reversed(node.children))

    def _qualified(self, name: str) -> str:
        return ".".join([*self.stack, name])

    def _method(self, node: Any) -> None:
        body = node.child_by_field_name("body")
        if body is None:
            return  # abstract or interface method: nothing to analyze
        name_node = node.child_by_field_name("name")
        name = "<init>" if node.type != "method_declaration" or name_node is None else (
            self._text(name_node)
        )
        scope = _Scope(self._qualified(name), node, "function")
        self._in_member(name, scope, body)
        self._close(scope)

    def _in_member(self, name: str, scope: _Scope, body: Any) -> None:
        saved = self.closure_depth
        self.closure_depth = 0
        self.stack.append(name)
        self._walk(body, scope)
        self.stack.pop()
        self.closure_depth = saved

    def _lambda(self, node: Any, scope: _Scope) -> None:
        body = node.child_by_field_name("body")
        if body is None:
            return
        self.closure_depth += 1
        self._walk(body, scope)
        self.closure_depth -= 1

    def _creation(self, node: Any, scope: _Scope, stack: list[Any]) -> None:
        body = next((c for c in node.children if c.type == "class_body"), None)
        stack.extend(reversed([c for c in node.children if c != body]))
        if body is None:
            return
        prefix = ".".join(self.stack)
        self.anon[prefix] = self.anon.get(prefix, 0) + 1
        self._class_body(body, f"<anon{self.anon[prefix]}>", interface=False)

    def _type_decl(self, node: Any) -> None:
        name_node = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        if name_node is None or body is None:
            return
        self._class_body(
            body, self._text(name_node), interface=node.type.startswith(("interface", "annotation"))
        )

    def _class_body(self, body: Any, name: str, *, interface: bool) -> None:
        saved = self.closure_depth
        self.closure_depth = 0
        self.stack.append(name)
        self._members(body, interface)
        self.stack.pop()
        self.closure_depth = saved

    def _members(self, body: Any, interface: bool) -> None:
        for member in body.named_children:
            t = member.type
            if t in _SKIP:
                continue
            if t in _METHODS:
                self._method(member)
            elif t in _TYPE_DECLS:
                self._type_decl(member)
            elif t == "enum_body_declarations":
                self._members(member, interface)
            elif t == "enum_constant":
                self._enum_constant(member)
            elif t == "static_initializer":
                blocks = [c for c in member.named_children if c.type == "block"]
                if blocks:
                    scope = _Scope(self._qualified("<clinit>"), blocks[0], "function")
                    self._in_member("<clinit>", scope, blocks[0])
                    self._close(scope)
            elif t == "block":
                scope = _Scope(self._qualified("<init>"), member, "function")
                self._in_member("<init>", scope, member)
                self._close(scope)
            elif t in ("field_declaration", "constant_declaration"):
                static = interface or t == "constant_declaration" or any(
                    c.type == "modifiers" and re.search(r"\bstatic\b", self._text(c))
                    for c in member.children
                )
                name = "<clinit>" if static else "<init>"
                scope = _Scope(self._qualified(name), None, "field")
                self._in_member(name, scope, member)

    def _enum_constant(self, node: Any) -> None:
        scope = _Scope(self._qualified("<clinit>"), None, "field")
        name_node = node.child_by_field_name("name")
        name = self._text(name_node) if name_node is not None else "?"
        args = node.child_by_field_name("arguments")
        if args is not None:
            self._in_member("<clinit>", scope, args)
        body = node.child_by_field_name("body")
        if body is not None:
            self._class_body(body, name, interface=False)

    # ---------------------------------------------------------------- tree building

    def _build(self, node: Any, wl: list[Any], depth: int = 0) -> _T:
        self._guard(depth)
        n = self._peel(node)
        if n.type == "binary_expression":
            op = self._logic_op(n)
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if op in ("&&", "||"):
                pair_ = [self._build(left, wl, depth + 1), self._build(right, wl, depth + 1)]
                return _A(pair_) if op == "&&" else _O(pair_)
            if op in ("&", "|"):
                self.used_bit = True
                pair = [self._build(left, wl, depth + 1), self._build(right, wl, depth + 1)]
                return _A(pair) if op == "&" else _O(pair)
            if op == "^":
                self.used_xor = True
                wl.extend([left, right])
                return self._leaf(n)
        else:
            operand = self._bang_operand(n)
            if operand is not None:
                return _N(self._build(operand, wl, depth + 1))
        if self._binds(n):
            self.used_pattern = True
        wl.append(n)
        return self._leaf(n)

    @staticmethod
    def _binds(node: Any) -> bool:
        """An instanceof leaf that declares a pattern variable."""
        if node.type != "instanceof_expression":
            return False
        return node.child_by_field_name("name") is not None or (
            node.child_by_field_name("pattern") is not None
        )

    # ---------------------------------------------------------------- roots

    def _form(self, node: Any, parent: Any, fld: str | None) -> str:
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
        if pt == "ternary_expression":
            return "ternary" if fld == "condition" else "other"
        if pt == "guard":
            return "match-guard"
        if pt == "return_statement":
            return "return"
        if pt == "lambda_expression":
            return "return" if fld == "body" else "other"
        if pt == "variable_declarator":
            return "assign" if fld == "value" else "other"
        if pt == "assignment_expression":
            return "assign" if fld == "right" else "other"
        if pt == "assert_statement":
            named = self._named(parent)
            return "assert" if named and named[0] == node else "other"
        if pt == "argument_list":
            return "argument"
        return "other"

    def _describe(self, node: Any) -> str:
        if node is None:
            return "nothing"
        t = node.type
        if t in ("block", "expression_statement"):
            items = self._named(node)
            return self._describe(items[0]) if items else "nothing"
        if t == "return_statement":
            return "return"
        if t == "throw_statement":
            return "throw"
        if t == "break_statement":
            return "break"
        if t == "continue_statement":
            return "continue"
        if t == "yield_statement":
            return "yield"
        if t == "method_invocation":
            return f"call {self._callee(node)}"
        if t in ("assignment_expression", "local_variable_declaration", "update_expression"):
            return "assign"
        return str(t).removesuffix("_expression").removesuffix("_statement")

    def _callee(self, call: Any) -> str:
        name = call.child_by_field_name("name")
        obj = call.child_by_field_name("object")
        head = f"{_collapse(self._text(obj))}." if obj is not None else ""
        return head + (self._text(name) if name is not None else "?")

    def _arm(self, guard: Any) -> str:
        label = self._parent(guard)
        arm = self._parent(label) if label is not None else None
        if arm is None:
            return "nothing"
        if arm.type == "switch_rule":
            named = self._named(arm)
            return self._describe(named[-1] if named else None)
        stmts = [c for c in self._named(arm) if c.type != "switch_label"]
        return self._describe(stmts[0] if stmts else None)

    def _consequence(self, form: str, node: Any, parent: Any) -> str:
        pt = parent.type if parent is not None else ""
        if form == "if" and pt == "if_statement":
            return f"then: {self._describe(parent.child_by_field_name('consequence'))}"
        if form == "ternary":
            return "selects one of two expressions"
        if form in ("while", "do-while", "for"):
            return f"{form} loop body: {self._describe(parent.child_by_field_name('body'))}"
        if form == "match-guard":
            return f"case body: {self._arm(parent)}"
        if form == "assert":
            return "throws AssertionError when false (only with -ea)"
        if form == "return":
            return "returned to caller"
        if form == "assign":
            target = None
            if pt == "variable_declarator":
                target = parent.child_by_field_name("name")
            elif pt == "assignment_expression":
                target = parent.child_by_field_name("left")
            text = f"assigned to {_collapse(self._text(target))}" if target is not None else ""
            return text or "assigned"
        if form == "argument" and pt == "argument_list":
            call = self._parent(parent)
            if call is not None and call.type == "method_invocation":
                return f"passed to {self._callee(call)}"
            if call is not None and call.type == "object_creation_expression":
                typ = call.child_by_field_name("type")
                if typ is None:
                    return "passed"
                return f"passed to new {_collapse(self._text(typ))}"
            if call is not None and call.type == "explicit_constructor_invocation":
                ctor = call.child_by_field_name("constructor")
                return f"passed to {self._text(ctor)}(...)" if ctor is not None else "passed"
            return "passed"
        return "used as a value"

    def _root(self, node: Any, scope: _Scope) -> None:
        inner = self._peel(node)
        parent = self._parent(node)
        form = self._form(node, parent, self._field(node))
        wl: list[Any] = []
        self.used_bit = self.used_xor = self.used_pattern = False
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
            xor=self.used_xor,
            pattern=self.used_pattern,
        )
        if raw.xor:
            raw.unanalyzable = _XOR_REASON
        self._register(raw, scope, parent)
        for child in wl:
            self._walk(child, scope)

    def _register(self, raw: _Raw, scope: _Scope, parent: Any) -> None:
        scope.raws.append(raw)
        self.all_raws.append(raw)
        if raw.form != "assign" or raw.unanalyzable is not None:
            return
        pt = parent.type if parent is not None else ""
        if pt == "assignment_expression":
            raw.unanalyzable = (
                "assigned by `=` to an existing variable, field or element; data flow is not "
                "followed"
            )
            return
        owner = self._parent(parent) if parent is not None else None
        if scope.kind != "function":
            raw.unanalyzable = (
                "assigned to a field, constant or enum argument; its consumers are outside this "
                "expression's data flow"
            )
            return
        if owner is None or owner.type != "local_variable_declaration":
            raw.unanalyzable = "assigned in a position whose data flow is not followed"
            return
        if len([c for c in owner.named_children if c.type == "variable_declarator"]) != 1:
            raw.unanalyzable = "declared together with other variables; data flow is not followed"
            return
        name = parent.child_by_field_name("name")
        if name is None or name.type != "identifier":
            raw.unanalyzable = "bound by a pattern that is not a plain name"
            return
        if self.closure_depth:
            raw.unanalyzable = (
                f"assigned to `{self._text(name)}` inside a lambda; data flow is not followed"
            )
            return
        raw.assign_var = self._text(name)
        raw.assign_stmt = owner
        scope.pending.append(raw)

    # ---------------------------------------------------------------- assigned booleans

    def _is_variable(self, ident: Any) -> bool:
        up = self._parent(ident)
        if up is None:
            return True
        pt = up.type
        if pt in _NOT_A_VARIABLE:
            return False
        fld = self._field(ident)
        if pt == "field_access" and fld == "field":
            return False
        return not (pt == "method_invocation" and fld == "name")

    def _fn_idents(self, fn: Any) -> dict[str, list[Any]]:
        cached = self._idents.get(fn.id)
        if cached is not None:
            return cached
        found: dict[str, list[Any]] = {}
        stack = [fn]
        while stack:
            node = stack.pop()
            if node.type == "identifier" and self._is_variable(node):
                found.setdefault(self._text(node), []).append(node)
            stack.extend(node.children)
        self._idents[fn.id] = found
        return found

    def _is_binding(self, ident: Any) -> bool:
        up = self._parent(ident)
        if up is None:
            return False
        pt = up.type
        fld = self._field(ident)
        if pt == "variable_declarator":
            return fld == "name"
        if pt in ("formal_parameter", "catch_formal_parameter", "enhanced_for_statement"):
            return fld == "name"
        if pt == "resource":
            return fld == "name"
        if pt == "instanceof_expression":
            return fld == "name"
        if pt in ("record_pattern_component", "type_pattern", "inferred_parameters"):
            return True
        if pt == "lambda_expression":
            return fld == "parameters"
        if pt == "assignment_expression":
            return fld == "left"
        return bool(pt == "update_expression")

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

        cur: Any = self._parent(load)
        while cur is not None and cur != fn:
            if cur.type in _NESTED_FUNCTIONS:
                return f"`{var}` is read inside a lambda or a local or anonymous class"
            cur = self._parent(cur)

        block = self._parent(stmt)
        if block is None or block.type not in _STMT_LISTS:
            return f"cannot locate the assignment of `{var}` in its block"
        index = self._index_in(block, stmt)
        container: Any = load
        use_index: int | None = None
        while container is not None:
            up = self._parent(container)
            if up is not None and up == block:
                use_index = self._index_in(block, container)
                break
            container = up
        if index is None or use_index is None or use_index <= index:
            return f"the read of `{var}` is not in a block that follows its assignment"

        assigned_at = stmt.end_byte
        rhs: set[str] = set()
        todo = [raw.node]
        while todo:
            n = todo.pop()
            if n.type == "identifier" and self._is_variable(n):
                rhs.add(self._text(n))
            todo.extend(n.children)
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
                    other.xor = other.xor or raw.xor
                    other.pattern = other.pattern or raw.pattern
                    if raw.unanalyzable is not None and other.unanalyzable is None:
                        other.unanalyzable = raw.unanalyzable
                    raw.dropped = True
                    return None
        # Case A: the read is the whole consumer (branch test, loop test, return value)
        slot: Any = load
        parity = 0
        while True:
            up = self._parent(slot)
            if up is None:
                break
            if up.type == "parenthesized_expression":
                slot = up
                continue
            if self._bang_operand(up) is not None:
                slot, parity = up, parity + 1
                continue
            break
        up = self._parent(slot)
        form = self._form(slot, up, self._field(slot))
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
        if raw.pattern:
            notes.append(_PATTERN_NOTE)
        if raw.form == "assert":
            notes.append(_ASSERT_NOTE)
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
            semantic_notes=(*notes, *built.notes),
            folded=built.folded,
        )


def extract(
    source: str, path: str, *, condition_cap: int = DEFAULT_CONDITION_CAP
) -> list[Decision]:
    """Analyzer plugin entry point: ``extract(source, path) -> list[Decision]``.

    Raises `ParseFailure` for source that cannot be parsed *or analyzed* (any ERROR or MISSING
    node; expression nesting beyond the guard; interpreter recursion exhausted) and
    `GrammarMissingError` when the ``java`` extra is not installed."""
    try:
        return _Extractor(source, path, condition_cap).run()
    except RecursionError as exc:
        raise ParseFailure(
            f"{path}: nesting too deep to analyze (RecursionError); the file was not scanned"
        ) from exc
