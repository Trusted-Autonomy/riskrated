"""TypeScript decision analyzer on tree-sitter-typescript (plan 02, T4/T4s/T6).

Needs the optional ``typescript`` extra (``tree-sitter`` and ``tree-sitter-typescript``). Without
it, any TypeScript file in an enabled scan raises ``GrammarMissingError`` (exit 2): a missing
grammar never turns into a skipped file.

Files: ``.ts``, ``.mts``, ``.cts`` use the TypeScript grammar, ``.tsx`` the TSX grammar.
Declaration files (``.d.ts``, ``.d.mts``, ``.d.cts``) hold no executable code and are skipped with
a scope note (`skip_note`). JavaScript (``.js``, ``.jsx``, ``.mjs``, ``.cjs``) is **not** analyzed
and is not parsed with this grammar.

What it reports as a *decision*: every boolean-valued expression with at least one of

* ``&&`` / ``||`` (short circuit), wherever it appears: ``if`` / ``else if`` / ``while`` /
  ``do ... while`` / ``for (;cond;)`` tests, the test of a ternary, ``return`` values and arrow
  function bodies, assignments, call arguments, template literal substitutions, JSX attribute
  expressions and ``{cond && <X/>}`` JSX children;
* ``!`` over a compound (``!`` is a ``Not`` node, also around a plain operand inside a decision);
* ``??`` (nullish coalescing), always listed as a ``value_select`` decision in its own "nullish"
  family. It tests null / undefined, not falsiness, so it is never merged with ``&&`` / ``||``
  (an operand that is itself ``&&`` / ``||`` / ``??`` of the other family is an opaque condition
  and gets its own decision). Condition ids are first-occurrence labels as everywhere; the
  *normalized* text of each operand is ``<operand> != null`` so the hash differs from ``||``;
* ``&&=``, ``||=`` and ``??=`` (logical assignment): ``x ||= y`` is the two-condition decision
  ``x || y`` that also assigns; always ``value_select``.

Not decisions: comparisons, ``instanceof``, ``in`` and ``typeof x === "s"`` (one leaf each), a
lone ``!x``, ``a?.b`` alone, and the bitwise ``a & b`` / ``a | b`` (TypeScript rejects them on
booleans). ``&`` / ``|`` in *types* (intersection and union types) are never visited. ``switch`` is
not a decision. ``switch (true)`` whose case guards contain ``&&`` / ``||`` / ``??`` is one
decision marked unanalyzable by design (a list of guards evaluated in order).

Value semantics. ``a && b`` and ``a || b`` return an operand. When the expression is not a branch
test (``if`` / ``while`` / ternary test) and its last operand is clearly a value (string, number,
template, array, object, ``null``, ``undefined``, regex, function, ``new``, JSX element), the
decision is ``value_select=True`` (``x = a || []``, ``return a || "d"``): short-circuit control
flow, listed, and not subject to the assigned-boolean data-flow rule. Otherwise it is read as a
boolean decision. This is the Python analyzer's ``value_select`` rule.

Type-only syntax is transparent at the edge of a condition: parentheses, ``x as T``,
``x satisfies T``, ``<T>x`` and the non-null assertion ``x!`` are peeled. tree-sitter-typescript
0.23.2 attaches a trailing ``!`` to the *whole* binary expression (``a && b!`` is read as
``(a && b)!``); peeling makes that harmless, and the ``!`` token of a non-null assertion is
dropped from the normalized text so the hash does not depend on it.

Assigned booleans use the Rust / Python single-binding rule: ``const ok = a && b;`` followed by
``if (ok)`` is merged into the consuming decision when ``ok`` is bound exactly once in the
function, read exactly once, read in a later statement of the same block, not inside a nested
function, and no name in the expression is re-bound in between. ``let`` / ``var`` bindings that
are reassigned count as extra bindings. Otherwise the decision is kept and marked unanalyzable.
A closure (arrow function or function expression with no name) is its own data-flow scope.

Ids: ``<path>::<function>::<ordinal>``. Functions are ``name``, methods ``Class.name`` (getters
``Class.get:name``, setters ``Class.set:name``, private ``Class.private:name``), arrow functions
and function expressions assigned to a ``const`` / ``let`` / ``var`` / property / field use that
name, object literal members ``obj.name``, members of an unnamed object ``<anonymous>.name``,
namespaces ``ns.name``, nested named functions ``outer.inner``. A decision in an anonymous callback
belongs to the enclosing named function (``<module>`` at top level) and uses the ``closure<k>``
counter, exactly like Rust closures. Outside any function: ``<module>``. ``describe`` / ``it`` /
``test`` context is recorded as a semantic note; nothing is special-cased by path.

Parse policy: any ERROR or MISSING node makes the file a ``ParseFailure``. One exception, TSX
only: a bare ``&`` in JSX text or a JSX attribute string, which the grammar cannot read, is blanked
in a scratch copy before the tree is judged (`_parse_tsx`); text and spans stay the original's.
"""

from __future__ import annotations

import importlib
import re
from bisect import bisect_right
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
    OperandTest,
    Or,
    Span,
    condition_label,
    expression_hash,
    make_decision_id,
    normalize,
)
from riskrated.decisions.literals import ts_const
from riskrated.decisions.reads import TypeScriptReader, tree_reads
from riskrated.decisions.solver import DEFAULT_CONDITION_CAP, EvalModel
from riskrated.decisions.ts_operands import OPAQUE, has_effect, in_segment, operand_test
from riskrated.errors import GrammarMissingError

LANGUAGE = "typescript"
SEMANTICS = EvalModel.SHORT_CIRCUIT
ANALYZER_ID = "typescript-ts-v1"
GRAMMAR_PACKAGE = "tree-sitter-typescript"
INSTALL_HINT = "pip install 'riskrated[typescript]'  (or: uv sync --extra typescript)"
EXTENSIONS = (".ts", ".mts", ".cts", ".tsx")
DECLARATION_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")

_MAX_DEPTH = 250  # nesting of one expression tree; deeper is a per-file failure, not a traceback

_VALUE_NOTE = (
    "value semantics: JavaScript && and || return one of their operands, not a boolean. This "
    "decision selects a value; a condition counts as true when its operand is truthy (not false, "
    '0, -0, 0n, "", null, undefined or NaN). A literal last operand ([] {} "d" a JSX element) '
    "is always truthy, so its F value cannot occur"
)
_NULLISH_NOTE = (
    'nullish: ?? tests null and undefined, not falsiness (0, "" and false are non-nullish). A '
    "condition here is true when its operand is neither null nor undefined. It is never merged "
    "into && / || truth tables; its normalized text is `<operand> != null`. The decision selects "
    "a value"
)
_ASSIGN_OP_NOTE = (
    "logical assignment: `x ||= y` evaluates and assigns y only when x is falsy (`&&=`: truthy, "
    "`??=`: nullish) and otherwise leaves x unchanged. Modelled as the two-condition decision "
    "`x || y` (`&&`, `??`); the left operand is also the assignment target and a setter, if any, "
    "is not modelled"
)
_SWITCH_REASON = (
    "switch (true) with boolean case guards: each `case` guard is evaluated in order until one is "
    "truthy, so this is a decision list rather than one expression; not modelled (unanalyzable "
    "by design)"
)
_SWITCH_NOTE = (
    "switch (true) is the idiom for an if / else-if chain; the guards are listed as one opaque "
    "condition so a change to any guard changes the hash"
)

_COMMENTS = frozenset({"comment"})
_SKIP = frozenset(
    {
        "comment",
        "type_annotation",
        "type_alias_declaration",
        "interface_declaration",
        "type_parameters",
        "type_arguments",
        "ambient_declaration",
        "import_statement",
        "import_alias",
    }
)
_TRANSPARENT = frozenset(
    {
        "parenthesized_expression",
        "non_null_expression",
        "as_expression",
        "satisfies_expression",
        "type_assertion",
    }
)
_ATOMIC = frozenset({"string", "template_string", "regex", "jsx_text"})
_FUNCTIONS = frozenset(
    {
        "function_declaration",
        "generator_function_declaration",
        "function_expression",
        "generator_function",
        "arrow_function",
        "method_definition",
    }
)
_CLASSES = frozenset({"class_declaration", "abstract_class_declaration", "class"})
_LOGICAL_ASSIGN = frozenset({"&&=", "||=", "??="})
_VALUE_LITERALS = frozenset(
    {
        "string",
        "template_string",
        "number",
        "regex",
        "array",
        "object",
        "null",
        "undefined",
        "arrow_function",
        "function_expression",
        "function",
        "class",
        "new_expression",
        "jsx_element",
        "jsx_self_closing_element",
        "jsx_fragment",
    }
)
_JSX_TYPES = frozenset({"jsx_element", "jsx_self_closing_element", "jsx_fragment"})
_BRANCH_FORMS = frozenset({"if", "while", "ternary", "return"})
_NO_VALUE_FORMS = frozenset({"if", "while", "ternary"})
_STMT_CONTAINERS = frozenset(
    {"statement_block", "program", "switch_case", "switch_default", "class_static_block"}
)
_TEST_ROOTS = {"it": "test", "test": "test", "describe": "suite", "suite": "suite"}
_TEST_MODIFIERS = frozenset(
    {"only", "skip", "todo", "each", "concurrent", "sequential", "fails", "runIf", "skipIf", "for"}
)
_NONNULL_UNSAFE_PARENTS = frozenset(
    {
        "member_expression",
        "subscript_expression",
        "call_expression",
        "binary_expression",
        "unary_expression",
        "update_expression",
    }
)
_PATTERNS = frozenset({"object_pattern", "array_pattern", "rest_pattern", "pair_pattern"})


class ParseFailure(Exception):
    """The source could not be parsed. Callers must fail closed for in-scope files."""


# --------------------------------------------------------------------------------------------
# grammar loading
# --------------------------------------------------------------------------------------------

_PARSERS: dict[str, Any] = {}


def grammar_version() -> str | None:
    """The installed tree-sitter-typescript version, or None when the extra is not installed."""
    from importlib import metadata

    try:
        return metadata.version(GRAMMAR_PACKAGE)
    except metadata.PackageNotFoundError:
        return None


def is_declaration_file(path: str) -> bool:
    return path.replace("\\", "/").lower().endswith(DECLARATION_SUFFIXES)


def skip_note(path: str) -> str | None:
    """Why a file in this language's extensions is not analyzed, or None when it is."""
    if is_declaration_file(path):
        return (
            f"{path}: TypeScript declaration file (.d.ts) skipped: it has no executable code, "
            "so it has no decisions"
        )
    return None


def _grammar_name(path: str) -> str:
    return "tsx" if path.replace("\\", "/").lower().endswith(".tsx") else "typescript"


def _parser(grammar: str) -> Any:
    cached = _PARSERS.get(grammar)
    if cached is not None:
        return cached
    try:
        ts = importlib.import_module("tree_sitter")
        mod = importlib.import_module("tree_sitter_typescript")
        lang = mod.language_tsx() if grammar == "tsx" else mod.language_typescript()
        parser = ts.Parser(ts.Language(lang))
    except ImportError as exc:
        raise GrammarMissingError(
            "cannot read TypeScript files: the optional grammar packages (tree-sitter, "
            f"tree-sitter-typescript) are not installed. Install them with: {INSTALL_HINT}. "
            "TypeScript files are never skipped silently; to scan without them, drop typescript "
            "from --languages or [scan] languages"
        ) from exc
    _PARSERS[grammar] = parser
    return parser


# --------------------------------------------------------------------------------------------
# raw trees
# --------------------------------------------------------------------------------------------


_READER = TypeScriptReader()


@dataclass(slots=True)
class _L:
    text: str
    norm: str
    ident: str | None  # the name when the leaf is a bare identifier (a possible variable read)
    off: int  # byte offset of the leaf
    value: bool = False  # a literal value (string, array, JSX element, ...)
    const: bool | None = None  # the condition's value when the operand is a true literal
    reads: tuple[str, ...] | None = None  # variables the leaf reads (None: unreadable)
    unread: str = ""  # why `reads` is None
    test: OperandTest | None = None  # what the leaf tests, for value-coupling (None: opaque)
    effect: bool = False  # the leaf calls, assigns, awaits or yields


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
    value_select: bool = False
    nullish: bool = False
    assign_op: bool = False
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class FunctionInfo:
    """A function-like item as the analyzer names it. ``qualified`` is the decision-id function
    part (``Class.method``), ``name`` the bare name (for a test block, the callee text such as
    ``it`` or ``it.each``, which is what the vvtags scanner reports), lines are 1-based. ``kind``
    is ``function``, ``closure`` (an anonymous callback, ``qualified`` is ``<anonymous>``),
    ``test`` (an ``it`` / ``test`` call) or ``suite`` (a ``describe`` call)."""

    qualified: str
    name: str
    start_line: int
    end_line: int
    is_test: bool
    kind: str = "function"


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


_MAX_REPAIRS = 4


def _leaf_errors(root: Any) -> list[Any]:
    """The innermost ERROR nodes: those with no ERROR node below them."""
    found: list[Any] = []
    stack = [root]
    while stack:
        node = stack.pop()
        if not (node.has_error or node.is_missing):
            continue
        inner = [c for c in node.children if c.has_error or c.is_missing]
        if node.type == "ERROR" and not any(c.type == "ERROR" or c.has_error for c in inner):
            found.append(node)
        stack.extend(inner)
    return found


def _parse_tsx(parser: Any, src: bytes) -> Any:
    """Parse TSX, working around one grammar gap: tree-sitter-typescript 0.23.2 cannot read a
    bare ``&`` in JSX text or in a JSX attribute string (``<h1>Terms & Conditions</h1>``,
    ``key="&x=1"``), and one such character fails the whole file. While the tree has errors, a
    single ``&`` (not ``&&`` or ``&=``) on the lines of an innermost error node is blanked to ``_``
    in a scratch copy and the copy is parsed again. Offsets do not move, so the nodes of the
    returned tree are read against the original bytes. If the errors are not gone after a few
    rounds the first tree is returned and the file fails as before."""
    first = tree = parser.parse(src)
    scratch = bytearray(src)
    for _ in range(_MAX_REPAIRS):
        root = tree.root_node
        if not (root.has_error or root.is_missing):
            return tree
        changed = False
        for node in _leaf_errors(root):
            lo = src.rfind(b"\n", 0, node.start_byte) + 1
            hi = src.find(b"\n", node.end_byte)
            for i in range(lo, len(src) if hi < 0 else hi):
                if (
                    scratch[i] == 0x26
                    and src[i - 1 : i] != b"&"
                    and src[i + 1 : i + 2] not in (b"&", b"=")
                ):
                    scratch[i] = 0x5F
                    changed = True
        if not changed:
            break
        tree = parser.parse(bytes(scratch))
    return tree if not (tree.root_node.has_error or tree.root_node.is_missing) else first


class _Extractor:
    def __init__(self, source: str, path: str, condition_cap: int) -> None:
        self.path = path
        self.cap = condition_cap
        if source.startswith("﻿"):
            source = source[1:]
        self.src = source.encode("utf-8")
        grammar = _grammar_name(path)
        parser = _parser(grammar)
        tree = _parse_tsx(parser, self.src) if grammar == "tsx" else parser.parse(self.src)
        root = tree.root_node
        if root.has_error or root.is_missing:
            bad = _first_error(root)
            line, col = bad.start_point
            what = "missing token" if bad.is_missing else "syntax error"
            raise ParseFailure(
                f"{path}: {what} near line {line + 1}, column {col + 1} "
                f"(tree-sitter-typescript {grammar_version()}, {grammar} grammar); "
                "the file was not analyzed"
            )
        self.tree = tree  # keep the tree alive: nodes refer into it
        self.root = root
        self.parents, self.fields = _index(root)
        self._reject_nonnull_misparse()
        self.line_starts = [0]
        for m in re.finditer(b"\n", self.src):
            self.line_starts.append(m.end())
        self.all_raws: list[_Raw] = []
        self.fn_info: list[FunctionInfo] = []
        self.stack: list[str] = []
        self.closure_depth = 0
        self.test_ctx: list[tuple[str, str]] = []  # (callee, label) of enclosing describe/it/test
        self._idents: dict[int, dict[str, list[Any]]] = {}

    def _reject_nonnull_misparse(self) -> None:
        """tree-sitter-typescript 0.23.2 wraps a postfix ``!`` around the whole unparenthesized
        logical expression: ``a && b!.length > 0`` is read as ``(a && b)!.length > 0``. When that
        wrapper is itself an operand (member, call, subscript, binary or unary), the decision
        structure is wrong, not merely the hash, so the file fails closed. A wrapper that is
        consumed whole (a return value, an argument, a condition) has the same structure as the
        intended reading and is handled by peeling."""
        stack = [self.root]
        while stack:
            node = stack.pop()
            if node.type == "non_null_expression":
                kids = self._named(node)
                up = self._parent(node)
                if (
                    kids
                    and kids[0].type == "binary_expression"
                    and self._operator(kids[0]) in ("&&", "||", "??")
                    and up is not None
                    and up.type in _NONNULL_UNSAFE_PARENTS
                ):
                    line, col = node.start_point
                    raise ParseFailure(
                        f"{self.path}: line {line + 1}, column {col + 1}: a postfix `!` follows "
                        "an unparenthesized &&, || or ?? expression, which tree-sitter-typescript "
                        f"{grammar_version()} reads with the wrong structure; the file was not "
                        "analyzed. Parenthesize the operand that carries the `!`, for example "
                        "`a && (b!.length > 0)`"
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
        """Strip parentheses and type-only wrappers (``as``, ``satisfies``, ``<T>x``, ``x!``)."""
        while node.type in _TRANSPARENT:
            kids = self._named(node)
            if not kids:
                break
            node = kids[-1] if node.type == "type_assertion" else kids[0]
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
                if cur.type == "!":
                    up = self.parents.get(cur.id)
                    if up is not None and up.type == "non_null_expression":
                        continue  # a type-only assertion: no runtime effect, not in the hash
                out.append(self._text(cur))
                continue
            stack.extend(reversed(cur.children))
        return " ".join(out)

    def _is_value_literal(self, node: Any) -> bool:
        t = node.type
        if t in _VALUE_LITERALS:
            return True
        return bool(t == "identifier" and self._text(node) == "undefined")

    def _leaf(self, node: Any, *, norm_suffix: str = "") -> _L:
        ident = self._text(node) if node.type == "identifier" else None
        reads, unread = tree_reads(_READER, node)
        # a `!= null` / logical-assignment leaf tests something other than its text says
        test = None if norm_suffix else operand_test(node, self._peel, self._text)
        return _L(
            _collapse(self._text(node)),
            self._norm(node) + norm_suffix,
            ident,
            node.start_byte,
            self._is_value_literal(node),
            ts_const(node, nullish=norm_suffix == " != null"),
            reads,
            unread,
            test,
            has_effect(node),
        )

    # ---------------------------------------------------------------- operator classification

    @staticmethod
    def _operator(node: Any) -> str | None:
        op = node.child_by_field_name("operator")
        return None if op is None else str(op.type)

    def _bang_operand(self, node: Any) -> Any:
        """The operand of a boolean-not ``!x`` unary expression, else None."""
        if node.type != "unary_expression" or self._operator(node) != "!":
            return None
        return node.child_by_field_name("argument")

    def _logic(self, node: Any) -> bool:
        """``&&`` / ``||`` expression, or ``!`` over one (the "logic" family)."""
        n = self._peel(node)
        if n.type == "binary_expression":
            return self._operator(n) in ("&&", "||")
        operand = self._bang_operand(n)
        return operand is not None and self._logic(operand)

    def _compound(self, node: Any) -> bool:
        n = self._peel(node)
        if n.type == "binary_expression":
            return self._operator(n) in ("&&", "||", "??")
        if n.type == "augmented_assignment_expression":
            return self._operator(n) in _LOGICAL_ASSIGN
        operand = self._bang_operand(n)
        return operand is not None and self._logic(operand)

    def _has_logic(self, node: Any) -> bool:
        """Any ``&&`` / ``||`` / ``??`` / logical assignment below ``node``, not inside a nested
        function."""
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.type in _FUNCTIONS:
                continue
            if cur.type == "binary_expression" and self._operator(cur) in ("&&", "||", "??"):
                return True
            if cur.type == "augmented_assignment_expression" and (
                self._operator(cur) in _LOGICAL_ASSIGN
            ):
                return True
            stack.extend(cur.children)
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
            if t in _SKIP:
                continue
            if t in _FUNCTIONS:
                self._function(node, scope)
            elif t in _CLASSES:
                self._class(node, scope)
            elif t == "object":
                self._object(node, scope)
            elif t == "pair":
                self._pair(node, scope)
            elif t in ("internal_module", "module"):
                self._namespace(node, scope)
            elif t == "call_expression":
                self._call(node, scope)
            elif t == "switch_statement":
                self._switch(node, scope)
            elif self._compound(node):
                self._root(node, scope)
            else:
                stack.extend(reversed(node.children))

    def _walk_children(self, node: Any, scope: _Scope, skip: set[int] | None = None) -> None:
        for child in node.children:
            if skip is None or child.id not in skip:
                self._walk(child, scope)

    def _qualified(self, name: str) -> str:
        return ".".join([*self.stack, name])

    # ---- names

    def _prop_name(self, node: Any) -> str | None:
        t = node.type
        if t == "private_property_identifier":
            return "private:" + self._text(node).lstrip("#")
        if t in ("property_identifier", "identifier", "number", "type_identifier"):
            return _safe(self._text(node))
        if t == "string":
            return _safe(self._text(node)[1:-1]) or None
        if t == "computed_property_name":
            return _safe(self._text(node))
        return None

    def _dotted(self, node: Any) -> str | None:
        """``a.b.c`` / ``this.x`` as text, else None."""
        t = node.type
        if t in ("identifier", "this", "property_identifier"):
            return str(self._text(node))
        if t == "member_expression":
            obj = node.child_by_field_name("object")
            prop = node.child_by_field_name("property")
            if obj is None or prop is None or node.child_by_field_name("optional_chain"):
                return None
            left = self._dotted(obj)
            return f"{left}.{self._text(prop)}" if left else None
        return None

    def _context_name(self, node: Any) -> str | None:
        """The name a function, class or object literal takes from where it is written."""
        cur = node
        while True:
            up = self._parent(cur)
            if up is None:
                return None
            if up.type in _TRANSPARENT:
                cur = up
                continue
            fld = self._field(cur)
            if up.type == "variable_declarator" and fld == "value":
                name = up.child_by_field_name("name")
                if name is not None and name.type == "identifier":
                    return _safe(self._text(name))
                return None
            if up.type == "assignment_expression" and fld == "right":
                left = up.child_by_field_name("left")
                dotted = self._dotted(left) if left is not None else None
                return _safe(dotted) if dotted else None
            if up.type == "pair" and fld == "value":
                key = up.child_by_field_name("key")
                return self._prop_name(key) if key is not None else None
            if up.type == "public_field_definition" and fld == "value":
                name = up.child_by_field_name("name")
                return self._prop_name(name) if name is not None else None
            if up.type == "export_statement" and fld == "value":
                return "default"
            return None

    def _method_name(self, node: Any) -> str | None:
        name = node.child_by_field_name("name")
        base = self._prop_name(name) if name is not None else None
        if base is None:
            return None
        for child in node.children:
            if child.type in ("get", "set"):
                return f"{child.type}:{base}"
            if child.id == name.id:
                break
        return base

    # ---- functions

    def _function(self, node: Any, scope: _Scope) -> None:
        body = node.child_by_field_name("body")
        t = node.type
        if body is None:
            return
        if t == "method_definition":
            name = self._method_name(node)
        elif t in ("function_declaration", "generator_function_declaration"):
            n = node.child_by_field_name("name")
            name = _safe(self._text(n)) if n is not None else self._context_name(node) or "default"
        else:
            own = node.child_by_field_name("name")
            name = self._context_name(node)
            if name is None and own is not None:
                name = _safe(self._text(own))
        # decorators of a method run when the class is defined: walk them in the outer scope
        for child in node.children:
            if child.type == "decorator":
                self._walk(child, scope)
        skip_fields = {"name", "return_type", "type_parameters"}
        parts = [
            c
            for c in node.children
            if self._field(c) not in skip_fields and c.type != "decorator" and c.is_named
        ]
        if name is None:
            self._closure(node, scope, parts)
            return
        inner = _Scope(self._qualified(name), node, "function")
        saved, self.closure_depth = self.closure_depth, 0
        self.fn_info.append(
            FunctionInfo(
                inner.name,
                name,
                node.start_point[0] + 1,
                node.end_point[0] + 1,
                bool(self.test_ctx),
            )
        )
        self.stack.append(name)
        for part in parts:
            self._walk(part, inner)
        self.stack.pop()
        self.closure_depth = saved
        self._close(inner)

    def _closure(self, node: Any, scope: _Scope, parts: list[Any]) -> None:
        """An anonymous function: its decisions belong to the enclosing named function (counter
        ``closure<k>``) but it is its own data-flow scope."""
        inner = _Scope(scope.name, node, "function")
        self.fn_info.append(
            FunctionInfo(
                "<anonymous>",
                "<anonymous>",
                node.start_point[0] + 1,
                node.end_point[0] + 1,
                False,
                "closure",
            )
        )
        self.closure_depth += 1
        for part in parts:
            self._walk(part, inner)
        self.closure_depth -= 1
        self._close(inner)

    def _class(self, node: Any, scope: _Scope) -> None:
        name_node = node.child_by_field_name("name")
        name = (
            _safe(self._text(name_node))
            if name_node is not None
            else self._context_name(node) or "<anonymous>"
        )
        body = node.child_by_field_name("body")
        for child in node.children:  # decorators and `extends <expr>` run in the outer scope
            if child.id != (body.id if body is not None else -1) and child.id != (
                name_node.id if name_node is not None else -1
            ):
                self._walk(child, scope)
        if body is None:
            return
        self.stack.append(name)
        for member in body.children:
            mt = member.type
            if mt == "public_field_definition":
                self._field_definition(member, scope)
            elif mt == "class_static_block":
                inner = _Scope(self._qualified("<static>"), member, "function")
                self._walk_children(member, inner)
                self._close(inner)
            else:
                self._walk(member, scope)
        self.stack.pop()

    def _field_definition(self, node: Any, scope: _Scope) -> None:
        name_node = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        for child in node.children:
            if child.type == "decorator":
                self._walk(child, scope)
        if value is None:
            return
        name = (self._prop_name(name_node) if name_node is not None else None) or "<field>"
        if self._peel(value).type in ("arrow_function", "function_expression"):
            self._walk(value, scope)  # named after the field by _context_name
            return
        inner = _Scope(self._qualified(name), node, "member")
        self._walk(value, inner)
        self._close(inner)

    def _object(self, node: Any, scope: _Scope) -> None:
        name = self._context_name(node) or "<anonymous>"
        self.stack.append(name)
        self._walk_children(node, scope)
        self.stack.pop()

    def _pair(self, node: Any, scope: _Scope) -> None:
        key = node.child_by_field_name("key")
        if key is not None and key.type == "computed_property_name":
            self._walk(key, scope)
        value = node.child_by_field_name("value")
        if value is not None:
            self._walk(value, scope)

    def _namespace(self, node: Any, scope: _Scope) -> None:
        name_node = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        if body is None:
            return
        parts = _safe(self._text(name_node)).split(".") if name_node is not None else ["?"]
        self.stack.extend(p.strip("\"'") for p in parts)
        self._walk(body, scope)
        del self.stack[len(self.stack) - len(parts) :]

    # ---- test context (describe / it / test)

    def _callee(self, call: Any) -> tuple[str, str] | None:
        """``(callee text, kind)`` when the call is a describe / it / test style call."""
        fn = call.child_by_field_name("function")
        if fn is None:
            return None
        cur = fn
        while cur.type == "call_expression":  # it.each(table)("name", fn)
            inner = cur.child_by_field_name("function")
            if inner is None:
                return None
            cur = inner
        dotted = self._dotted(cur)
        if dotted is None:
            return None
        parts = dotted.split(".")
        if parts[0] not in _TEST_ROOTS or any(p not in _TEST_MODIFIERS for p in parts[1:]):
            return None
        return dotted, _TEST_ROOTS[parts[0]]

    def _label(self, call: Any) -> str:
        args = call.child_by_field_name("arguments")
        for arg in self._named(args) if args is not None else []:
            if arg.type == "string":
                return self._text(arg)[1:-1]
            if arg.type == "template_string":
                return self._text(arg)[1:-1]
            break
        return ""

    def _call(self, node: Any, scope: _Scope) -> None:
        found = self._callee(node)
        if found is None:
            self._walk_children(node, scope)
            return
        callee, kind = found
        label = self._label(node)
        self.fn_info.append(
            FunctionInfo(
                f"{callee}({label})",
                callee,
                node.start_point[0] + 1,
                node.end_point[0] + 1,
                kind == "test",
                kind,
            )
        )
        self.test_ctx.append((callee, label))
        try:
            self._walk_children(node, scope)
        finally:
            self.test_ctx.pop()

    def _context_notes(self) -> tuple[str, ...]:
        if not self.test_ctx:
            return ()
        chain = " > ".join(f'{c}("{label}")' if label else f"{c}()" for c, label in self.test_ctx)
        return (f"inside test code: {chain} (test code is not special-cased)",)

    # ---- switch (true)

    def _switch(self, node: Any, scope: _Scope) -> None:
        value = node.child_by_field_name("value")
        body = node.child_by_field_name("body")
        if value is not None and body is not None and self._peel(value).type == "true":
            guards = [
                g
                for c in body.named_children
                if c.type == "switch_case"
                and (g := c.child_by_field_name("value")) is not None
                and self._has_logic(g)
            ]
            if guards:
                self._opaque_switch(node, value, body, scope)
                for case in body.named_children:
                    guard = case.child_by_field_name("value")
                    for part in case.named_children:
                        if guard is None or part.id != guard.id:
                            self._walk(part, scope)
                return
        self._walk_children(node, scope)

    def _opaque_switch(self, node: Any, value: Any, body: Any, scope: _Scope) -> None:
        guard_nodes = [
            c.child_by_field_name("value") for c in body.named_children if c.type == "switch_case"
        ]
        texts = [self._text(g) for g in guard_nodes if g is not None]
        norms = [self._norm(g) for g in guard_nodes if g is not None]
        leaf = _L(
            _collapse("switch (true) " + " ; ".join(texts)),
            "switch ( true ) | " + " | ".join(norms),
            None,
            node.start_byte,
        )
        head = Span(*self._lc(node.start_byte), *self._lc(value.end_byte))
        raw = _Raw(
            node=node,
            span=head,
            scope=scope.name,
            form="switch",
            tree=leaf,
            consequence="runs the first case whose guard is truthy, else default",
            unanalyzable=_SWITCH_REASON,
            kind="closure" if self.closure_depth else "",
            notes=(_SWITCH_NOTE, *self._context_notes()),
        )
        scope.raws.append(raw)
        self.all_raws.append(raw)

    # ---------------------------------------------------------------- tree building

    def _build(self, node: Any, wl: list[Any], nullish: bool, depth: int = 0) -> _T:
        """Expression tree of one family. Operands of the other family are opaque leaves."""
        self._guard(depth)
        n = self._peel(node)
        if n.type == "binary_expression":
            op = self._operator(n)
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if not nullish and op in ("&&", "||"):
                pair = [
                    self._build(left, wl, False, depth + 1),
                    self._build(right, wl, False, depth + 1),
                ]
                return _A(pair) if op == "&&" else _O(pair)
            if nullish and op == "??":
                return _O(
                    [
                        self._build(left, wl, True, depth + 1),
                        self._build(right, wl, True, depth + 1),
                    ]
                )
        if not nullish:
            operand = self._bang_operand(n)
            if operand is not None:
                return _N(self._build(operand, wl, False, depth + 1))
        wl.append(n)
        return self._leaf(n, norm_suffix=" != null" if nullish else "")

    def _build_assign_op(self, n: Any, wl: list[Any], op: str) -> _T:
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        lp, rp = self._peel(left), self._peel(right)
        wl.extend([lp, rp])
        # `x ??= y` reads `x` as the nullish test, like the left operand of `??`; the operator stays
        # in the text of `&&=` and `||=` conditions, whose text a lock may already carry.
        lhs = self._leaf(lp, norm_suffix="" if op == "??=" else f" {op}")
        rhs = self._leaf(rp, norm_suffix=" != null" if op == "??=" else "")
        return _A([lhs, rhs]) if op == "&&=" else _O([lhs, rhs])

    # ---------------------------------------------------------------- roots

    def _form(self, node: Any, parent: Any, fld: str | None) -> str:
        if parent is None:
            return "other"
        pt = parent.type
        if pt == "if_statement":
            return "if" if fld == "condition" else "other"
        if pt in ("while_statement", "do_statement", "for_statement"):
            return "while" if fld == "condition" else "other"
        if pt == "ternary_expression":
            return "ternary" if fld == "condition" else "other"
        if pt == "return_statement":
            return "return"
        if pt == "arrow_function":
            return "return" if fld == "body" else "other"
        if pt == "variable_declarator":
            return "assign" if fld == "value" else "other"
        if pt in ("assignment_expression", "augmented_assignment_expression"):
            return "assign" if fld == "right" else "other"
        if pt == "public_field_definition":
            return "assign" if fld == "value" else "other"
        if pt == "template_substitution":
            return "template"
        if pt == "jsx_expression":
            up = self._parent(parent)
            return "jsx-attribute" if up is not None and up.type == "jsx_attribute" else "jsx-child"
        if pt == "arguments":
            return "argument"
        if pt == "expression_statement":
            return "expression-statement"
        return "other"

    def _describe(self, node: Any) -> str:
        if node is None:
            return "nothing"
        t = node.type
        if t in ("statement_block", "expression_statement"):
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
        if t == "call_expression":
            fn = node.child_by_field_name("function")
            return f"call {_collapse(self._text(fn))}" if fn is not None else "call"
        if t in ("assignment_expression", "augmented_assignment_expression", "lexical_declaration"):
            return "assign"
        return str(t).removesuffix("_expression").removesuffix("_statement")

    def _consequence(self, form: str, parent: Any) -> str:
        pt = parent.type if parent is not None else ""
        if form == "if" and pt == "if_statement":
            return f"then: {self._describe(parent.child_by_field_name('consequence'))}"
        if form == "ternary":
            return "selects one of two expressions"
        if form == "while":
            what = {"do_statement": "do-while", "for_statement": "for"}.get(pt, "while")
            return f"{what} loop body: {self._describe(parent.child_by_field_name('body'))}"
        if form == "return":
            return "returned to caller"
        if form == "assign":
            target = None
            if pt == "variable_declarator":
                target = parent.child_by_field_name("name")
            elif pt in ("assignment_expression", "augmented_assignment_expression"):
                target = parent.child_by_field_name("left")
            elif pt == "public_field_definition":
                target = parent.child_by_field_name("name")
            text = f"assigned to {_collapse(self._text(target))}" if target is not None else ""
            return text or "assigned"
        if form == "argument" and pt == "arguments":
            call = self._parent(parent)
            fn = call.child_by_field_name("function") if call is not None else None
            return f"passed to {_collapse(self._text(fn))}" if fn is not None else "passed"
        if form == "template":
            return "interpolated into a template literal"
        if form == "jsx-attribute":
            return "JSX attribute value"
        if form == "jsx-child":
            return "rendered as a JSX child (the last operand renders when the earlier ones pass)"
        if form == "expression-statement":
            return "evaluated for side effects (short-circuit control flow)"
        return "used as a value"

    def _context(self, node: Any) -> tuple[Any, str | None]:
        """The real parent of ``node`` (skipping parentheses and type-only wrappers) and the
        field name that links to it."""
        cur = node
        while True:
            up = self._parent(cur)
            if up is not None and up.type in _TRANSPARENT:
                cur = up
                continue
            return up, self._field(cur)

    def _root(self, node: Any, scope: _Scope) -> None:
        inner = self._peel(node)
        parent, fld = self._context(inner)
        form = self._form(inner, parent, fld)
        wl: list[Any] = []
        nullish = False
        assign_op = False
        if inner.type == "augmented_assignment_expression":
            op = self._operator(inner) or ""
            tree = self._build_assign_op(inner, wl, op)
            nullish, assign_op, form = op == "??=", True, "assign"
            parent_for_conseq = inner
        else:
            nullish = inner.type == "binary_expression" and self._operator(inner) == "??"
            tree = self._build(inner, wl, nullish)
            parent_for_conseq = parent
        value_select = nullish or assign_op or self._value_select(tree, form)
        if assign_op:
            target = inner.child_by_field_name("left")
            consequence = f"assigned to {_collapse(self._text(target))} when the test passes"
        else:
            consequence = self._consequence(form, parent_for_conseq)
        raw = _Raw(
            node=inner,
            span=self._span(inner),
            scope=scope.name,
            form=form,
            tree=tree,
            consequence=consequence,
            kind="closure" if self.closure_depth else "",
            value_select=value_select,
            nullish=nullish,
            assign_op=assign_op,
            notes=self._context_notes(),
        )
        self._register(raw, scope, parent, fld)
        for child in wl:
            self._walk(child, scope)

    def _value_select(self, tree: _T, form: str) -> bool:
        if form in _NO_VALUE_FORMS or isinstance(tree, _N):
            return False
        return _leaves(tree)[-1].value

    def _register(self, raw: _Raw, scope: _Scope, parent: Any, fld: str | None) -> None:
        scope.raws.append(raw)
        self.all_raws.append(raw)
        if raw.form != "assign" or raw.value_select:
            return
        pt = parent.type if parent is not None else ""
        if pt == "public_field_definition":
            raw.unanalyzable = (
                "assigned to a class field; its consumers are outside this expression's data flow"
            )
            return
        if pt in ("assignment_expression", "augmented_assignment_expression"):
            raw.unanalyzable = (
                "assigned by `=` to an existing variable or property; data flow is not followed"
            )
            return
        target = parent.child_by_field_name("name") if parent is not None else None
        if target is None or target.type != "identifier":
            raw.unanalyzable = (
                "bound by a destructuring pattern; its consumers are outside this expression's "
                "data flow"
            )
            return
        var = self._text(target)
        if scope.kind != "function":
            raw.unanalyzable = (
                f"assigned to `{var}` outside any function; consumers may be in other scopes"
            )
            return
        raw.assign_var = var
        raw.assign_stmt = self._parent(parent)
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
            if node.type in (
                "identifier",
                "shorthand_property_identifier",
                "shorthand_property_identifier_pattern",
            ):
                found.setdefault(self._text(node), []).append(node)
            stack.extend(node.children)
        self._idents[fn.id] = found
        return found

    def _is_binding(self, ident: Any) -> bool:
        parents, fields = self.parents, self.fields
        cur = ident
        while True:
            parent = parents.get(cur.id)
            if parent is None:
                return False
            fld = fields.get(cur.id)
            pt = parent.type
            if pt == "variable_declarator":
                return fld == "name"
            if pt in ("required_parameter", "optional_parameter"):
                return fld == "pattern"
            if pt == "arrow_function":
                return fld == "parameter"
            if pt in (
                "function_declaration",
                "generator_function_declaration",
                "function_expression",
                "generator_function",
                "class_declaration",
                "abstract_class_declaration",
                "class",
            ):
                return fld == "name"
            if pt == "catch_clause":
                return fld == "parameter"
            if pt in ("assignment_expression", "augmented_assignment_expression"):
                return fld == "left"
            if pt == "update_expression":
                return True
            if pt == "for_in_statement":
                return fld == "left"
            if pt in ("import_specifier", "import_clause", "namespace_import"):
                return True
            if pt in ("assignment_pattern", "object_assignment_pattern"):
                if fld == "right":
                    return False
                cur = parent
                continue
            if pt in _PATTERNS:
                cur = parent
                continue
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
                return f"`{var}` is read inside a nested function or closure"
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
            if other is raw or other.dropped or other.value_select:
                continue
            for leaf in _leaves(other.tree):
                if leaf.ident == var and leaf.off == load.start_byte:
                    other.tree = self._substitute(other.tree, leaf, raw.tree)
                    other.merged_from.append(raw.span)
                    other.merged_from.extend(raw.merged_from)
                    other.guards.extend(guards)
                    raw.dropped = True
                    return None
        # Case A: the read is the whole consumer (branch test, loop test, return value)
        slot: Any = load
        parity = 0
        while True:
            up = parents.get(slot.id)
            if up is None:
                break
            if up.type in _TRANSPARENT:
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

    @staticmethod
    def _value_tests(
        raw: _Raw, ids: dict[str, str], first_leaf: dict[str, _L]
    ) -> dict[str, OperandTest]:
        """What each condition tests, for value-coupling. A condition that calls, assigns, awaits
        or yields starts a new stretch of the decision: operands read after it are not the ones
        read before. A decision assembled from several assigned booleans (`merged_from`) reads
        operands at different times, so it keeps no operand tests at all."""
        tests: dict[str, OperandTest] = {}
        stretch = 0
        for n in ids:
            leaf = first_leaf[n]
            if leaf.effect:
                stretch += 1
            if leaf.effect or leaf.test is None or raw.merged_from:
                tests[n] = OPAQUE
            else:
                tests[n] = in_segment(leaf.test, stretch)
        return tests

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
        tests = self._value_tests(raw, ids, first_leaf)
        leaves = {
            n: replace(facts_of(first_leaf[n], first_text[n], counts[n]), test=tests[n])
            for n in ids
        }
        built = fold_build(expr, ids, leaves, value_select=raw.value_select)
        expr, conditions = built.expression, built.conditions
        texts = {c.id: c.normalized for c in conditions}
        reason = raw.unanalyzable
        if reason is None and built.constant is not None:
            reason = constant_reason(built, leaves)
        if reason is None and len(conditions) > self.cap:
            reason = f"{len(conditions)} conditions exceed the configured cap of {self.cap}"
        notes: list[str] = []
        if raw.value_select:
            notes.append(_VALUE_NOTE if not raw.nullish else _NULLISH_NOTE)
        if raw.assign_op:
            notes.append(_ASSIGN_OP_NOTE)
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
            value_select=raw.value_select,
            merged_from=tuple(raw.merged_from),
            semantic_notes=tuple(notes),
            folded=built.folded,
        )


def extract(
    source: str, path: str, *, condition_cap: int = DEFAULT_CONDITION_CAP
) -> list[Decision]:
    """Analyzer plugin entry point: ``extract(source, path) -> list[Decision]``.

    Declaration files (``.d.ts``) return an empty list (see `skip_note`). Raises `ParseFailure`
    for source that cannot be parsed *or analyzed* (any ERROR or MISSING node; expression nesting
    beyond the guard; interpreter recursion exhausted) and `GrammarMissingError` when the
    ``typescript`` extra is not installed."""
    if is_declaration_file(path):
        return []
    try:
        return _Extractor(source, path, condition_cap).run()
    except RecursionError as exc:
        raise ParseFailure(
            f"{path}: nesting too deep to analyze (RecursionError); the file was not scanned"
        ) from exc


def functions(source: str, path: str) -> list[FunctionInfo]:
    """Every function-like item with a body, every anonymous callback and every describe / it /
    test call, named the way decision ids and the vvtags scanner name them. Same errors as
    `extract`."""
    if is_declaration_file(path):
        return []
    try:
        ex = _Extractor(source, path, DEFAULT_CONDITION_CAP)
        ex.run()
        return sorted(ex.fn_info, key=lambda f: (f.start_line, f.qualified))
    except RecursionError as exc:
        raise ParseFailure(
            f"{path}: nesting too deep to analyze (RecursionError); the file was not scanned"
        ) from exc
