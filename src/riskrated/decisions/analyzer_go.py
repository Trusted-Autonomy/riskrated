"""Go decision analyzer on tree-sitter-go.

Needs the optional ``go`` extra (``tree-sitter`` and ``tree-sitter-go``). Without it, any Go file in
an enabled scan raises ``GrammarMissingError`` (exit 2): a missing grammar never turns into a
skipped file.

What it reports as a *decision*: every boolean expression with at least one of

* ``&&`` / ``||`` (short circuit), wherever it appears: ``if`` / ``else if`` conditions, the
  condition of ``for cond {}`` and ``for init; cond; post {}``, ``switch`` case guards, ``return``
  values, assignments and ``var`` initializers, call arguments, send values, func literal bodies;
* ``!`` over a compound (``!`` is a ``Not`` node, also around a plain operand inside a decision);
* the guard list of a case of an expression-less switch (or ``switch true``): ``case a, b:`` is
  ``a || b`` and is one decision whose operands are the listed guards. A single guard is a
  decision only when it is itself compound.

Go has no truthiness (every operand of ``&&`` / ``||`` / ``!`` is a ``bool``), no ternary and no
boolean ``&`` / ``|`` (they are integer operators), so none of those is read as logic. Comparisons
(``==``, ``<``, ``errors.Is(...)``) are leaves; a lone ``if x {`` or ``ok := x`` is not a decision.
``select`` and a type switch are not decisions. A tagged ``switch x { case a && b: }`` compares
``x`` with ``a && b``; the compound is reported with form ``other``.

Assigned booleans use the conservative single-assignment rule of the Rust analyzer: ``ok := a &&
b`` followed by ``if ok`` is merged into the consuming decision when ``ok`` is bound exactly once
in the function (parameters, named results, ``=``, ``:=`` re-declarations, ``range`` and ``&ok``
all count as a bind), read exactly once, read after the assignment in the same statement list (or
in the same ``if``, for ``if ok := a && b; ok``), not inside a func literal or a loop that follows
the assignment, no name of the expression is re-bound in between, and the function has no
``goto``. Otherwise the decision is kept and marked unanalyzable. A change made through a pointer,
a slice element or a method call is invisible.

Marked unanalyzable (never skipped): a decision assigned by ``=``, to a ``const`` or a package
level ``var``, bound by a multi-value assignment, assigned inside a func literal, or whose
assigned variable escapes the single-read rule.

Ids: ``<path>::<function>::<ordinal>``. Functions are ``name`` (func) and ``Type.name`` (method;
the receiver's pointer and type arguments are dropped, so ``(r *Box[K]) Get`` is ``Box.Get``).
Func literal decisions belong to the enclosing function and use the ``closure<k>`` counter.
Decisions outside any function (package level ``var`` and ``const``) are in ``<module>``.

Files are analyzed as written. Nothing is skipped by path: a ``_test.go`` file, a file under
``vendor/`` and a file with a build constraint (``//go:build``, ``// +build`` or a ``_linux`` /
``_amd64`` style file name) are all read, and carry a semantic note saying so.

Parse policy: any ERROR or MISSING node makes the file a ``ParseFailure``.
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
from riskrated.decisions.reads import GoReader, tree_reads
from riskrated.decisions.solver import DEFAULT_CONDITION_CAP, EvalModel
from riskrated.errors import GrammarMissingError

LANGUAGE = "go"
SEMANTICS = EvalModel.SHORT_CIRCUIT
ANALYZER_ID = "go-ts-v1"
GRAMMAR_PACKAGE = "tree-sitter-go"
INSTALL_HINT = "pip install 'riskrated[go]'  (or: uv sync --extra go)"

_MAX_DEPTH = 250  # nesting of one expression tree; deeper is a per-file failure, not a traceback

_TEST_NOTE = "inside a _test.go file (compiled only for `go test`; not special-cased)"
_VENDOR_NOTE = "inside a vendor/ directory (copied dependency code; not special-cased)"
_CASE_LIST_NOTE = (
    "`case a, b:` of an expression-less switch is an implicit `||` of the listed guards, "
    "evaluated left to right"
)

_COMMENTS = frozenset({"comment"})
_ATOMIC = frozenset({"interpreted_string_literal", "raw_string_literal", "rune_literal"})
_BRANCH_FORMS = frozenset({"if", "match-guard", "return"})
_GOOS = (
    "aix|android|darwin|dragonfly|freebsd|hurd|illumos|ios|js|linux|nacl|netbsd|openbsd|plan9|"
    "solaris|wasip1|windows|zos"
)
_GOARCH = (
    "386|amd64|amd64p32|arm|armbe|arm64|arm64be|loong64|mips|mipsle|mips64|mips64le|mips64p32|"
    "mips64p32le|ppc|ppc64|ppc64le|riscv|riscv64|s390|s390x|sparc|sparc64|wasm"
)
_FILENAME_CONSTRAINT = re.compile(rf"(?:^|_)(?:({_GOOS})(?:_({_GOARCH}))?|({_GOARCH}))$")
_GO_BUILD = re.compile(r"//\s*go:build\s+(.+?)\s*$")
_PLUS_BUILD = re.compile(r"//\s*\+build\s+(.+?)\s*$")


class ParseFailure(Exception):
    """The source could not be parsed. Callers must fail closed for in-scope files."""


# --------------------------------------------------------------------------------------------
# grammar loading
# --------------------------------------------------------------------------------------------

_PARSER: Any = None


def grammar_version() -> str | None:
    """The installed tree-sitter-go version, or None when the extra is not installed."""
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
            go = importlib.import_module("tree_sitter_go")
            _PARSER = ts.Parser(ts.Language(go.language()))
        except ImportError as exc:
            raise GrammarMissingError(
                "cannot read Go files: the optional grammar packages (tree-sitter, "
                f"tree-sitter-go) are not installed. Install them with: {INSTALL_HINT}. "
                "Go files are never skipped silently; to scan Python only, drop go from "
                "--languages or [scan] languages"
            ) from exc
    return _PARSER


# --------------------------------------------------------------------------------------------
# raw trees
# --------------------------------------------------------------------------------------------


_READER = GoReader()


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
    node: Any  # the peeled root node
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


def file_notes(path: str, comments: list[str]) -> tuple[str, ...]:
    """Semantic notes that hold for every decision of a file, from its path and the comments
    before its package clause."""
    notes: list[str] = []
    norm = path.replace("\\", "/")
    parts = norm.split("/")
    name = parts[-1]
    stem = name[:-3] if name.endswith(".go") else name
    if stem.endswith("_test"):
        notes.append(_TEST_NOTE)
        stem = stem[: -len("_test")]
    if "vendor" in parts[:-1]:
        notes.append(_VENDOR_NOTE)
    if _FILENAME_CONSTRAINT.search(stem) and "_" in stem:
        notes.append(
            f"file name `{name}` is a GOOS / GOARCH build constraint: the file is compiled only "
            "for that platform; it is read as written"
        )
    for text in comments:
        for rx in (_GO_BUILD, _PLUS_BUILD):
            found = rx.match(text.strip())
            if found:
                notes.append(
                    f"build constraint `{found.group(1)}`: the file is compiled only when it is "
                    "satisfied; it is read as written"
                )
    return tuple(notes)


class _Extractor:
    def __init__(self, source: str, path: str, condition_cap: int) -> None:
        self.path = path
        self.cap = condition_cap
        if source.startswith("﻿"):
            source = source[1:]
        data = source.encode("utf-8")
        tree = _parser().parse(data)
        root = tree.root_node
        if root.has_error or root.is_missing:
            bad = _first_error(root)
            line, col = bad.start_point
            what = "missing token" if bad.is_missing else "syntax error"
            raise ParseFailure(
                f"{path}: {what} near line {line + 1}, column {col + 1} "
                f"(tree-sitter-go {grammar_version()}); the file was not analyzed"
            )
        self.tree = tree  # keep the tree alive: nodes refer into it
        self.root = root
        self.src = data
        self.parents, self.fields = _index(root)
        self.line_starts = [0]
        for m in re.finditer(b"\n", data):
            self.line_starts.append(m.end())
        self.all_raws: list[_Raw] = []
        self.closure_depth = 0
        self._idents: dict[int, dict[str, list[Any]]] = {}
        self._goto: dict[int, bool] = {}
        head: list[str] = []
        for child in root.children:
            if child.type == "package_clause":
                break
            if child.type == "comment":
                head.append(self._text(child))
        self.notes = file_notes(path, head)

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
        return node.child_by_field_name("operand")

    def _compound(self, node: Any) -> bool:
        n = self._peel(node)
        if n.type == "binary_expression":
            return self._operator(n) in ("&&", "||")
        operand = self._bang_operand(n)
        return operand is not None and self._compound(operand)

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
            if t in ("function_declaration", "method_declaration"):
                self._function(node, scope)
            elif t == "func_literal":
                self._closure(node, scope)
            elif t == "expression_case" and self._case_list(node, scope):
                continue
            elif self._compound(node):
                self._root(node, scope)
            else:
                stack.extend(reversed(node.children))

    def _function(self, node: Any, scope: _Scope) -> None:
        name_node = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        if name_node is None or body is None:
            return
        name = self._text(name_node)
        if node.type == "method_declaration":
            name = f"{self._receiver(node)}.{name}"
        inner = _Scope(name, node, "function")
        saved = self.closure_depth
        self.closure_depth = 0
        self._walk(body, inner)
        self.closure_depth = saved
        self._close(inner)

    def _closure(self, node: Any, scope: _Scope) -> None:
        body = node.child_by_field_name("body")
        if body is None:
            return
        self.closure_depth += 1
        self._walk(body, scope)
        self.closure_depth -= 1

    def _receiver(self, node: Any) -> str:
        recv = node.child_by_field_name("receiver")
        decl = next((c for c in self._named(recv) if c.type == "parameter_declaration"), None)
        typ = decl.child_by_field_name("type") if decl is not None else None
        while typ is not None and typ.type in ("pointer_type", "parenthesized_type"):
            inner = self._named(typ)
            typ = inner[0] if inner else None
        if typ is not None and typ.type == "generic_type":
            typ = typ.child_by_field_name("type")
        return _collapse(self._text(typ)) if typ is not None else "?"

    # ---------------------------------------------------------------- tree building

    def _build(self, node: Any, wl: list[Any], depth: int = 0) -> _T:
        self._guard(depth)
        n = self._peel(node)
        if n.type == "binary_expression":
            op = self._operator(n)
            if op in ("&&", "||"):
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                pair = [self._build(left, wl, depth + 1), self._build(right, wl, depth + 1)]
                return _A(pair) if op == "&&" else _O(pair)
        operand = self._bang_operand(n)
        if operand is not None:
            return _N(self._build(operand, wl, depth + 1))
        wl.append(n)
        return self._leaf(n)

    # ---------------------------------------------------------------- roots

    def _owner(self, node: Any) -> tuple[Any, str | None]:
        """The syntactic owner of an expression and the field it fills; an expression list is
        looked through (``return a, b``; ``x, y := a, b``)."""
        parent = self._parent(node)
        if parent is not None and parent.type == "expression_list":
            return self._parent(parent), self._field(parent)
        return parent, self._field(node)

    def _tagless(self, switch: Any) -> bool:
        tag = switch.child_by_field_name("value")
        return tag is None or tag.type == "true"

    def _form(self, node: Any) -> str:
        owner, fld = self._owner(node)
        if owner is None:
            return "other"
        ot = owner.type
        if ot == "if_statement":
            return "if" if fld == "condition" else "other"
        if ot == "for_statement":
            kids = [c for c in self._named(owner) if c.type not in ("for_clause", "range_clause")]
            return "while" if node == kids[0] and fld is None else "other"
        if ot == "for_clause":
            return "while" if fld == "condition" else "other"
        if ot == "return_statement":
            return "return"
        if ot == "expression_case":
            sw = self._parent(owner)
            if fld == "value" and sw is not None and self._tagless(sw):
                return "match-guard"
            return "other"
        if ot in ("short_var_declaration", "assignment_statement"):
            return "assign" if fld == "right" else "other"
        if ot in ("var_spec", "const_spec"):
            return "assign" if fld == "value" else "other"
        if ot == "argument_list":
            return "argument"
        if ot == "expression_statement":
            return "expression-statement"
        return "other"

    def _describe(self, node: Any) -> str:
        if node is None:
            return "nothing"
        t = node.type
        if t in ("block", "statement_list"):
            items = self._named(node)
            return self._describe(items[0]) if items else "nothing"
        if t == "expression_statement":
            items = self._named(node)
            return self._describe(items[0]) if items else "nothing"
        if t == "call_expression":
            fn = node.child_by_field_name("function")
            text = _collapse(self._text(fn)) if fn is not None else ""
            return "panic" if text == "panic" else (f"call {text}" if text else "call")
        if t in ("short_var_declaration", "assignment_statement", "var_declaration"):
            return "assign"
        return str(t).removesuffix("_statement")

    def _case_body(self, case: Any) -> Any:
        value = case.child_by_field_name("value")
        rest = [c for c in self._named(case) if c != value]
        return rest[0] if rest else None

    def _consequence(self, form: str, node: Any) -> str:
        owner, _ = self._owner(node)
        ot = owner.type if owner is not None else ""
        if form == "if" and ot == "if_statement":
            return f"then: {self._describe(owner.child_by_field_name('consequence'))}"
        if form == "while" and ot in ("for_statement", "for_clause"):
            loop = owner if ot == "for_statement" else self._parent(owner)
            return f"loop body: {self._describe(loop.child_by_field_name('body'))}"
        if form == "match-guard" and ot == "expression_case":
            return f"case body: {self._describe(self._case_body(owner))}"
        if form == "return":
            return "returned to caller"
        if form == "assign":
            if ot == "short_var_declaration" or ot == "assignment_statement":
                target = owner.child_by_field_name("left")
            elif ot in ("var_spec", "const_spec"):
                target = owner.child_by_field_name("name")
            else:
                target = None
            return f"assigned to {_collapse(self._text(target))}" if target is not None else (
                "assigned"
            )
        if form == "argument" and ot == "argument_list":
            call = self._parent(owner)
            fn = call.child_by_field_name("function") if call is not None else None
            return f"passed to {_collapse(self._text(fn))}" if fn is not None else "passed"
        if form == "expression-statement":
            return "evaluated for side effects (short-circuit control flow)"
        return "used as a value"

    def _root(self, node: Any, scope: _Scope) -> None:
        inner = self._peel(node)
        form = self._form(node)
        wl: list[Any] = []
        tree = self._build(inner, wl)
        raw = _Raw(
            node=inner,
            span=self._span(inner),
            scope=scope.name,
            form=form,
            tree=tree,
            consequence=self._consequence(form, node),
            kind="closure" if self.closure_depth else "",
            notes=self.notes,
        )
        self._register(raw, scope, node)
        for child in wl:
            self._walk(child, scope)

    def _case_list(self, case: Any, scope: _Scope) -> bool:
        """``case a, b:`` of an expression-less switch: one implicit-OR decision. False (nothing
        done) when the case is not that shape, so the generic walk handles it."""
        sw = self._parent(case)
        value = case.child_by_field_name("value")
        if sw is None or value is None or not self._tagless(sw):
            return False
        items = self._named(value)
        if len(items) < 2:
            return False
        wl: list[Any] = []
        tree = _O([self._build(item, wl) for item in items])
        raw = _Raw(
            node=value,
            span=Span(*self._lc(items[0].start_byte), *self._lc(items[-1].end_byte)),
            scope=scope.name,
            form="match-guard",
            tree=tree,
            consequence=f"case body: {self._describe(self._case_body(case))}",
            kind="closure" if self.closure_depth else "",
            notes=(*self.notes, _CASE_LIST_NOTE),
        )
        scope.raws.append(raw)
        self.all_raws.append(raw)
        for child in wl:
            self._walk(child, scope)
        for child in case.children:
            if child != value:
                self._walk(child, scope)
        return True

    def _register(self, raw: _Raw, scope: _Scope, node: Any) -> None:
        scope.raws.append(raw)
        self.all_raws.append(raw)
        if raw.form != "assign":
            return
        owner, _ = self._owner(node)
        ot = owner.type if owner is not None else ""
        if ot == "const_spec":
            raw.unanalyzable = (
                "assigned to a constant; it is folded by the compiler and its consumers are "
                "outside this expression's data flow"
            )
            return
        if ot == "assignment_statement":
            raw.unanalyzable = (
                "assigned by `=` or a compound assignment to an existing place; data flow is not "
                "followed"
            )
            return
        if self.closure_depth:
            raw.unanalyzable = "assigned inside a func literal; data flow is not followed"
            return
        if scope.kind != "function":
            raw.unanalyzable = (
                "assigned at package level; consumers may be in other functions or files"
            )
            return
        if ot == "short_var_declaration":
            names = self._named(owner.child_by_field_name("left"))
            values = self._named(owner.child_by_field_name("right"))
            stmt = owner
        else:  # var_spec
            names = list(owner.children_by_field_name("name"))
            values = self._named(owner.child_by_field_name("value"))
            stmt = owner
            while self._parent(stmt) is not None and self._parent(stmt).type in (
                "var_spec_list",
                "var_declaration",
            ):
                stmt = self._parent(stmt)
        if len(names) != 1 or len(values) != 1 or names[0].type != "identifier":
            raw.unanalyzable = (
                "bound by a multi-value assignment; its consumers are outside this expression's "
                "data flow"
            )
            return
        raw.assign_var = self._text(names[0])
        raw.assign_stmt = stmt
        scope.pending.append(raw)

    # ---------------------------------------------------------------- assigned booleans

    def _fn_idents(self, fn: Any) -> dict[str, list[Any]]:
        cached = self._idents.get(fn.id)
        if cached is not None:
            return cached
        found: dict[str, list[Any]] = {}
        goto = False
        stack = [fn]
        while stack:
            node = stack.pop()
            if node.type == "identifier":
                found.setdefault(self._text(node), []).append(node)
            elif node.type == "goto_statement":
                goto = True
            stack.extend(node.children)
        self._idents[fn.id] = found
        self._goto[fn.id] = goto
        return found

    def _is_binding(self, ident: Any) -> bool:
        parent = self._parent(ident)
        if parent is None:
            return False
        pt = parent.type
        fld = self._field(ident)
        if pt == "expression_list":
            owner = self._parent(parent)
            ofld = self._field(parent)
            if owner is None:
                return False
            if owner.type in (
                "short_var_declaration",
                "assignment_statement",
                "range_clause",
                "receive_statement",
            ):
                return ofld == "left"
            return owner.type == "type_switch_statement" and ofld == "alias"
        if pt in ("var_spec", "const_spec", "parameter_declaration",
                  "variadic_parameter_declaration", "type_parameter_declaration"):
            return fld == "name"
        if pt in ("inc_statement", "dec_statement"):
            return True
        return pt == "unary_expression" and self._operator(parent) == "&"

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
        if self._goto[fn.id]:
            return "the function uses goto; the order of evaluation is not followed"
        loads = [n for n in self._fn_idents(fn).get(var, []) if not self._is_binding(n)]
        if not loads:
            return f"`{var}` is never read in this function (may be unused or read elsewhere)"
        if len(loads) > 1:
            return f"`{var}` is read {len(loads)} times; only a single read is followed"
        load = loads[0]

        parents = self.parents
        cur: Any = parents.get(load.id)
        while cur is not None and cur != fn:
            if cur.type == "func_literal":
                return f"`{var}` is read inside a func literal"
            cur = parents.get(cur.id)

        container = self._parent(stmt)
        if container is None:
            return f"cannot locate the assignment of `{var}` in its block"
        if container.type == "if_statement" and self._field(stmt) == "initializer":
            use_ok = container.start_byte <= load.start_byte < container.end_byte and (
                load.start_byte >= stmt.end_byte
            )
            stop = container
        elif container.type in ("statement_list", "expression_case", "default_case",
                                "communication_case", "type_case"):
            index = self._index_in(container, stmt)
            use_ok = False
            stop = container
            walker: Any = load
            while walker is not None:
                up = parents.get(walker.id)
                if up is not None and up == container:
                    use_index = self._index_in(container, walker)
                    use_ok = index is not None and use_index is not None and use_index > index
                    break
                walker = up
        else:
            return f"`{var}` is assigned in an init statement of a loop or switch; not followed"
        if not use_ok:
            return f"the read of `{var}` is not in a block that follows its assignment"
        cur = parents.get(load.id)
        while cur is not None and cur != stop:
            if cur.type == "for_statement":
                return f"`{var}` is read in a loop that follows its assignment"
            cur = parents.get(cur.id)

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
                    raw.dropped = True
                    return None
        # Case A: the read is the whole consumer (branch test or return value)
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
        form = self._form(slot)
        if form in _BRANCH_FORMS:
            if parity % 2 == 1:
                raw.tree = _N(raw.tree)
            raw.form = form
            raw.consequence = self._consequence(form, slot) + f" (via `{var}`)"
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
            semantic_notes=(*raw.notes, *built.notes),
            folded=built.folded,
        )


def extract(
    source: str, path: str, *, condition_cap: int = DEFAULT_CONDITION_CAP
) -> list[Decision]:
    """Analyzer plugin entry point: ``extract(source, path) -> list[Decision]``.

    Raises `ParseFailure` for source that cannot be parsed *or analyzed* (any ERROR or MISSING
    node; expression nesting beyond the guard; interpreter recursion exhausted) and
    `GrammarMissingError` when the ``go`` extra is not installed."""
    try:
        return _Extractor(source, path, condition_cap).run()
    except RecursionError as exc:
        raise ParseFailure(
            f"{path}: nesting too deep to analyze (RecursionError); the file was not scanned"
        ) from exc
