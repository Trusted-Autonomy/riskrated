"""Python decision analyzer on the stdlib `ast` (plan 02, task T3).

What it reports as a *decision*: every boolean expression with at least one binary boolean operator
(``and`` / ``or``) or a chained comparison (``a < b < c``, an implicit AND), wherever it appears:

* ``if`` / ``elif`` / ``while`` tests, ternary tests, ``assert`` tests, comprehension filters
  (several ``if`` clauses on one generator are an implicit AND), ``match`` guards;
* non-branching uses: ``return a and b``, ``ok = a and b``, call arguments, expression statements
  (``a and f()`` is control flow), lambda bodies, and so on (``form`` says which).

``not`` is part of the tree: ``not (a and b)`` is a decision; ``not x`` on its own is part of one
condition. A single ``if x:`` with no binary operator is not a decision.

Assigned booleans (plan 4, definitions): ``ok = a and b`` followed by ``if ok`` is followed through
the data flow *within the function* when the rule below holds, and the assigned expression is merged
into the consuming decision. Otherwise the decision is kept and marked ``unanalyzable`` with the
reason. The rule is deliberately conservative: the variable is bound exactly once in the function,
read exactly once, read after (and in a block dominated by) the assignment, the read is a whole
branch test / return value or a leaf of another decision (possibly under ``not``), and none of the
names used in the expression is re-bound between the assignment and the read. Mutation through
calls or attribute writes is invisible to this check (stated in docs/how-it-scans.md).

SQL predicates (plan 02 T3b), read only when the module imports ``sqlalchemy`` or ``sqlmodel``:
``or_(...)``, ``and_(...)``, ``not_(...)`` (also ``sa.or_`` and friends), ``~`` over a compound,
``&`` / ``|`` when an operand is boolean-valued (a comparison, ``is_``/``in_``/``like``/... call or
another SQL predicate; ``str | None`` is not), and multi-argument ``.where(a, b)`` /
``.filter(a, b)`` / ``.having(a, b)`` (implicit AND). Chained ``.where(a).where(b)`` is one
decision.
Their ids use a separate ``sql<k>`` counter so enabling them renumbers no existing decision. SQL is
three-valued: such decisions carry a semantic note and are modelled two-valued with NULL as
"not true" (see ``_SQL_NOTE``). ``any([a, b])`` / ``all([a, b])`` over a literal sequence of two
or more elements are decisions too (id counter ``seq<k>``); generator arguments are not.

Without a SQL import, ``&`` / ``|`` are decisions only when *both* operands are boolean-valued by
syntax alone (a comparison, ``and``/``or``, ``not``, ``True``/``False`` or a nested ``&``/``|`` of
those);
``flags & MASK`` and ``set(a) & set(b)`` are not. Their ids use the ``bit<k>`` counter and carry
``_BIT_NOTE`` (both operands are always evaluated; elementwise array use is not modelled).

Every ``not`` is a ``Not`` node, also around a plain operand: ``(a and b) or (not a and c)`` has
three conditions with ``A`` seen through a negation, and `Condition.normalized` is the operand text
(``a``), never ``not a`` (review item 5; analyzer id ``python-ast-v3``).

``value_select`` decisions are default-value idioms (``x = a or []``, ``return b or "x"``): they are
short-circuit control flow and are listed, but they are values rather than booleans and are not
subject to the assigned-boolean data-flow rule.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from dataclasses import dataclass, field

from riskrated.decisions.coupling import classify
from riskrated.decisions.fold import LeafFacts, constant_reason
from riskrated.decisions.fold import build as fold_build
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
from riskrated.decisions.literals import python_const
from riskrated.decisions.reads import python_reads
from riskrated.decisions.solver import DEFAULT_CONDITION_CAP, EvalModel

LANGUAGE = "python"
SEMANTICS = EvalModel.SHORT_CIRCUIT
ANALYZER_ID = "python-ast-v3"

_SQL_ROOTS = frozenset({"sqlalchemy", "sqlmodel"})
_SQL_BOOL_FUNCS = frozenset({"or_", "and_", "not_"})
_SQL_WHERE_METHODS = frozenset({"where", "filter", "having"})
_SQL_PREDICATE_METHODS = frozenset(
    {
        "is_",
        "isnot",
        "is_not",
        "is_distinct_from",
        "is_not_distinct_from",
        "isnot_distinct_from",
        "in_",
        "not_in",
        "notin_",
        "like",
        "not_like",
        "notlike",
        "ilike",
        "not_ilike",
        "notilike",
        "startswith",
        "endswith",
        "contains",
        "between",
        "not_between",
        "match",
        "regexp_match",
        "has",
        "any",
        "exists",
    }
)

_SQL_NOTE = (
    "SQL predicate: conditions are modelled two-valued (T/F). SQL is three-valued and a WHERE "
    "keeps only rows that evaluate to true, so a NULL operand makes its condition 'not true' "
    "(treated as F here). U means the condition cannot change the outcome (its value may be "
    "true, false or NULL). The vectors do not demand NULL-operand rows; add one where a "
    "compared column is nullable"
)
_SQL_NEG_NOTE = (
    "NULL under negation: this predicate negates a sub-predicate (not_, ~ or not). In SQL, "
    "NOT NULL is NULL, not true, so an F vector for a negated condition is only valid with "
    "non-NULL operands; masking MC/DC over the two-valued abstraction may differ from the "
    "database's behaviour when an operand is NULL. Treat the vectors as a guide and add "
    "NULL-operand tests by hand"
)
_SEQ_NOTE = (
    "any()/all() over a list display: every element is evaluated before the call; U means the "
    "element cannot change the outcome, not that it was skipped"
)
_BIT_NOTE = (
    "bitwise & / | between boolean-valued operands: both operands are always evaluated (no short "
    "circuit), and U means the operand cannot change the outcome, not that it was skipped. If the "
    "operands are arrays (numpy, pandas) the operator is elementwise and one vector does not "
    "describe it"
)


class ParseFailure(Exception):
    """The source could not be parsed. Callers must fail closed for in-scope files."""


# --------------------------------------------------------------------------------------------
# Raw (pre-finalization) trees: leaves keep their AST node so assigned booleans can be merged
# --------------------------------------------------------------------------------------------


@dataclass(slots=True)
class _L:
    node: ast.expr
    text: str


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
    root: ast.AST
    span: Span
    scope: str
    form: str
    tree: _T
    consequence: str
    value_select: bool = False
    unanalyzable: str | None = None
    merged_from: list[Span] = field(default_factory=list)
    guards: list[tuple[str, Pos]] = field(default_factory=list)
    assign_var: str | None = None
    assign_stmt: ast.stmt | None = None
    dropped: bool = False
    kind: str = ""  # "" (v1 forms) | "sql" | "seq": selects the id counter
    sql: bool = False
    seq: bool = False
    bit: bool = False


@dataclass(slots=True)
class _Scope:
    name: str
    node: ast.AST | None
    kind: str  # module | class | function
    raws: list[_Raw] = field(default_factory=list)
    pending: list[_Raw] = field(default_factory=list)


def _has_not(expr: Expr) -> bool:
    if isinstance(expr, Not):
        return True
    if isinstance(expr, Cond):
        return False
    return any(_has_not(child) for child in expr.children)


def _collapse(text: str) -> str:
    return " ".join(text.split())


def _leaves(tree: _T) -> Iterator[_L]:
    if isinstance(tree, _L):
        yield tree
    elif isinstance(tree, _N):
        yield from _leaves(tree.child)
    else:
        for child in tree.children:
            yield from _leaves(child)


def _pos(node: ast.AST) -> Pos:
    return (getattr(node, "lineno", 0), getattr(node, "col_offset", 0))


def _end_pos(node: ast.AST) -> Pos:
    return (getattr(node, "end_lineno", 0) or 0, getattr(node, "end_col_offset", 0) or 0)


def _span(node: ast.AST) -> Span:
    return Span(*_pos(node), *_end_pos(node))


_LITERAL_VALUE_TYPES = (
    ast.JoinedStr,
    ast.List,
    ast.Dict,
    ast.Set,
    ast.Tuple,
    ast.ListComp,
    ast.DictComp,
    ast.SetComp,
    ast.GeneratorExp,
    ast.Lambda,
)


def _describe_stmt(stmt: ast.stmt | None) -> str:
    if stmt is None:
        return "nothing"
    if isinstance(stmt, ast.Raise):
        exc = stmt.exc
        if exc is None:
            return "re-raise"
        target = exc.func if isinstance(exc, ast.Call) else exc
        return f"raise {ast.unparse(target)}"
    if isinstance(stmt, ast.Return):
        return "return"
    if isinstance(stmt, ast.Continue):
        return "continue"
    if isinstance(stmt, ast.Break):
        return "break"
    if isinstance(stmt, ast.Pass):
        return "pass"
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        return f"call {ast.unparse(stmt.value.func)}"
    if isinstance(stmt, ast.Assign | ast.AnnAssign | ast.AugAssign):
        return "assign"
    return type(stmt).__name__.lower()


def _bindings(root: ast.AST, name: str) -> list[ast.AST]:
    """Every place `name` is (re)bound inside `root`, including nested scopes (conservative)."""
    found: list[ast.AST] = []
    for n in ast.walk(root):
        if (
            isinstance(n, ast.Name)
            and n.id == name
            and isinstance(n.ctx, ast.Store | ast.Del)
            or isinstance(n, ast.arg)
            and n.arg == name
            or isinstance(n, ast.ExceptHandler)
            and n.name == name
            or isinstance(n, ast.alias)
            and (n.asname or n.name.split(".")[0]) == name
            or isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
            and n.name == name
            or isinstance(n, ast.MatchAs | ast.MatchStar)
            and n.name == name
            or isinstance(n, ast.MatchMapping)
            and n.rest == name
            or isinstance(n, ast.Global | ast.Nonlocal)
            and name in n.names
        ):
            found.append(n)
    return found


class _Extractor:
    def __init__(self, source: str, path: str, condition_cap: int) -> None:
        self.source = source
        self.path = path
        self.cap = condition_cap
        try:
            self.module = ast.parse(source)
        except SyntaxError as exc:
            raise ParseFailure(f"{path}: {exc.msg} (line {exc.lineno})") from exc
        except (ValueError, RecursionError, MemoryError) as exc:
            raise ParseFailure(f"{path}: cannot parse ({type(exc).__name__}: {exc})") from exc
        self.parents: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(self.module):
            for child in ast.iter_child_nodes(parent):
                self.parents[child] = parent
        self.all_raws: list[_Raw] = []
        self.sql_enabled = False
        self.sa_funcs: dict[str, str] = {}
        self.sa_mods: set[str] = set()
        self._collect_sql_imports()
        self.seq_names = {n for n in ("any", "all") if not _bindings(self.module, n)}
        self.used_sql = False
        self.used_seq = False
        self.used_bit = False
        self.dynamic: str | None = None

    # ---------------------------------------------------------------- traversal

    def run(self) -> list[Decision]:
        scope = _Scope("<module>", self.module, "module")
        for stmt in self.module.body:
            self._walk(stmt, scope)
        self._close(scope)
        return self._finalize()

    def _walk(self, node: ast.AST, scope: _Scope) -> None:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            for deco in node.decorator_list:
                self._walk(deco, scope)
            self._walk(node.args, scope)
            if node.returns is not None:
                self._walk(node.returns, scope)
            inner = _Scope(self._qual(scope, node.name), node, "function")
            for stmt in node.body:
                self._walk(stmt, inner)
            self._close(inner)
            return
        if isinstance(node, ast.ClassDef):
            for expr in [*node.decorator_list, *node.bases]:
                self._walk(expr, scope)
            for kw in node.keywords:
                self._walk(kw.value, scope)
            inner = _Scope(self._qual(scope, node.name), node, "class")
            for stmt in node.body:
                self._walk(stmt, inner)
            self._close(inner)
            return
        if isinstance(node, ast.Lambda):
            self._walk(node.args, scope)
            inner = _Scope(self._qual(scope, "<lambda>"), node, "function")
            self._walk(node.body, inner)
            self._close(inner)
            return
        if isinstance(node, ast.comprehension):
            self._walk(node.target, scope)
            self._walk(node.iter, scope)
            if len(node.ifs) >= 2:
                self._root_list(node, scope)
            else:
                for cond in node.ifs:
                    self._walk(cond, scope)
            return
        if isinstance(node, ast.expr) and self._compound(node):
            self._root(node, scope)
            return
        for child in ast.iter_child_nodes(node):
            self._walk(child, scope)

    @staticmethod
    def _qual(scope: _Scope, name: str) -> str:
        return name if scope.name == "<module>" else f"{scope.name}.{name}"

    # ---------------------------------------------------------------- SQL / sequence forms

    def _collect_sql_imports(self) -> None:
        for node in ast.walk(self.module):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root in _SQL_ROOTS:
                        self.sql_enabled = True
                        self.sa_mods.add(alias.asname or root)
            elif (
                isinstance(node, ast.ImportFrom)
                and node.level == 0
                and node.module is not None
                and node.module.split(".")[0] in _SQL_ROOTS
            ):
                self.sql_enabled = True
                for alias in node.names:
                    local = alias.asname or alias.name
                    if alias.name in _SQL_BOOL_FUNCS:
                        self.sa_funcs[local] = alias.name
                    elif alias.name in {"sql", "expression"}:
                        self.sa_mods.add(local)

    def _sql_func(self, call: ast.Call) -> str | None:
        """``or_`` / ``and_`` / ``not_`` when the call resolves to the SQLAlchemy function."""
        func = call.func
        if isinstance(func, ast.Name):
            return self.sa_funcs.get(func.id)
        if isinstance(func, ast.Attribute) and func.attr in _SQL_BOOL_FUNCS:
            root: ast.expr = func.value
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in self.sa_mods:
                return func.attr
        return None

    def _where_like(self, node: ast.AST) -> bool:
        return (
            self.sql_enabled
            and isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in _SQL_WHERE_METHODS
        )

    def _where_outermost(self, call: ast.Call) -> bool:
        """True unless a later ``.where``-like call on the same method chain exists."""
        cur: ast.AST = call
        while True:
            attr = self.parents.get(cur)
            if not (isinstance(attr, ast.Attribute) and attr.value is cur):
                return True
            up = self.parents.get(attr)
            if not (isinstance(up, ast.Call) and up.func is attr):
                return True
            if self._where_like(up):
                return False
            cur = up

    @staticmethod
    def _chain(call: ast.Call) -> tuple[list[ast.Call], ast.expr]:
        """Method-call links of ``base.m1(..).m2(..)``, outermost first, and the base."""
        links: list[ast.Call] = []
        cur: ast.expr = call
        while isinstance(cur, ast.Call) and isinstance(cur.func, ast.Attribute):
            links.append(cur)
            cur = cur.func.value
        return links, cur

    def _where_args(self, call: ast.Call) -> list[ast.expr]:
        links, _base = self._chain(call)
        return [a for link in reversed(links) if self._where_like(link) for a in link.args]

    def _where_compound(self, call: ast.Call) -> bool:
        if not self._where_outermost(call):
            return False
        args = self._where_args(call)
        if len(args) >= 2:
            return True
        return len(args) == 1 and (isinstance(args[0], ast.Starred) or self._compound(args[0]))

    def _seq_compound(self, call: ast.Call) -> bool:
        if not (
            isinstance(call.func, ast.Name)
            and call.func.id in self.seq_names
            and len(call.args) == 1
            and not call.keywords
        ):
            return False
        arg = call.args[0]
        return isinstance(arg, ast.List | ast.Tuple | ast.Set) and (
            len(arg.elts) >= 2 or any(isinstance(e, ast.Starred) for e in arg.elts)
        )

    def _boollike(self, node: ast.expr) -> bool:
        """Syntactically boolean-valued: lets `a & b` / `a | b` be read as logic, not bit maths."""
        if isinstance(node, ast.Compare | ast.BoolOp):
            return True
        if isinstance(node, ast.UnaryOp):
            return isinstance(node.op, ast.Not) or (
                isinstance(node.op, ast.Invert) and self._boollike(node.operand)
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitAnd | ast.BitOr):
            return self._boollike(node.left) or self._boollike(node.right)
        if isinstance(node, ast.Call):
            if self._sql_func(node) is not None:
                return True
            return isinstance(node.func, ast.Attribute) and node.func.attr in _SQL_PREDICATE_METHODS
        return False

    def _sql_compound(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Call):
            fn = self._sql_func(node)
            if fn in ("or_", "and_"):
                return (
                    len(node.args) >= 2
                    or any(isinstance(a, ast.Starred) for a in node.args)
                    or (len(node.args) == 1 and self._compound(node.args[0]))
                )
            if fn == "not_":
                return len(node.args) == 1 and self._compound(node.args[0])
            if self._where_like(node):
                return self._where_compound(node)
            return self._seq_compound(node)
        if not self.sql_enabled:
            return self._bit_compound(node)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Invert):
            return self._compound(node.operand)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitAnd | ast.BitOr):
            return self._boollike(node.left) or self._boollike(node.right)
        return False

    def _strict_bool(self, node: ast.expr) -> bool:
        """Boolean-valued by syntax alone (comparison, and/or, not, True/False, nested & / | of
        such). Without a SQL import only these make `a & b` / `a | b` a decision; `flags & MASK`
        and `set(a) & set(b)` are not."""
        if isinstance(node, ast.Compare | ast.BoolOp):
            return True
        if isinstance(node, ast.Constant):
            return isinstance(node.value, bool)
        if isinstance(node, ast.UnaryOp):
            return isinstance(node.op, ast.Not)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitAnd | ast.BitOr):
            return self._strict_bool(node.left) and self._strict_bool(node.right)
        return False

    def _bit_compound(self, node: ast.AST) -> bool:
        return (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.BitAnd | ast.BitOr)
            and self._strict_bool(node.left)
            and self._strict_bool(node.right)
        )

    def _compound(self, node: ast.AST) -> bool:
        if isinstance(node, ast.BoolOp):
            return True
        if isinstance(node, ast.Compare):
            return len(node.ops) >= 2
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return self._compound(node.operand)
        return self._sql_compound(node)

    def _kind(self, node: ast.AST) -> str:
        base = node
        while isinstance(base, ast.UnaryOp) and isinstance(base.op, ast.Not):
            base = base.operand
        if isinstance(base, ast.BoolOp | ast.Compare):
            return ""
        if isinstance(base, ast.Call) and self._seq_compound(base):
            return "seq"
        if self._sql_compound(base):
            return "sql" if self.sql_enabled else "bit"
        return ""

    # ---------------------------------------------------------------- tree building

    def _leaf(self, node: ast.expr) -> _L:
        segment = ast.get_source_segment(self.source, node)
        text = _collapse(segment) if segment else ast.unparse(node)
        return _L(node, text)

    def _build_arg(self, node: ast.expr, walk_later: list[ast.AST]) -> _T:
        if isinstance(node, ast.Starred):
            self.dynamic = (
                f"`{ast.unparse(node)}` is a starred argument inside a compound predicate: "
                "the number of conditions is not known statically"
            )
            walk_later.append(node)
            return self._leaf(node)
        return self._build(node, walk_later)

    def _build_where(self, call: ast.Call, walk_later: list[ast.AST]) -> _T:
        links, base = self._chain(call)
        kids: list[_T] = []
        for link in reversed(links):
            if self._where_like(link):
                kids.extend(self._build_arg(a, walk_later) for a in link.args)
            else:
                walk_later.extend(link.args)
            walk_later.extend(kw.value for kw in link.keywords)
        walk_later.append(base)
        return _A(kids)

    def _build_sql(self, node: ast.expr, walk_later: list[ast.AST]) -> _T | None:
        if isinstance(node, ast.Call):
            fn = self._sql_func(node)
            if fn in ("or_", "and_") and self._sql_compound(node):
                self.used_sql = True
                kids = [self._build_arg(a, walk_later) for a in node.args]
                walk_later.extend(kw.value for kw in node.keywords)
                return _A(kids) if fn == "and_" else _O(kids)
            if fn == "not_" and len(node.args) == 1 and not node.keywords:
                self.used_sql = True
                return _N(self._build(node.args[0], walk_later))
            if self._where_like(node) and self._where_compound(node):
                self.used_sql = True
                return self._build_where(node, walk_later)
            if self._seq_compound(node):
                self.used_seq = True
                seq = node.args[0]
                assert isinstance(seq, ast.List | ast.Tuple | ast.Set)
                elems = [self._build_arg(e, walk_later) for e in seq.elts]
                assert isinstance(node.func, ast.Name)
                return _A(elems) if node.func.id == "all" else _O(elems)
            return None
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Invert):
            if self._sql_compound(node) or (self.sql_enabled and self._boollike(node.operand)):
                self.used_sql = True
                return _N(self._build(node.operand, walk_later))
            return None
        if isinstance(node, ast.BinOp) and self._sql_compound(node):
            if self.sql_enabled:
                self.used_sql = True
            else:
                self.used_bit = True
            pair = [self._build(node.left, walk_later), self._build(node.right, walk_later)]
            return _A(pair) if isinstance(node.op, ast.BitAnd) else _O(pair)
        return None

    def _build(self, node: ast.expr, walk_later: list[ast.AST]) -> _T:
        if isinstance(node, ast.BoolOp):
            kids = [self._build(v, walk_later) for v in node.values]
            return _A(kids) if isinstance(node.op, ast.And) else _O(kids)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            # Every `not` is a Not node, compound operand or not. A plain `not a` leaf beside `a`
            # in (a and b) or (not a and c) must stay the one condition A seen through a
            # negation, never a second, unrelated condition "not a" that coupling would call
            # contradictory with `a` (review item 5).
            return _N(self._build(node.operand, walk_later))
        if isinstance(node, ast.Compare) and len(node.ops) >= 2:
            operands = [node.left, *node.comparators]
            walk_later.extend(operands)
            leaves: list[_T] = []
            for k, op in enumerate(node.ops):
                synth = ast.Compare(left=operands[k], ops=[op], comparators=[operands[k + 1]])
                leaves.append(_L(synth, ast.unparse(synth)))
            return _A(leaves)
        built = self._build_sql(node, walk_later)
        if built is not None:
            return built
        walk_later.append(node)
        return self._leaf(node)

    # ---------------------------------------------------------------- roots

    def _form(self, node: ast.AST, parent: ast.AST | None) -> str:
        if isinstance(parent, ast.If):
            return "if" if parent.test is node else "other"
        if isinstance(parent, ast.While):
            return "while" if parent.test is node else "other"
        if isinstance(parent, ast.IfExp):
            return "ternary" if parent.test is node else "other"
        if isinstance(parent, ast.Assert):
            return "assert" if parent.test is node else "other"
        if isinstance(parent, ast.comprehension):
            # Only an `if` clause is a filter; `for x in a or []` is a value (the iterable).
            return "comprehension-filter" if any(i is node for i in parent.ifs) else "other"
        if isinstance(parent, ast.match_case):
            return "match-guard" if parent.guard is node else "other"
        if isinstance(parent, ast.Return):
            return "return"
        if isinstance(parent, ast.Lambda):
            return "return"
        if isinstance(parent, ast.Assign | ast.AnnAssign | ast.NamedExpr):
            return "assign" if parent.value is node else "other"
        if isinstance(parent, ast.Expr):
            return "expression-statement"
        if isinstance(parent, ast.Call) and self._where_like(parent) and node in parent.args:
            return "sql-where"
        if isinstance(parent, ast.Call | ast.keyword):
            return "argument"
        return "other"

    def _consequence(self, form: str, node: ast.AST, parent: ast.AST | None) -> str:
        if form == "if" and isinstance(parent, ast.If):
            return f"then: {_describe_stmt(parent.body[0] if parent.body else None)}"
        if form == "while" and isinstance(parent, ast.While):
            return f"loop body: {_describe_stmt(parent.body[0] if parent.body else None)}"
        if form == "ternary":
            return "selects one of two expressions"
        if form == "assert":
            return "raise AssertionError when false"
        if form == "comprehension-filter":
            return "element kept when true"
        if form == "match-guard" and isinstance(parent, ast.match_case):
            return f"case body: {_describe_stmt(parent.body[0] if parent.body else None)}"
        if form == "sql-where":
            return "rows kept when true (SQL predicate; NULL counts as not true)"
        if form == "return":
            return "returned to caller"
        if form == "assign":
            target = ""
            if isinstance(parent, ast.Assign) and parent.targets:
                target = ast.unparse(parent.targets[0])
            elif isinstance(parent, ast.AnnAssign | ast.NamedExpr):
                target = ast.unparse(parent.target)
            return f"assigned to {target}" if target else "assigned"
        if form == "argument" and isinstance(parent, ast.Call):
            return f"passed to {ast.unparse(parent.func)}"
        if form == "expression-statement":
            return "evaluated for side effects (short-circuit control flow)"
        return "used as a value"

    def _value_select(self, node: ast.expr, form: str) -> bool:
        if form in {"if", "while", "ternary", "assert", "comprehension-filter", "match-guard"}:
            return False
        if isinstance(node, ast.BoolOp):
            last = node.values[-1]
            if isinstance(last, ast.Constant) and not isinstance(last.value, bool):
                return True
            return isinstance(last, _LITERAL_VALUE_TYPES)
        return False

    def _root(self, node: ast.expr, scope: _Scope) -> None:
        parent = self.parents.get(node)
        form = self._form(node, parent)
        walk_later: list[ast.AST] = []
        self.used_sql = self.used_seq = self.used_bit = False
        self.dynamic = None
        tree = self._build(node, walk_later)
        if self._where_like(node):
            form = "sql-where"
        raw = _Raw(
            root=node,
            span=_span(node),
            scope=scope.name,
            form=form,
            tree=tree,
            consequence=self._consequence(form, node, parent),
            value_select=self._value_select(node, form),
            kind=self._kind(node),
            sql=self.used_sql,
            seq=self.used_seq,
            bit=self.used_bit,
            unanalyzable=self.dynamic,
        )
        self._register(raw, scope, parent)
        for child in walk_later:
            self._walk(child, scope)

    def _root_list(self, comp: ast.comprehension, scope: _Scope) -> None:
        walk_later: list[ast.AST] = []
        tree = _A([self._build(t, walk_later) for t in comp.ifs])
        first, last = comp.ifs[0], comp.ifs[-1]
        span = Span(*_pos(first), *_end_pos(last))
        raw = _Raw(
            root=first,
            span=span,
            scope=scope.name,
            form="comprehension-filter",
            tree=tree,
            consequence="element kept when all filters hold",
        )
        scope.raws.append(raw)
        self.all_raws.append(raw)
        for child in walk_later:
            self._walk(child, scope)

    def _register(self, raw: _Raw, scope: _Scope, parent: ast.AST | None) -> None:
        scope.raws.append(raw)
        self.all_raws.append(raw)
        if raw.form != "assign" or raw.value_select:
            return
        if isinstance(parent, ast.NamedExpr):
            raw.unanalyzable = "assigned through a walrus expression; data flow is not followed"
            return
        target: ast.expr | None = None
        if isinstance(parent, ast.Assign) and len(parent.targets) == 1:
            target = parent.targets[0]
        elif isinstance(parent, ast.AnnAssign):
            target = parent.target
        if not isinstance(target, ast.Name):
            raw.unanalyzable = (
                "assigned to a non-simple target (attribute, subscript, tuple or chained "
                "assignment); its consumers are outside this expression's data flow"
            )
            return
        if scope.kind != "function":
            raw.unanalyzable = (
                f"assigned to `{target.id}` at {scope.kind} level; consumers may be in other scopes"
            )
            return
        assert isinstance(parent, ast.stmt)
        raw.assign_var = target.id
        raw.assign_stmt = parent
        scope.pending.append(raw)

    # ---------------------------------------------------------------- assigned booleans

    def _close(self, scope: _Scope) -> None:
        for raw in scope.pending:  # ascending source order (registration order)
            reason = self._try_merge(raw, scope)
            if reason is not None:
                raw.unanalyzable = reason

    def _try_merge(self, raw: _Raw, scope: _Scope) -> str | None:
        var = raw.assign_var
        stmt = raw.assign_stmt
        fn = scope.node
        assert var is not None and stmt is not None and fn is not None
        binds = _bindings(fn, var)
        if len(binds) != 1:
            return f"`{var}` is bound {len(binds)} times in the function; data flow not followed"
        loads = [
            n
            for n in ast.walk(fn)
            if isinstance(n, ast.Name) and n.id == var and isinstance(n.ctx, ast.Load)
        ]
        if not loads:
            return f"`{var}` is never read in this function (may be unused or read elsewhere)"
        if len(loads) > 1:
            return f"`{var}` is read {len(loads)} times; only a single read is followed"
        load = loads[0]

        cur: ast.AST | None = load
        while cur is not None and cur is not fn:
            if isinstance(cur, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda | ast.ClassDef):
                return f"`{var}` is read inside a nested function, lambda or class"
            cur = self.parents.get(cur)

        block = self._block(stmt)
        if block is None:
            return f"cannot locate the assignment of `{var}` in its block"
        parent_node, field_name, index = block
        container: ast.AST | None = load
        use_index: int | None = None
        while container is not None:
            if self.parents.get(container) is parent_node:
                siblings = getattr(parent_node, field_name)
                for k, item in enumerate(siblings):
                    if item is container:
                        use_index = k
                break
            container = self.parents.get(container)
        if use_index is None or use_index <= index:
            return f"the read of `{var}` is not in a block that follows its assignment"

        load_pos = _pos(load)
        assigned_at = _end_pos(stmt)
        rhs_names = {n.id for n in ast.walk(raw.root) if isinstance(n, ast.Name)}
        guards = [*raw.guards, *((name, assigned_at) for name in sorted(rhs_names))]
        for name, since in guards:
            for site in _bindings(fn, name):
                if since < _pos(site) < load_pos:
                    return f"`{name}` is re-bound between the assignment of `{var}` and its read"

        # Case B: the read is a leaf of another decision
        for other in scope.raws:
            if other is raw or other.dropped:
                continue
            for leaf in _leaves(other.tree):
                if leaf.node is load:
                    # `not var` is already a Not node around the leaf, so the substitution keeps
                    # the negation structurally.
                    other.tree = self._substitute(other.tree, leaf, raw.tree)
                    other.merged_from.append(raw.span)
                    other.merged_from.extend(raw.merged_from)
                    other.guards.extend(guards)
                    other.sql = other.sql or raw.sql
                    other.seq = other.seq or raw.seq
                    other.bit = other.bit or raw.bit
                    raw.dropped = True
                    return None
        # Case A: the read is the whole consumer (branch test, loop test, return value, ...)
        slot: ast.AST = load
        parity = 0
        while True:
            up = self.parents.get(slot)
            if isinstance(up, ast.UnaryOp) and isinstance(up.op, ast.Not):
                slot, parity = up, parity + 1
                continue
            break
        up = self.parents.get(slot)
        form = self._form(slot, up)
        if form in {
            "if",
            "while",
            "ternary",
            "assert",
            "comprehension-filter",
            "match-guard",
            "return",
            "sql-where",
        }:
            if parity % 2 == 1:
                raw.tree = _N(raw.tree)
            raw.form = form
            raw.consequence = self._consequence(form, slot, up) + f" (via `{var}`)"
            raw.merged_from.append(_span(load))
            return None
        return f"`{var}` escapes: its single read is used as {form}, not as a branch or return"

    def _block(self, stmt: ast.stmt) -> tuple[ast.AST, str, int] | None:
        parent = self.parents.get(stmt)
        if parent is None:
            return None
        for name, value in ast.iter_fields(parent):
            if isinstance(value, list):
                for k, item in enumerate(value):
                    if item is stmt:
                        return parent, name, k
        return None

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
        first_node: dict[str, ast.expr] = {}
        counts: dict[str, int] = {}

        def conv(tree: _T) -> Expr:
            if isinstance(tree, _L):
                normalized = ast.unparse(tree.node)
                if normalized not in ids:
                    ids[normalized] = condition_label(len(ids))
                    first_text[normalized] = tree.text
                    first_node[normalized] = tree.node
                counts[normalized] = counts.get(normalized, 0) + 1
                return Cond(ids[normalized])
            if isinstance(tree, _N):
                return Not(conv(tree.child))
            kids = tuple(conv(c) for c in tree.children)
            return And(kids) if isinstance(tree, _A) else Or(kids)

        expr = normalize(conv(raw.tree))
        leaves = {
            n: LeafFacts(
                first_text[n],
                counts[n],
                python_const(first_node[n]),
                tuple(sorted(python_reads(first_node[n]))),
            )
            for n in ids  # insertion order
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
        if raw.sql:
            notes.append(_SQL_NOTE)
            if _has_not(expr):
                notes.append(_SQL_NEG_NOTE)
        if raw.seq:
            notes.append(_SEQ_NOTE)
        if raw.bit:
            notes.append(_BIT_NOTE)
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

    Raises `ParseFailure` for source that cannot be parsed *or analyzed*: a deeply nested
    expression exhausts the interpreter's recursion limit in the walkers below, and that must
    reach the caller as a per-file failure (a `parse-failure` finding), not as a traceback."""
    try:
        return _Extractor(source, path, condition_cap).run()
    except RecursionError as exc:
        raise ParseFailure(
            f"{path}: nesting too deep to analyze (RecursionError); the file was not scanned"
        ) from exc
