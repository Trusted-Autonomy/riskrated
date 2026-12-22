"""Source rewriting for condition-level tracing (plan 04 section 3, tasks T3 and T10).

Every atomic condition of an in-scope decision is wrapped in a probe call and the whole decision in
an outcome call, by **splicing text at the exact source positions**. Nothing else in the file is
touched: no line is added or removed (so tracebacks and line-sensitive tests are unaffected), no
comment is lost, and the wrapped text is the original text byte for byte::

    if a or b:    ->   if __rr_rt__.ob(7, (__rr_rt__.cb(7, 0, (a)) or __rr_rt__.cb(7, 1, (b)))):
    x = a or b    ->   x = __rr_rt__.ov(8, (__rr_rt__.cv(8, 0, (a)) or __rr_rt__.cv(8, 1, (b))))

* ``cb`` / ``ob`` are used where the decision's value is consumed only as a truth value
  (``if``, ``while``, ternary test, ``assert``, comprehension filter, ``match`` guard). The probe
  computes the condition's truthiness **once** and returns that bool, so ``__bool__`` /
  ``__len__`` of the operand is called exactly as often as in the original program.
* ``cv`` / ``ov`` are used where the value escapes (``return``, assignment, argument, ...). The
  probe must return the original object; it records truthiness only for exact builtin types whose
  truth test has no side effects, and otherwise marks the evaluation *tainted* (it is never used
  as evidence and the gate reports why).
* Short-circuit order and side effects are those of the original expression, because the probes sit
  *around* operands and never reorder or pre-evaluate anything.

Self-checks, all fail-closed (the decision becomes **untraceable** and the gate goes red for it):

1. The rewriter re-reads each decision from the AST on its own and must reproduce the analyzer's
   ``source_hash`` (so the conditions it wraps are exactly the conditions the lock talks about).
2. After rewriting, the output is parsed again and every probe is removed again; the resulting AST
   must equal the original AST (``strip_probes``). So only probe wrappers were added.

Chained comparisons (``a < b < c``, any length, any comparison operators) are traced link by
link: every link ``x O y`` is one condition (exactly the lock's reading), and the chain is rewritten
so that every operand is still evaluated once, in order, with the original short-circuit::

    a < b < c   ->   (cb(k, 0, (a < (__rr_rt__c0_1__ := (b)))) and cb(k, 1, (__rr_rt__c0_1__ < c)))

The temporary (unique per chain, dunder-shaped so a class namespace or an ``Enum`` ignores it)
holds the middle operand between the two links; the left operand of a link is read before the next
operand is evaluated, so a re-entrant evaluation of the same chain cannot disturb it.
``strip_probes`` turns the rewritten chain back into the original ``Compare`` node, so the
structural self-check still proves that only probes were added. Where a walrus is illegal or
would change scope the decision stays not traceable, with a specific reason: a comprehension's
iterable expression, a class body (directly or through a comprehension), a lambda's default
arguments, annotations and type parameters, f-strings and ``type`` aliases.

Merged assigned booleans (``ok = a and b`` ... ``if ok:``, which the scan treats as ONE decision,
``decision.merged_from`` set) are traced at the assignment: the probes sit on the right-hand side
and the outcome probe records the truthiness of the value assigned, which is what the reader sees
next.
The rewriter does not trust the analyzer: ``_merged`` re-proves from the AST that

1. the decision is the whole value of ``name = ...`` / ``name: T = ...`` directly in a function;
2. ``name`` occurs exactly twice in that function (the target and the one read), anywhere in it,
   nested scopes included, so it is never rebound, deleted, declared global/nonlocal, captured,
   a loop variable or a parameter;
3. the read is the whole test of the very next ``if`` / ``assert`` (or of a ternary that is the
   whole value of the next ``return`` / expression / assignment statement), or the whole value of
   the next ``return``, possibly under ``not``, in the same block, with nothing between them that
   can raise or leave (only ``pass``, bare constants and constant assignments to plain names).

Every execution of the assignment is then followed by exactly one read of the value it stored.
An odd number of ``not`` records the negation (``ovn``) so the value stored is untouched while the
recorded outcome is the decision the lock holds. ``while`` (the test is re-evaluated each
iteration), ``elif``, comprehension filters, match guards and ``ok and c`` / ``ok = ok2 and c``
chains stay not traceable, each with its own reason.

Not traceable in this wave (reported with a reason, never skipped silently): chains in the places
above, merged assigned booleans whose read is not provably the next use, multi-``if`` comprehension
filters, and files that are not UTF-8.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from riskrated.decisions.ir import (
    And,
    Cond,
    Decision,
    Expr,
    Not,
    Or,
    Span,
)
from riskrated.tracing.folding import Folding
from riskrated.tracing.plan import (
    DATABASE_EVALUATED,
    DecisionPlan,
    PosTree,
    RewriteResult,
    Untraceable,
)

RUNTIME_NAME = "__rr_rt__"
PROBE_FUNCS = frozenset({"cb", "cv", "ob", "ov", "ovn"})

CONTEXT_BRANCH = "branch"
CONTEXT_VALUE = "value"


@dataclass(frozen=True, slots=True)
class Mutation:
    """Negate every occurrence of one condition of one decision (plan 04 mutation check)."""

    decision_id: str
    condition: str


# --------------------------------------------------------------------------------------------
# Reading a decision from the AST (independent of the analyzer's internal trees)
# --------------------------------------------------------------------------------------------


def _is_compound(node: ast.AST) -> bool:
    if isinstance(node, ast.BoolOp):
        return True
    if isinstance(node, ast.Compare):
        return len(node.ops) >= 2
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _is_compound(node.operand)
    return False


def _span_of(node: ast.AST) -> Span:
    return Span(
        getattr(node, "lineno", 0),
        getattr(node, "col_offset", 0),
        getattr(node, "end_lineno", 0) or 0,
        getattr(node, "end_col_offset", 0) or 0,
    )


@dataclass(slots=True)
class _Chain:
    """A chained comparison: its links are the leaves `first .. first + len(node.ops) - 1`."""

    node: ast.Compare
    first: int


def _build_positions(node: ast.expr, leaves: list[ast.expr], chains: list[_Chain]) -> PosTree:
    if isinstance(node, ast.BoolOp):
        kids = [_build_positions(v, leaves, chains) for v in node.values]
        return ["and" if isinstance(node.op, ast.And) else "or", kids]
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return ["not", _build_positions(node.operand, leaves, chains)]
    if isinstance(node, ast.Compare) and len(node.ops) >= 2:
        # Each link is a condition, read exactly as the analyzer reads it (a synthetic single
        # comparison of two neighbouring operands); the chain's implicit AND is the tree.
        operands = [node.left, *node.comparators]
        chains.append(_Chain(node, len(leaves)))
        kids = []
        for k, op in enumerate(node.ops):
            leaves.append(ast.Compare(left=operands[k], ops=[op], comparators=[operands[k + 1]]))
            kids.append(["c", len(leaves) - 1])
        return ["and", kids]
    leaves.append(node)
    return ["c", len(leaves) - 1]


_STRING_NODES: tuple[type[ast.AST], ...] = tuple(
    t
    for t in (
        ast.JoinedStr,
        ast.FormattedValue,
        getattr(ast, "TemplateStr", None),
        getattr(ast, "Interpolation", None),
    )
    if t is not None
)
_TYPE_SCOPE_NODES: tuple[type[ast.AST], ...] = tuple(
    t for t in (getattr(ast, "TypeAlias", None), getattr(ast, "TypeVar", None)) if t is not None
)


def _in(child: ast.AST, stmts: Sequence[ast.AST]) -> bool:
    return any(child is s for s in stmts)


def _walrus_blocker(node: ast.AST, parents: Mapping[ast.AST, ast.AST]) -> str | None:
    """Why a walrus temporary cannot be introduced inside `node`, or None when it can."""
    in_class = True  # no function or lambda body crossed yet
    via_comprehension = False
    child: ast.AST = node
    while (parent := parents.get(child)) is not None:
        if isinstance(parent, _STRING_NODES):
            return "inside an f-string / template string, where the temporary is not allowed"
        if isinstance(parent, _TYPE_SCOPE_NODES):
            return "inside a type alias or type-parameter bound (its own lazy scope)"
        if isinstance(parent, ast.comprehension):
            if parent.iter is child:
                return (
                    "inside a comprehension's iterable expression, where an assignment "
                    "expression (walrus) is a syntax error"
                )
            via_comprehension = True
        elif isinstance(parent, ast.arg) and parent.annotation is child:
            return "inside a type annotation, where an assignment expression is not allowed"
        elif isinstance(parent, ast.AnnAssign) and parent.annotation is child:
            return "inside a type annotation, where an assignment expression is not allowed"
        elif isinstance(parent, ast.FunctionDef | ast.AsyncFunctionDef):
            if parent.returns is child or _in(child, getattr(parent, "type_params", [])):
                return "inside a type annotation, where an assignment expression is not allowed"
            if _in(child, parent.body):
                in_class = False
        elif isinstance(parent, ast.Lambda):
            if parent.body is child:
                in_class = False
            else:
                return "inside a lambda's default arguments (the temporary would change scope)"
        elif isinstance(parent, ast.ClassDef) and in_class and _in(child, parent.body):
            if via_comprehension:
                return (
                    "inside a comprehension in a class body, where an assignment expression is "
                    "a syntax error"
                )
            return (
                "directly in a class body, where the temporary would leak into the class namespace"
            )
        child = parent
    return None


def _operator_start(data: bytes, pos: int) -> int:
    """Byte offset of the comparison operator that follows the operand ending at `pos`: skips the
    closing parentheses of the operand, whitespace, line continuations and comments."""
    i = pos
    n = len(data)
    while i < n:
        c = data[i]
        if c in b" \t\r\n\f)\\":
            i += 1
        elif c == 0x23:  # '#': a comment to the end of the line
            while i < n and data[i] != 0x0A:
                i += 1
        else:
            break
    return i


def _tree_to_expr(tree: PosTree, cond_of_pos: Sequence[str]) -> Expr:
    kind = tree[0]
    if kind == "c":
        return Cond(cond_of_pos[tree[1]])
    if kind == "not":
        return Not(_tree_to_expr(tree[1], cond_of_pos))
    kids = tuple(_tree_to_expr(c, cond_of_pos) for c in tree[1])
    return And(kids) if kind == "and" else Or(kids)


def _context_of(node: ast.AST, parent: ast.AST | None) -> str:
    if isinstance(parent, ast.If | ast.While | ast.IfExp | ast.Assert) and parent.test is node:
        return CONTEXT_BRANCH
    if isinstance(parent, ast.comprehension) and any(i is node for i in parent.ifs):
        return CONTEXT_BRANCH
    if isinstance(parent, ast.match_case) and parent.guard is node:
        return CONTEXT_BRANCH
    return CONTEXT_VALUE


# --------------------------------------------------------------------------------------------
# A boolean assigned in one statement and read in the next (`ok = a and b` ... `if ok:`)
# --------------------------------------------------------------------------------------------

_JOINED = (
    "this decision was merged from two statements: a boolean assigned earlier is combined with "
    "other conditions here (or through a chain of such assignments), so its conditions are "
    "evaluated in two places and one vector is split between two evaluations, which one probe "
    "pair cannot record"
)
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef, ast.Module)
_TYPE_PARAMS: tuple[type[ast.AST], ...] = tuple(
    t
    for t in (
        getattr(ast, "TypeVar", None),
        getattr(ast, "ParamSpec", None),
        getattr(ast, "TypeVarTuple", None),
    )
    if t is not None
)


def _mentions(fn: ast.AST, var: str) -> list[ast.AST]:
    """Every place in `fn` (nested scopes included) that binds, reads, deletes or declares `var`."""
    found: list[ast.AST] = []
    for n in ast.walk(fn):
        if (
            (isinstance(n, ast.Name) and n.id == var)
            or (isinstance(n, ast.arg) and n.arg == var)
            or (isinstance(n, ast.ExceptHandler) and n.name == var)
            or (isinstance(n, ast.alias) and (n.asname or n.name.split(".")[0]) == var)
            or (
                isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef)
                and n is not fn
                and n.name == var
            )
            or (isinstance(n, ast.MatchAs | ast.MatchStar) and n.name == var)
            or (isinstance(n, ast.MatchMapping) and n.rest == var)
            or (isinstance(n, ast.Global | ast.Nonlocal) and var in n.names)
            or (isinstance(n, _TYPE_PARAMS) and getattr(n, "name", None) == var)
        ):
            found.append(n)
    return found


def _inert(stmt: ast.stmt) -> bool:
    """A statement that cannot raise and cannot leave: `pass`, a bare constant, or a constant stored
    to plain local names."""
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr):
        return isinstance(stmt.value, ast.Constant)
    if isinstance(stmt, ast.Assign):
        return isinstance(stmt.value, ast.Constant) and all(
            isinstance(t, ast.Name) for t in stmt.targets
        )
    return False


def _read_consumer(
    read: ast.Name, var: str, parents: Mapping[ast.AST, ast.AST]
) -> tuple[ast.stmt, bool]:
    """The statement that evaluates `read` first thing, and whether the read is negated (an odd
    number of `not`). Raises Untraceable for any other use of the read."""
    slot: ast.AST = read
    parity = 0
    while isinstance(up := parents.get(slot), ast.UnaryOp) and isinstance(up.op, ast.Not):
        slot, parity = up, parity + 1
    up = parents.get(slot)
    negated = parity % 2 == 1
    if isinstance(up, ast.If) and up.test is slot:
        return up, negated
    if isinstance(up, ast.Assert) and up.test is slot:
        return up, negated
    if isinstance(up, ast.Return) and up.value is slot:
        return up, negated
    if isinstance(up, ast.While) and up.test is slot:
        raise Untraceable(
            f"the read of `{var}` is a `while` test: it is evaluated again on every iteration, so "
            "one assignment is read many times and the recorded evaluation would not be the one "
            "the reader saw"
        )
    if isinstance(up, ast.IfExp) and up.test is slot:
        whole = parents.get(up)
        if isinstance(whole, ast.Return | ast.Expr | ast.Assign | ast.AnnAssign) and (
            whole.value is up
        ):
            return whole, negated
        raise Untraceable(
            f"the read of `{var}` is the test of a ternary that is not the whole value of its "
            "statement, so other operands may run before it"
        )
    if isinstance(up, ast.comprehension):
        raise Untraceable(
            f"the read of `{var}` is a comprehension filter, evaluated once per element: it is "
            "not the next thing that runs after the assignment"
        )
    if isinstance(up, ast.match_case):
        raise Untraceable(f"the read of `{var}` is a `match` guard, not the next use")
    raise Untraceable(
        f"the read of `{var}` is used as a {type(up).__name__ if up else 'statement'}, not as the "
        "whole test of an if or assert, a ternary or a returned value"
    )


def _merged(
    node: ast.expr,
    decision: Decision,
    nodes_by_span: Mapping[Span, list[ast.expr]],
    parents: Mapping[ast.AST, ast.AST],
) -> bool:
    """Prove the shape in which recording at the assignment is what the read sees; return whether
    the read is negated (odd `not`).

    `ok = <decision>` followed directly by `if ok:` is traced by putting the probes on the
    right-hand side and recording the truthiness of the value assigned as the outcome. That is
    what the reader tests only when (1) `ok` holds exactly that value when read: the name occurs
    exactly twice in the function, the assignment target and the one read, so it is never rebound,
    deleted, declared global or nonlocal, captured by a nested scope, a parameter or a loop
    variable; and (2) every execution of the assignment is followed by that read, once, with
    nothing between that can raise or leave. None of this is taken from the analyzer; each step is
    read from the AST and anything unproven raises `Untraceable` with its own reason."""
    if len(decision.merged_from) != 1:
        raise Untraceable(_JOINED)
    reads = [
        n
        for n in nodes_by_span.get(decision.merged_from[0], [])
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
    ]
    if len(reads) != 1:
        raise Untraceable(_JOINED)
    read = reads[0]
    var = read.id

    stmt = parents.get(node)
    if isinstance(stmt, ast.Assign):
        target = stmt.targets[0] if len(stmt.targets) == 1 else None
    elif isinstance(stmt, ast.AnnAssign):
        target = stmt.target
    else:
        target = None
    if (
        not isinstance(stmt, ast.Assign | ast.AnnAssign)
        or stmt.value is not node
        or not isinstance(target, ast.Name)
        or target.id != var
    ):
        raise Untraceable(
            f"a boolean merged into this decision is not the whole value of a plain "
            f"`{var} = ...` assignment; no other assignment is followed"
        )

    scope: ast.AST | None = parents.get(stmt)
    while scope is not None and not isinstance(scope, _SCOPES):
        scope = parents.get(scope)
    if not isinstance(scope, ast.FunctionDef | ast.AsyncFunctionDef):
        raise Untraceable(
            f"`{var}` is assigned at module or class level or in a lambda, where other code can "
            "read or rebind it between the assignment and its read"
        )

    mentions = _mentions(scope, var)
    if len(mentions) != 2 or not (
        any(m is target for m in mentions) and any(m is read for m in mentions)
    ):
        lines = sorted(
            {getattr(m, "lineno", 0) for m in mentions if m is not target and m is not read}
        )
        raise Untraceable(
            f"`{var}` appears again in this function (line {', '.join(map(str, lines)) or '?'}): "
            "only the assignment and one read are followed, so the read may not see the value "
            "assigned"
        )

    consumer, negated = _read_consumer(read, var, parents)

    block = parents.get(stmt)
    siblings: list[ast.stmt] = (
        next(
            (
                value
                for _, value in ast.iter_fields(block)
                if isinstance(value, list) and any(item is stmt for item in value)
            ),
            [],
        )
        if block is not None
        else []
    )
    here = next((i for i, item in enumerate(siblings) if item is stmt), None)
    there = next((i for i, item in enumerate(siblings) if item is consumer), None)
    if here is None or there is None:
        raise Untraceable(
            f"the read of `{var}` sits inside another statement (an `elif`, `else` or loop body, "
            "a nested block), so it may not run after every execution of the assignment"
        )
    if there <= here:
        raise Untraceable(f"the read of `{var}` does not follow its assignment in the block")
    for between in siblings[here + 1 : there]:
        if not _inert(between):
            raise Untraceable(
                f"the statement at line {between.lineno} sits between the assignment of `{var}` "
                "and its read and can raise or leave (anything but `pass`, a bare constant or a "
                "constant stored to a name): the evaluation recorded at the assignment would "
                "never be seen by its reader"
            )
    return negated


# --------------------------------------------------------------------------------------------
# Text splicing
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Wrap:
    start: int
    end: int
    open_text: str
    close_text: str
    order: int


class _Offsets:
    """(line, utf-8 column) -> byte offset, for the exact `source` the AST was parsed from."""

    def __init__(self, source: bytes) -> None:
        self.starts = [0]
        for line in source.splitlines(keepends=True):
            self.starts.append(self.starts[-1] + len(line))

    def at(self, line: int, col: int) -> int:
        return self.starts[line - 1] + col


def _apply(source: bytes, wraps: Sequence[_Wrap]) -> bytes:
    """Insert the open/close texts of properly nested wrappers (outer first at equal starts)."""
    opens: dict[int, list[_Wrap]] = {}
    closes: dict[int, list[_Wrap]] = {}
    for w in wraps:
        opens.setdefault(w.start, []).append(w)
        closes.setdefault(w.end, []).append(w)
    out = bytearray()
    boundaries = sorted(set(opens) | set(closes))
    cursor = 0
    for pos in boundaries:
        out += source[cursor:pos]
        cursor = pos
        # closers first (inner first = latest start first), then openers (outer first = longest
        # first)
        for w in sorted(closes.get(pos, ()), key=lambda x: (-x.start, -x.order)):
            out += w.close_text.encode()
        for w in sorted(opens.get(pos, ()), key=lambda x: (-x.end, x.order)):
            out += w.open_text.encode()
    out += source[cursor:]
    return bytes(out)


# --------------------------------------------------------------------------------------------
# Probe stripping (the structural identity check)
# --------------------------------------------------------------------------------------------


def _chain_temp(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
        name = node.target.id
        if name.startswith(RUNTIME_NAME) and name.endswith("__"):
            return name
    return None


def _merge_chain_links(values: list[ast.expr]) -> list[ast.expr]:
    """Fold `a O1 (t := (b))`, `t O2 c` ... back into the original `a O1 b O2 c`."""
    merged: list[ast.expr] = []
    for value in values:
        prev = merged[-1] if merged else None
        if (
            isinstance(prev, ast.Compare)
            and isinstance(value, ast.Compare)
            and len(value.ops) == len(value.comparators)
            and isinstance(value.left, ast.Name)
            and (temp := _chain_temp(prev.comparators[-1])) is not None
            and value.left.id == temp
        ):
            bound = prev.comparators[-1]
            assert isinstance(bound, ast.NamedExpr)
            prev.comparators[-1] = bound.value
            prev.ops += value.ops
            prev.comparators += value.comparators
        else:
            merged.append(value)
    return merged


class _Strip(ast.NodeTransformer):
    def visit_Call(self, node: ast.Call) -> ast.AST:
        func = node.func
        if (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == RUNTIME_NAME
            and func.attr in PROBE_FUNCS
        ):
            inner = node.args[-1]
            visited: ast.AST = self.visit(inner)
            return visited
        self.generic_visit(node)
        return node

    def visit_BoolOp(self, node: ast.BoolOp) -> ast.AST:
        self.generic_visit(node)
        if isinstance(node.op, ast.And):
            node.values = _merge_chain_links(node.values)
            if len(node.values) == 1:
                return node.values[0]
        return node


def strip_probes(tree: ast.AST) -> ast.AST:
    """Remove every probe call, leaving only the wrapped expression."""
    stripped: ast.AST = _Strip().visit(tree)
    return stripped


# --------------------------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------------------------


def _parents(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    result: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            result[child] = parent
    return result


@dataclass(slots=True)
class _Located:
    decision: Decision
    node: ast.expr
    leaves: list[ast.expr]
    tree: PosTree
    context: str
    cond_of_pos: list[str]
    chains: list[_Chain]
    fold: Folding
    negated: bool = False  # a merged boolean whose read is `not ok`: record the negated outcome


def _locate(
    decision: Decision,
    nodes_by_span: Mapping[Span, list[ast.expr]],
    parents: Mapping[ast.AST, ast.AST],
) -> _Located:
    if not decision.analyzable:
        raise Untraceable(f"decision is unanalyzable ({decision.unanalyzable_reason})")
    candidates = [n for n in nodes_by_span.get(decision.span, []) if _is_compound(n)]
    if not candidates:
        if decision.form == "comprehension-filter":
            raise Untraceable(
                "multi-`if` comprehension filter (implicit AND across clauses); not traceable in "
                "this wave"
            )
        if decision.form == "sql-where" or re.search(r"::sql\d+$", decision.id):
            raise Untraceable(
                "SQL predicate: the database evaluates it row by row, Python never sees the "
                "condition values, so the tracer cannot record them (docs/how-it-traces.md, "
                "limits)",
                DATABASE_EVALUATED,
            )
        raise Untraceable("no compound expression found at the decision's recorded span")
    node = candidates[0]
    negated = _merged(node, decision, nodes_by_span, parents) if decision.merged_from else False
    leaves: list[ast.expr] = []
    chains: list[_Chain] = []
    tree = _build_positions(node, leaves, chains)
    if chains:
        blocker = _walrus_blocker(node, parents)
        if blocker is not None:
            raise Untraceable(
                f"chained comparison {blocker}: its middle operand needs a temporary, so the "
                "decision is not traceable"
            )
    fold = Folding(decision)
    cond_of_pos: list[str] = []
    for leaf in leaves:
        text = ast.unparse(leaf)
        cond = fold.cond(text)
        if cond is None:
            raise fold.untraceable_text(text)
        cond_of_pos.append(cond)
    rebuilt = _tree_to_expr(tree, cond_of_pos)
    if negated:
        # The read is `not ok`: the decision the lock holds is the negation of the right-hand side.
        tree, rebuilt = ["not", tree], Not(rebuilt)
    if not fold.reproduces(rebuilt):
        raise Untraceable(
            "the rewriter's reading of the expression does not reproduce the analyzer's "
            "source_hash; refusing to instrument a decision it cannot read identically"
        )
    context = _context_of(node, parents.get(node))
    return _Located(decision, node, leaves, tree, context, cond_of_pos, chains, fold, negated)


def _chain_wraps(
    data: bytes,
    offsets: _Offsets,
    chain: _Chain,
    temp: str,
    link_open: Sequence[str],
    link_close: Sequence[str],
    order: int,
) -> list[_Wrap]:
    """Splice a chain `a O1 b O2 c` into `(L0 and L1)` where each link keeps the original text and
    the middle operands are bound once: `a O1 (t1 := (b))`, then `t1 O2 c`. Pure insertions:

    * a parenthesis pair around the whole chain (it stays one operand of any outer and/or/not);
    * the link wrappers, cut at the operator tokens (never inside an operand's own parentheses);
    * `(t := (` ... `))` around every operand that is both a right and a left operand.

    Every operand is evaluated once, in source order, and `and` short-circuits exactly where the
    chain's implicit AND does. The link wrappers carry the probe (or mutation) text; the left
    operand of link i >= 1 is the temporary, named after the chain and operand index."""
    node = chain.node
    n = len(node.ops)
    operands = [node.left, *node.comparators]
    start = offsets.at(node.lineno, node.col_offset)
    end = offsets.at(node.end_lineno or 0, node.end_col_offset or 0)
    cuts = [start]
    for i in range(1, n):
        operand = operands[i]
        operand_end = offsets.at(operand.end_lineno or 0, operand.end_col_offset or 0)
        cuts.append(_operator_start(data, operand_end))
    cuts.append(end)
    wraps = [_Wrap(start, end, "(", ")", order)]
    order += 1
    for i in range(n):
        left = f"{temp}{i}__ " if i else ""
        joiner = " and " if i < n - 1 else ""
        wraps.append(
            _Wrap(cuts[i], cuts[i + 1], link_open[i] + left, link_close[i] + joiner, order)
        )
        order += 1
    for i in range(1, n):
        operand = operands[i]
        wraps.append(
            _Wrap(
                offsets.at(operand.lineno, operand.col_offset),
                offsets.at(operand.end_lineno or 0, operand.end_col_offset or 0),
                f"({temp}{i}__ := (",
                "))",
                order,
            )
        )
        order += 1
    return wraps


def rewrite_source(
    source: str,
    decisions: Sequence[Decision],
    k_of: Mapping[str, int],
    *,
    mutation: Mutation | None = None,
) -> RewriteResult:
    """Instrument `decisions` (all from this file) with probes, or - with `mutation` - produce a
    mutant that negates one condition and carries no probes. Decisions that cannot be traced are
    listed in `untraceable` and left unmodified."""
    if RUNTIME_NAME in source:
        raise Untraceable(f"source already mentions the reserved name {RUNTIME_NAME}")
    try:
        data = source.encode("utf-8")
        tree = ast.parse(source)
    except (SyntaxError, ValueError, UnicodeEncodeError) as exc:
        raise Untraceable(f"cannot parse source for rewriting: {exc}") from exc
    offsets = _Offsets(data)
    parents = _parents(tree)
    nodes_by_span: dict[Span, list[ast.expr]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.expr) and hasattr(node, "lineno"):
            nodes_by_span.setdefault(_span_of(node), []).append(node)

    result = RewriteResult(source=source)
    wraps: list[_Wrap] = []
    order = 0
    n_chains = 0
    for decision in sorted(decisions, key=lambda d: (d.span.start_line, d.span.start_col)):
        if mutation is not None and decision.id != mutation.decision_id:
            continue
        try:
            loc = _locate(decision, nodes_by_span, parents)
        except Untraceable as exc:
            result.untraceable[decision.id] = str(exc)
            if exc.code:
                result.untraceable_codes[decision.id] = exc.code
            continue
        if mutation is not None:
            positions = [p for p, c in enumerate(loc.cond_of_pos) if c == mutation.condition]
            if not positions:
                raise Untraceable(
                    f"decision {decision.id} has no condition {mutation.condition!r} to mutate"
                )
            negate = set(positions)
            in_chain: set[int] = set()
            for chain in loc.chains:
                links = range(chain.first, chain.first + len(chain.node.ops))
                in_chain.update(links)
                wraps.extend(
                    _chain_wraps(
                        data,
                        offsets,
                        chain,
                        f"{RUNTIME_NAME}c{n_chains}_",
                        ["(not (" if p in negate else "(" for p in links],
                        ["))" if p in negate else ")" for p in links],
                        order,
                    )
                )
                n_chains += 1
                order += 1 + 2 * len(chain.node.ops)
            for p in positions:
                if p in in_chain:
                    continue
                leaf = loc.leaves[p]
                wraps.append(
                    _Wrap(
                        offsets.at(leaf.lineno, leaf.col_offset),
                        offsets.at(leaf.end_lineno or 0, leaf.end_col_offset or 0),
                        "(not (",
                        "))",
                        order,
                    )
                )
                order += 1
            continue
        k = k_of[decision.id]
        suffix = "b" if loc.context == CONTEXT_BRANCH else "v"
        node = loc.node
        outcome_probe = "ovn" if loc.negated else f"o{suffix}"
        wraps.append(
            _Wrap(
                offsets.at(node.lineno, node.col_offset),
                offsets.at(node.end_lineno or 0, node.end_col_offset or 0),
                f"{RUNTIME_NAME}.{outcome_probe}({k}, (",
                "))",
                order,
            )
        )
        order += 1
        in_chain = set()
        for chain in loc.chains:
            links = range(chain.first, chain.first + len(chain.node.ops))
            in_chain.update(links)
            wraps.extend(
                _chain_wraps(
                    data,
                    offsets,
                    chain,
                    f"{RUNTIME_NAME}c{n_chains}_",
                    [f"{RUNTIME_NAME}.c{suffix}({k}, {p}, (" for p in links],
                    ["))"] * len(links),
                    order,
                )
            )
            n_chains += 1
            order += 1 + 2 * len(chain.node.ops)
        for p, leaf in enumerate(loc.leaves):
            if p in in_chain:
                continue
            wraps.append(
                _Wrap(
                    offsets.at(leaf.lineno, leaf.col_offset),
                    offsets.at(leaf.end_lineno or 0, leaf.end_col_offset or 0),
                    f"{RUNTIME_NAME}.c{suffix}({k}, {p}, (",
                    "))",
                    order,
                )
            )
            order += 1
        result.plans.append(
            DecisionPlan(
                k=k,
                decision_id=decision.id,
                path=decision.path,
                source_hash=decision.source_hash,
                context=loc.context,
                leaves=tuple(
                    loc.fold.leaf(p, loc.cond_of_pos[p], ast.unparse(leaf))
                    for p, leaf in enumerate(loc.leaves)
                ),
                tree=loc.tree,
                line_start=node.lineno,
                line_end=node.end_lineno or node.lineno,
            )
        )
    if not wraps:
        return result

    new_bytes = _apply(data, wraps)
    new_source = new_bytes.decode("utf-8")
    try:
        new_tree = ast.parse(new_source)
    except SyntaxError as exc:
        raise Untraceable(f"rewritten source does not parse: {exc}") from exc
    if mutation is None:
        stripped = ast.dump(strip_probes(new_tree))
        if stripped != ast.dump(tree):
            raise Untraceable(
                "structural check failed: removing the probes from the rewritten module does not "
                "give back the original syntax tree"
            )
    result.source = new_source
    return result
