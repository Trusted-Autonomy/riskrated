"""Go rewriter: splice probe calls into a Go file by text, and prove nothing else changed.

Not a tracer module (the leading underscore keeps it out of the auto-discovery): `langs/go.py` uses
it. It needs the optional ``go`` extra and reaches tree-sitter through the decision analyzer.

**The same reading as the analyzer.** The tracer must probe exactly the leaves the decision
analyzer counted, or the plan would not match the lock. So this module does not re-implement the
analyzer's tree walk: it subclasses the analyzer's extractor, records which tree-sitter node each
leaf came from, and re-checks the result against the lock (`source_hash`).

**What is spliced** (text only; no newline is added, so every line number is unchanged;
`rr_trace_rt` is a module the tracer adds to the sandbox copy's `go.mod`)::

    if a && b {                                                      // before
    if rr_trace_rt.E(7, func(rr_f *rr_trace_rt.F) bool { return rr_trace_rt.C(rr_f, 0, a) &&
        rr_trace_rt.C(rr_f, 1, b) }) {                               // after (one line)

The decision becomes a call that runs a closure; each condition is a call that returns its value.
`E` and `C` return their result unchanged, and a condition is evaluated exactly once, in order,
inside the closure, so `&&` and `||` still short-circuit. The evaluation state is the explicit
`*F` the closure receives, never a goroutine or thread local: evaluations on different goroutines,
nested ones and recursive ones can never merge. Two things are added outside the decisions: the
import (`; import rr_trace_rt "rr.invalid/rt"` on the package line) and, at the end of the file,
`var _ = rr_trace_rt.Loaded(k, ...)`, which tells the runtime the file was compiled in.

**A tagless switch's `case a, b:`** is one implicit-OR decision in the lock. It is rewritten as one
`case rr_trace_rt.E(k, func(..) bool { return C(.., a) || C(.., b) }):`, the commas replaced by
`||` (the only non-insertion edit; the list items must each be a single condition, or a `!` of
one), which has the same meaning: the guards are evaluated left to right until one is true.

**A boolean assigned, then tested.** ``ok := a && b`` followed by ``if ok {..}`` / ``return ok``
(or ``if ok := a && b; ok {..}``) is one merged decision in the lock. It is traced at the
assignment: the probes go on the initializer and the outcome probe records the value assigned,
which is exactly what the read sees (`&&`, `||` and `!` always give a `bool`). When the read is
``!ok`` the lock holds the negation, so the outcome is recorded negated and the stored value is
unchanged::

    bad := !rr_trace_rt.E(7, func(rr_f *rr_trace_rt.F) bool { return !(C(.., a) || C(.., b)) })

The analyzer's merge claim is not trusted: `_merged_negation` re-derives it from the source. The
read must be the very next statement of the same statement list (comments aside) and the first
thing that statement evaluates (the whole condition of an `if` that has no init statement, or the
first value of a `return`, under parentheses and `!`); the declaration is plain (`:=` or `var`, one
name, one value, directly in a function, outside any func literal); the name occurs exactly twice in
the function. Adjacency is the rule instead of "nothing that can leave in between" because almost
every Go statement can panic, and an assignment that panics before its read would record a vector
nobody tested.

**Self-check.** The instrumented text is parsed again; every probe call, the import and the
`Loaded` declaration are recognised and removed (an expression is replaced by its payload), and the
remaining token stream must equal the original's token for token. The set of probes found must be
exactly the set planned.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from riskrated.decisions import analyzer_go as ag
from riskrated.decisions.ir import Decision, Span
from riskrated.decisions.solver import DEFAULT_CONDITION_CAP
from riskrated.tracing.folding import Folding
from riskrated.tracing.plan import DecisionPlan, PosTree, RewriteResult, Untraceable

PKG = "rr_trace_rt"
FRAME = "rr_f"
IMPORT_PATH = "rr.invalid/rt"
TAINT = "side-effect"

# Method / function names (compared lower-case) that change state; a leaf that calls one is
# marked tainted. Prefixes cover families (`AddInt64`, `StoreUint32`, `ReadString`, ...).
# fmt: off
EFFECT_NAMES = frozenset(
    {
        "accept", "append", "close", "compareandswap", "dec", "decr", "delete", "done", "drain",
        "inc", "incr", "insert", "lock", "next", "pop", "push", "put", "recv", "receive",
        "remove", "reset", "scan", "seek", "send", "set", "swap", "take", "trylock",
        "tryrlock", "unlock", "wait",
    }
)
# fmt: on
EFFECT_PREFIXES = ("add", "store", "swap", "compareandswap", "read", "write", "set")

_COMMENTS = ag._COMMENTS
_PROBE_NAMES = frozenset({"C", "CT"})
_END_NOT = "end_not"
_END_LIST = "end_list"
_IMPORT = "import"
_LOADED = "loaded"
_COMMA = ",:,"
_JOINED = (
    "this decision was merged from two statements: a boolean assigned earlier is combined with "
    "other conditions here (or through a chain of such assignments), so its conditions are "
    "evaluated in two places and one vector is split between two evaluations, which one probe "
    "pair cannot record"
)
_TRACED_BLOCKS = frozenset(
    {"statement_list", "expression_case", "default_case", "communication_case", "type_case"}
)

Probe = tuple[str, int, int | None]


@dataclass(frozen=True, slots=True)
class _Insert:
    offset: int
    closer: bool
    text: bytes
    # openers at one offset go outermost first: longer range first, a decision before its leaf
    width: int = 0
    rank: int = 0
    skip: int = 0  # bytes of the original replaced (a comma of a case list)


class _Reader(ag._Extractor):
    """The analyzer's extractor, plus the node of every leaf it creates."""

    def __init__(self, source: str, path: str, condition_cap: int) -> None:
        super().__init__(source, path, condition_cap)
        self.leaf_nodes: dict[int, Any] = {}

    def _leaf(self, node: Any) -> ag._L:
        leaf = super()._leaf(node)
        self.leaf_nodes[id(leaf)] = node
        return leaf

    def pairs(self) -> list[tuple[Decision, ag._Raw]]:
        decisions = self.run()
        live = [r for r in self.all_raws if not r.dropped]
        live.sort(key=lambda r: (r.span.start_line, r.span.start_col, r.span.end_line))
        if len(live) != len(decisions):
            raise Untraceable("the analyzer's decisions could not be paired with its trees")
        return list(zip(decisions, live, strict=True))

    def offset(self, line: int, col: int) -> int:
        return int(self.line_starts[line - 1] + col)

    def span_range(self, span: Span) -> tuple[int, int]:
        return self.offset(span.start_line, span.start_col), self.offset(
            span.end_line, span.end_col
        )


def _text(src: bytes, node: Any) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _named(node: Any) -> list[Any]:
    return [c for c in node.named_children if c.type not in _COMMENTS]


def _walk_nodes(node: Any) -> Iterator[Any]:
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        stack.extend(reversed(cur.children))


# ---------------------------------------------------------------- what can be traced


def _function_of(reader: _Reader, node: Any) -> tuple[Any | None, bool]:
    """(the enclosing function or method declaration or None, whether any function body encloses
    the node: a package-level func literal is a body that runs when called, not at start)."""
    literal = False
    cur = reader.parents.get(node.id)
    while cur is not None:
        if cur.type in ("function_declaration", "method_declaration"):
            return cur, True
        literal = literal or cur.type == "func_literal"
        cur = reader.parents.get(cur.id)
    return None, literal


def _context_reason(reader: _Reader, node: Any) -> str | None:
    """Why the decision at `node` cannot be traced (it runs where no test can be named, or a probe
    cannot stand), or None."""
    fn, in_body = _function_of(reader, node)
    if not in_body:
        return (
            "a package-level initialiser: it runs when the program starts, before any test, so no "
            "test could be named for it"
        )
    if fn is not None:
        name_node = fn.child_by_field_name("name")
        name = _text(reader.src, name_node) if name_node is not None else ""
        if fn.type == "function_declaration" and name == "init":
            return "inside an init function: it runs at program start, before any test"
        if (
            fn.type == "function_declaration"
            and name == "TestMain"
            and reader.path.endswith("_test.go")
        ):
            return (
                "inside TestMain, which runs outside any one test (its setup and teardown "
                "belong to no test)"
            )
    for n in _walk_nodes(node):
        if n.type == "call_expression":
            callee = n.child_by_field_name("function")
            if callee is not None and callee.type == "identifier":
                if _text(reader.src, callee) == "recover":
                    return (
                        "a call to recover() inside the decision: the probe closure would add a "
                        "stack frame and recover() would stop working"
                    )
    return None


def _call_name(src: bytes, node: Any) -> str | None:
    fn = node.child_by_field_name("function")
    if fn is None:
        return None
    if fn.type == "selector_expression":
        fld = fn.child_by_field_name("field")
        return None if fld is None else _text(src, fld)
    if fn.type == "identifier":
        return _text(src, fn)
    return None


def _tainted(src: bytes, leaf: Any) -> bool:
    """Syntactic guess that evaluating this condition changes state. Purity of called functions is
    not known; only the shapes below are caught."""
    for n in _walk_nodes(leaf):
        t = n.type
        if t == "unary_expression":
            op = n.child_by_field_name("operator")
            if op is not None and op.type == "<-":
                return True
        elif t == "func_literal":
            body = n.child_by_field_name("body")
            stmts = [] if body is None else [c for c in _walk_statements(body)]
            if any(s.type != "return_statement" for s in stmts):
                return True
        elif t == "call_expression":
            name = _call_name(src, n)
            if name is not None:
                low = name.lower()
                if low in EFFECT_NAMES or low.startswith(EFFECT_PREFIXES):
                    return True
    return False


def _walk_statements(body: Any) -> Iterator[Any]:
    for c in body.named_children:
        if c.type == "statement_list":
            yield from (s for s in c.named_children if s.type not in _COMMENTS)
        elif c.type not in _COMMENTS:
            yield c


@dataclass(slots=True)
class _Prepared:
    decision: Decision
    start: int
    end: int
    leaves: list[tuple[ag._L, int, int, bool]]
    tree: PosTree
    cond_of: dict[str, str]
    fold: Folding
    negate: bool = False  # a merged boolean read as `!ok`: record the negated outcome
    commas: tuple[tuple[int, int], ...] = ()  # a case list: the comma tokens to replace by `||`


def _positions(tree: Any, counter: list[int]) -> PosTree:
    if isinstance(tree, ag._L):
        pos = counter[0]
        counter[0] += 1
        return ["c", pos]
    if isinstance(tree, ag._N):
        return ["not", _positions(tree.child, counter)]
    kids = [_positions(c, counter) for c in tree.children]
    return ["and" if isinstance(tree, ag._A) else "or", kids]


def _case_list(reader: _Reader, raw: ag._Raw) -> tuple[tuple[int, int], ...] | None:
    """The comma tokens of a tagless switch's `case a, b:` guard list (byte ranges), or None when
    the decision is not that shape."""
    node = raw.node
    parent = reader.parents.get(node.id)
    if (
        node.type != "expression_list"
        or parent is None
        or parent.type != "expression_case"
        or raw.form != "match-guard"
    ):
        return None
    return tuple((c.start_byte, c.end_byte) for c in node.children if c.type == ",")


def _is_condition(tree: Any) -> bool:
    """A single condition, or a `!` of one."""
    while isinstance(tree, ag._N):
        tree = tree.child
    return isinstance(tree, ag._L)


def _merged_negation(reader: _Reader, current: Decision, raw: ag._Raw) -> bool:
    """Prove, from the source alone, that the decision is `ok := <it>` (or `var ok = <it>`, or the
    init statement of an `if`) whose one read is the very next thing that runs, and return whether
    that read is negated (an odd number of `!`). Raises `Untraceable` with the specific reason
    otherwise. See the module docstring for the rule and why it is adjacency."""
    src, parents = reader.src, reader.parents
    if len(current.merged_from) != 1:
        raise Untraceable(_JOINED)
    rs, re_ = reader.span_range(current.merged_from[0])
    read = reader.root.descendant_for_byte_range(rs, re_)
    if read is None or read.type != "identifier" or (read.start_byte, read.end_byte) != (rs, re_):
        raise Untraceable(_JOINED)
    var = _text(src, read)
    root = raw.node

    # The decision is the whole initializer of a plain `:=` / `var` of one name.
    up = parents.get(root.id)
    while up is not None and up.type == "parenthesized_expression":
        up = parents.get(up.id)
    if up is None or up.type != "expression_list" or len(_named(up)) != 1:
        raise Untraceable(
            f"a boolean merged into this decision is not the single initializer of a `{var} := "
            "...` or `var {var} = ...`; no other assignment is followed"
        )
    spec = parents.get(up.id)
    if spec is not None and spec.type == "short_var_declaration":
        names = _named(spec.child_by_field_name("left"))
        stmt = spec
    elif spec is not None and spec.type == "var_spec":
        names = list(spec.children_by_field_name("name"))
        decl = parents.get(spec.id)
        if decl is None or decl.type != "var_declaration" or len(_named(decl)) != 1:
            raise Untraceable(f"`{var}` is declared in a grouped `var (...)` block; not followed")
        stmt = decl
    else:
        raise Untraceable(
            f"a boolean merged into this decision is not the initializer of a `{var} := ...` or "
            f"`var {var} = ...`; no other assignment is followed"
        )
    if len(names) != 1 or names[0].type != "identifier" or _text(src, names[0]) != var:
        raise Untraceable(f"`{var}` is not the one plain name bound by this declaration")

    container = parents.get(stmt.id)
    init_form = (
        container is not None
        and container.type == "if_statement"
        and container.child_by_field_name("initializer") == stmt
    )
    if not init_form and (container is None or container.type not in _TRACED_BLOCKS):
        raise Untraceable(
            f"`{var}` is not declared directly in a statement list (a loop or switch init "
            "statement, for example, is not followed)"
        )

    # The enclosing function: not a func literal, and the name occurs exactly twice in it.
    fn: Any = parents.get(stmt.id)
    while fn is not None and fn.type not in ("function_declaration", "method_declaration"):
        if fn.type == "func_literal":
            raise Untraceable(
                f"`{var}` is declared inside a func literal; data flow is not followed"
            )
        fn = parents.get(fn.id)
    if fn is None:
        raise Untraceable(f"`{var}` is not declared inside a function")
    for n in _walk_nodes(fn):
        if n.type == "identifier" and _text(src, n) == var and n != names[0] and n != read:
            raise Untraceable(
                f"`{var}` appears again at line {n.start_point[0] + 1}: only a binding and one "
                "read are followed, so the read may not see the value assigned"
            )

    # The read: the whole condition of an `if`, or the first value of a `return`, under
    # parentheses and `!`.
    slot, bangs = read, 0
    up = parents.get(slot.id)
    while up is not None:
        if up.type == "parenthesized_expression":
            slot = up
        elif reader._bang_operand(up) is not None:
            slot, bangs = up, bangs + 1
        else:
            break
        up = parents.get(slot.id)
    if up is None:
        raise Untraceable(f"the read of `{var}` is not part of a statement")
    first: Any
    if up.type == "if_statement" and up.child_by_field_name("condition") == slot:
        first = up
        if up.child_by_field_name("initializer") is not None and not init_form:
            raise Untraceable(
                f"the read of `{var}` is the condition of an `if` that has an init statement of "
                "its own, which runs between the assignment and the read"
            )
    elif up.type == "expression_list" and len(_named(up)) >= 1 and _named(up)[0] == slot:
        ret = parents.get(up.id)
        if ret is None or ret.type != "return_statement":
            raise Untraceable(
                f"the read of `{var}` is not the whole condition of an if or the first value of a "
                "return (a call argument, a case guard or a larger expression is not followed)"
            )
        first = ret
    elif up.type == "binary_expression" and reader._operator(up) in ("&&", "||"):
        raise Untraceable(
            f"the read of `{var}` is combined with another condition (`{var} && c`, or another "
            "boolean assigned from it), so the vector is split between two evaluations: " + _JOINED
        )
    else:
        raise Untraceable(
            f"the read of `{var}` is used as a {up.type.replace('_', ' ')}, not as the whole "
            "condition of an if or a returned value (a case guard, a loop condition and a call "
            "argument are not followed)"
        )

    if init_form:
        if first != container:
            raise Untraceable(
                f"the read of `{var}` is not the condition of the `if` whose init statement "
                "assigns it"
            )
    else:
        if container is None or parents.get(first.id) != container:
            raise Untraceable(
                f"the read of `{var}` sits inside another statement (an `else if`, a branch, a "
                "loop body or a nested block), so it may not run after every execution of the "
                "assignment"
            )
        siblings = container.children
        at = next(k for k, c in enumerate(siblings) if c == stmt)
        nxt = next(
            (
                c
                for c in siblings[at + 1 :]
                if c.type not in _COMMENTS and c.type not in (";", "empty_statement")
            ),
            None,
        )
        if nxt != first:
            raise Untraceable(
                f"the read of `{var}` is not the very next statement after its assignment: "
                "anything between them can panic or leave, and an assignment whose read never "
                "runs would record a vector nobody tested"
            )

    # The negation the analyzer folded into the lock is the one read here.
    lead, base = 0, root
    while (operand := reader._bang_operand(base)) is not None:
        lead, base = lead + 1, reader._peel(operand)
    depth, tree = 0, raw.tree
    while isinstance(tree, ag._N):
        depth, tree = depth + 1, tree.child
    if depth != lead + bangs % 2:
        raise Untraceable(
            f"the analyzer and the tracer read the negation of `{var}` differently; "
            "not traced at the assignment"
        )
    return bangs % 2 == 1


def _prepare(reader: _Reader, given: Decision, current: Decision, raw: ag._Raw) -> _Prepared:
    """Everything needed to splice one decision, or `Untraceable` with the reason."""
    if not given.analyzable:
        raise Untraceable(given.unanalyzable_reason or "the analyzer marked it unanalyzable")
    if len(given.merged_from) != len(current.merged_from):
        raise Untraceable(
            "the lock and the source disagree on whether an assigned boolean is merged into "
            "this decision"
        )
    if current.source_hash != given.source_hash:
        raise Untraceable("the decision in the source no longer matches the lock (source_hash)")
    start, end = reader.span_range(current.span)
    why = _context_reason(reader, raw.node)
    if why is not None:
        raise Untraceable(why)
    commas = _case_list(reader, raw)
    if commas is not None:
        children = raw.tree.children if isinstance(raw.tree, ag._O) else []
        if not children or not all(_is_condition(c) for c in children):
            raise Untraceable(
                "a `case a, b:` list with an item that is itself compound: the commas would have "
                "to become `||` inside an expression the rewrite cannot keep apart"
            )
    negate = _merged_negation(reader, current, raw) if current.merged_from else False
    leaves = ag._leaves(raw.tree)
    fold = Folding(given)
    if not fold.consistent():
        raise Untraceable("the folded-operand record does not match the lock's source_hash")
    by_norm = fold.by_text
    out: list[tuple[ag._L, int, int, bool]] = []
    cond_of: dict[str, str] = {}
    cursor = start
    for leaf in leaves:
        node = reader.leaf_nodes.get(id(leaf))
        if node is None:
            raise Untraceable("a condition's syntax node could not be located")
        ls, le = node.start_byte, node.end_byte
        if ls < cursor or le > end or ls >= le:
            raise Untraceable("conditions are not in source order inside the decision")
        cursor = le
        if leaf.norm not in by_norm:
            raise Untraceable("a condition of the decision is not in the lock")
        cond_of[leaf.norm] = by_norm[leaf.norm]
        out.append((leaf, ls, le, _tainted(reader.src, node)))
    return _Prepared(
        given, start, end, out, _positions(raw.tree, [0]), by_norm, fold, negate, commas or ()
    )


def _load(source: str, path: str) -> tuple[_Reader, dict[str, tuple[Decision, ag._Raw]]]:
    if PKG in source or FRAME in source:
        raise Untraceable(
            f"the file already uses the reserved name `{PKG}` or `{FRAME}`; refusing to rewrite"
        )
    try:
        reader = _Reader(source, path, DEFAULT_CONDITION_CAP)
        pairs = reader.pairs()
    except ag.ParseFailure as exc:
        raise Untraceable(str(exc)) from exc
    except RecursionError as exc:
        raise Untraceable("nesting too deep to rewrite (RecursionError)") from exc
    return reader, {d.id: (d, raw) for d, raw in pairs}


# ---------------------------------------------------------------- self-check


def _expr_probe(src: bytes, node: Any) -> tuple[Any, str, int, int | None] | None:
    """A probe call expression: (payload node, name, k, pos). Names: `C`, `CT` (pos is the
    condition's), `end` (an evaluation; pos None)."""
    if node.type != "call_expression":
        return None
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if fn is None or args is None or fn.type != "selector_expression":
        return None
    pkg, name = fn.child_by_field_name("operand"), fn.child_by_field_name("field")
    if pkg is None or name is None or pkg.type != "identifier" or _text(src, pkg) != PKG:
        return None
    kids = _named(args)
    label = _text(src, name)
    if label in _PROBE_NAMES and len(kids) == 3:
        frame, pos, payload = kids
        if (
            frame.type == "identifier"
            and _text(src, frame) == FRAME
            and pos.type == "int_literal"
            and _text(src, pos).isdigit()
        ):
            return payload, label, -1, int(_text(src, pos))
        return None
    if label == "E" and len(kids) == 2:
        number, closure = kids
        payload = _closure_payload(src, closure)
        if number.type == "int_literal" and _text(src, number).isdigit() and payload is not None:
            return payload, "end", int(_text(src, number)), None
    return None


def _closure_payload(src: bytes, node: Any) -> Any | None:
    """The expression of `func(rr_f *rr_trace_rt.F) bool { return <expr> }`, else None."""
    if node.type != "func_literal":
        return None
    params = node.child_by_field_name("parameters")
    result = node.child_by_field_name("result")
    body = node.child_by_field_name("body")
    if params is None or result is None or body is None:
        return None
    if result.type != "type_identifier" or _text(src, result) != "bool":
        return None
    if "".join(_text(src, params).split()) != f"({FRAME}*{PKG}.F)":
        return None
    stmts = list(_walk_statements(body))
    if len(stmts) != 1 or stmts[0].type != "return_statement":
        return None
    values = _named(stmts[0])
    if len(values) != 1 or values[0].type != "expression_list":
        return None
    exprs = _named(values[0])
    return exprs[0] if len(exprs) == 1 else None


def _negated_end(src: bytes, node: Any) -> tuple[Any, str, int, int | None] | None:
    """`!rr_trace_rt.E(k, func(..) bool { return !(payload) })` (the probe of a merged boolean
    read as `!ok`): (payload node, name, k, None)."""
    if node.type != "unary_expression":
        return None
    op = node.child_by_field_name("operator")
    operand = node.child_by_field_name("operand")
    if op is None or op.type != "!" or operand is None:
        return None
    found = _expr_probe(src, operand)
    if found is None or found[1] != "end":
        return None
    inner = found[0]
    if inner.type != "unary_expression":
        return None
    iop = inner.child_by_field_name("operator")
    iarg = inner.child_by_field_name("operand")
    if iop is None or iop.type != "!" or iarg is None or iarg.type != "parenthesized_expression":
        return None
    body = _named(iarg)
    if len(body) != 1:
        return None
    return body[0], _END_NOT, found[2], None


def _or_items(src: bytes, node: Any) -> list[Any]:
    """The items of a left-nested `a || b || c` chain (the rewritten case list)."""
    items: list[Any] = []
    while node.type == "binary_expression":
        op = node.child_by_field_name("operator")
        if op is None or op.type != "||":
            break
        items.append(node.child_by_field_name("right"))
        node = node.child_by_field_name("left")
    items.append(node)
    items.reverse()
    return items


def _import_probe(src: bytes, node: Any) -> bool:
    """`import rr_trace_rt "rr.invalid/rt"` (the import this rewrite adds)."""
    if node.type != "import_declaration":
        return False
    specs = [c for c in _named(node) if c.type == "import_spec"]
    if len(specs) != 1:
        return False
    name = specs[0].child_by_field_name("name")
    path = specs[0].child_by_field_name("path")
    return (
        name is not None
        and path is not None
        and _text(src, name) == PKG
        and _text(src, path) == f'"{IMPORT_PATH}"'
    )


def _loaded_probe(src: bytes, node: Any) -> list[int] | None:
    """`var _ = rr_trace_rt.Loaded(k, ...)`: the k list, or None."""
    if node.type != "var_declaration":
        return None
    specs = [c for c in _named(node) if c.type == "var_spec"]
    if len(specs) != 1:
        return None
    spec = specs[0]
    names = list(spec.children_by_field_name("name"))
    values = _named(spec.child_by_field_name("value")) if spec.child_by_field_name("value") else []
    if len(names) != 1 or _text(src, names[0]) != "_" or len(values) != 1:
        return None
    call = values[0]
    fn = call.child_by_field_name("function") if call.type == "call_expression" else None
    args = call.child_by_field_name("arguments") if fn is not None else None
    if fn is None or args is None or "".join(_text(src, fn).split()) != f"{PKG}.Loaded":
        return None
    kids = _named(args)
    if not kids or not all(k.type == "int_literal" and _text(src, k).isdigit() for k in kids):
        return None
    return [int(_text(src, k)) for k in kids]


def _flat(root: Any, src: bytes, list_ks: frozenset[int]) -> tuple[list[str], list[Probe]]:
    """Pre-order token stream of a tree with every probe removed, plus the probes found."""
    out: list[str] = []
    probes: list[Probe] = []
    stack: list[Any] = [root]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            out.append(item)
            continue
        node = item
        if node.type in _COMMENTS:
            continue
        if node.parent is not None and node.parent.type == "source_file":
            # the import this rewrite adds, with the `;` that separates it from the package line
            if _import_probe(src, node):
                probes.append((_IMPORT, 0, None))
                if out and out[-1] == ";:;":
                    out.pop()
                continue
            loaded = _loaded_probe(src, node)
            if loaded is not None:
                probes.extend((_LOADED, k, None) for k in loaded)
                continue
        found = _negated_end(src, node) or _expr_probe(src, node)
        if found is not None:
            payload, name, k, pos = found
            if name == "end" and k in list_ks:
                probes.append((_END_LIST, k, None))
                items = _or_items(src, payload)
                parts: list[Any] = []
                for i, it in enumerate(items):
                    if i:
                        parts.append(_COMMA)
                    parts.append(it)
                stack.extend(reversed(parts))
                continue
            probes.append((name, k, pos))
            stack.append(payload)
            continue
        if node.child_count == 0 or node.type in ag._ATOMIC:
            out.append(f"{node.type}:{_text(src, node)}")
            continue
        out.append(f"{node.type}(")
        stack.append(")")
        stack.extend(reversed(node.children))
    return out, probes


def _verify(
    original: bytes, rewritten: bytes, expected: list[Probe], list_ks: frozenset[int]
) -> str | None:
    """None when removing the probes from `rewritten` gives `original` and exactly the planned
    probes were found; else the reason."""
    parser = ag._parser()
    new_tree = parser.parse(rewritten)
    if new_tree.root_node.has_error or new_tree.root_node.is_missing:
        return "the instrumented file does not parse"
    old_tree = parser.parse(original)
    try:
        old_flat, _ = _flat(old_tree.root_node, original, frozenset())
        new_flat, probes = _flat(new_tree.root_node, rewritten, list_ks)
    except RecursionError:
        return "nesting too deep to verify"
    if old_flat != new_flat:
        return "removing the probes does not give back the original syntax tree"
    if sorted(probes, key=repr) != sorted(expected, key=repr):
        return "the probes found are not the probes planned"
    return None


# ---------------------------------------------------------------- splicing


def _splice(data: bytes, inserts: list[_Insert]) -> bytes:
    order = sorted(inserts, key=lambda i: (i.offset, not i.closer, -i.width, i.rank))
    out = bytearray()
    last = 0
    for ins in order:
        out += data[last : ins.offset]
        out += ins.text
        last = ins.offset + ins.skip
    out += data[last:]
    return bytes(out)


def _inserts(prep: _Prepared, k: int) -> tuple[list[_Insert], list[Probe]]:
    ins: list[_Insert] = []
    if prep.negate:
        probes: list[Probe] = [(_END_NOT, k, None)]
        head = f"!{PKG}.E({k}, func({FRAME} *{PKG}.F) bool {{ return !(".encode()
        tail = b") })"
    else:
        probes = [(_END_LIST if prep.commas else "end", k, None)]
        head = f"{PKG}.E({k}, func({FRAME} *{PKG}.F) bool {{ return ".encode()
        tail = b" })"
    ins.append(_Insert(prep.start, False, head, prep.end - prep.start, 0))
    ins.append(_Insert(prep.end, True, tail, 0, 1))  # after the closers of the leaves
    for lo, hi in prep.commas:
        ins.append(_Insert(lo, False, b" ||", 0, 2, hi - lo))
    for pos, (_leaf, ls, le, tainted) in enumerate(prep.leaves):
        name = "CT" if tainted else "C"
        probes.append((name, -1, pos))  # a condition probe does not carry its decision's k
        ins.append(_Insert(ls, False, f"{PKG}.{name}({FRAME}, {pos}, ".encode(), le - ls, 1))
        ins.append(_Insert(le, True, b")"))
    return ins, probes


def _package_end(reader: _Reader) -> int:
    for child in reader.root.children:
        if child.type == "package_clause":
            ident = next(c for c in child.children if c.type == "package_identifier")
            return int(ident.end_byte)
    raise Untraceable("no package clause")


def rewrite_source(
    source: str, decisions: Sequence[Decision], k_of: Mapping[str, int]
) -> RewriteResult:
    """Instrument `decisions` (all of one file). See the module docstring."""
    bom = source.startswith("﻿")
    result = RewriteResult(source=source)
    if not decisions:
        return result
    reader, found = _load(source, decisions[0].path)
    original = reader.src
    prepared: dict[str, _Prepared] = {}
    for d in decisions:
        hit = found.get(d.id)
        try:
            if hit is None:
                raise Untraceable("the decision is not in the current source")
            prepared[d.id] = _prepare(reader, d, hit[0], hit[1])
        except Untraceable as exc:
            result.untraceable[d.id] = str(exc)

    package_end = _package_end(reader)

    def build(ids: list[str]) -> tuple[bytes, list[Probe], frozenset[int]]:
        inserts: list[_Insert] = []
        expected: list[Probe] = []
        list_ks: set[int] = set()
        ks: list[int] = []
        for did in ids:
            k = k_of[did]
            more, probes = _inserts(prepared[did], k)
            inserts.extend(more)
            expected.extend(probes)
            ks.append(k)
            if prepared[did].commas:
                list_ks.add(k)
        inserts.append(_Insert(package_end, True, f'; import {PKG} "{IMPORT_PATH}"'.encode()))
        data = _splice(original, inserts)
        tail = b"" if data.endswith(b"\n") else b"\n"
        data += tail + f"var _ = {PKG}.Loaded({', '.join(map(str, sorted(ks)))})\n".encode()
        expected.append((_IMPORT, 0, None))
        expected.extend((_LOADED, k, None) for k in ks)
        return data, expected, frozenset(list_ks)

    ids = [d.id for d in decisions if d.id in prepared]
    data = original
    if ids:
        data, expected, list_ks = build(ids)
        problem = _verify(original, data, expected, list_ks)
        if problem is not None:
            # find the decisions whose probes do not verify alone, drop them, verify the rest
            for did in list(ids):
                one, exp, lks = build([did])
                why = _verify(original, one, exp, lks)
                if why is not None:
                    result.untraceable[did] = f"rewrite self-check failed: {why}"
                    ids.remove(did)
            if ids:
                data, expected, list_ks = build(ids)
                again = _verify(original, data, expected, list_ks)
                if again is not None:
                    raise Untraceable(f"rewrite self-check failed for the file: {again}")
            else:
                data = original
    for d in decisions:
        if d.id not in ids:
            continue
        prep = prepared[d.id]
        result.plans.append(
            DecisionPlan(
                k=k_of[d.id],
                decision_id=d.id,
                path=d.path,
                source_hash=d.source_hash,
                context=d.form,
                leaves=tuple(
                    prep.fold.leaf(pos, prep.cond_of[leaf.norm], leaf.text)
                    for pos, (leaf, _s, _e, _t) in enumerate(prep.leaves)
                ),
                tree=prep.tree,
                line_start=d.span.start_line,
                line_end=d.span.end_line,
            )
        )
    text = data.decode("utf-8")
    result.source = ("﻿" + text) if bom else text
    return result


def mutate_source(source: str, decision: Decision, condition: str) -> str:
    """`source` with every leaf of `decision` whose condition id is `condition` negated, no
    probes."""
    reader, found = _load(source, decision.path)
    hit = found.get(decision.id)
    if hit is None:
        raise Untraceable("the decision is not in the current source")
    prep = _prepare(reader, decision, hit[0], hit[1])
    if condition not in {c.id for c in decision.conditions}:
        raise Untraceable(f"{condition} is not a condition of {decision.id}")
    inserts: list[_Insert] = []
    for leaf, ls, le, _t in prep.leaves:
        if prep.cond_of[leaf.norm] == condition:
            inserts.append(_Insert(ls, False, b"!(", le - ls, 1))
            inserts.append(_Insert(le, True, b")"))
    data = _splice(reader.src, inserts)
    if ag._parser().parse(data).root_node.has_error:
        raise Untraceable("the mutant does not parse")
    text = data.decode("utf-8")
    return ("﻿" + text) if source.startswith("﻿") else text
