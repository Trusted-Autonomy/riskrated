"""Rust rewriter: splice probe calls into a Rust file by text, and prove nothing else changed.

Not a tracer module (the leading underscore keeps it out of the auto-discovery): `langs/rust.py`
uses it. It needs the optional ``rust`` extra and imports tree-sitter lazily, through the decision
analyzer, so this module imports without the extra.

**The same reading as the analyzer.** The tracer must probe exactly the leaves the decision
analyzer counted, or the plan would not match the lock. So this module does not re-implement the
analyzer's tree walk: it subclasses the analyzer's extractor, records which tree-sitter node each
leaf came from and which parsed tree (the file or a re-parsed macro argument) it lives in, and
re-checks the result against the lock (`source_hash`).

**What is spliced** (text only; no newline, no parenthesis added; `rr_trace_rt` is a path
dependency the tracer adds to the sandbox copy of the package)::

    if a && b {                                    // before
    if ::rr_trace_rt::end(::rr_trace_rt::begin(7),
           ::rr_trace_rt::cond(7, 0, a) && ::rr_trace_rt::cond(7, 1, b)) {    // after

(one line in the file). Probes are *calls*, not blocks with `let`: a call argument keeps the
temporaries of the condition alive exactly as long as before (a `RefCell` borrow taken by the left
operand is still held while the right operand runs, a `MutexGuard` is still dropped at the end of
the enclosing statement), which a `{ let v = cond; ...; v }` block would change. `cond` and `end`
return their argument unchanged; `begin` returns a guard whose drop (a panic, `?`, `return`,
`break` or `continue` inside the decision) discards the evaluation instead of recording it.

**A boolean assigned, then tested.** `let ok = a && b;` followed by `if ok {..}` is one merged
decision in the lock. It is traced at the assignment: the probes go on the initializer and the
outcome probe records the value assigned, which is exactly what the read sees (`&&`, `||` and `!`
are always `bool` in Rust, so nothing about the type needs proving). When the read is `!ok` the lock
holds the negation, so the outcome is recorded negated and the stored value is unchanged::

    let bad = !::rr_trace_rt::end(::rr_trace_rt::begin(7), !(::rr_trace_rt::cond(7, 0, a) || ...));

The runtime and its pin are untouched. Unlike the other shapes, the analyzer's merge claim is not
trusted: `_merged_negation` re-derives it from the source. The read must be the very next statement
of the same block (comments and empty `;` statements aside) and the first thing that statement
evaluates: the whole condition of an `if` or `while`, or the whole value of a `return` or of the
tail of the function body, under parentheses and `!`; the `let` is plain (no `mut`, no `else`, no
pattern), directly in a block of a function, outside any closure; the name occurs exactly twice in
the function (the binding and the read, counting macro tokens, shorthand fields and `{name}` in
format strings). Adjacency is the rule instead of "nothing that can leave in between" because
almost every Rust statement can panic (indexing, overflow, `unwrap`, any call, `assert!`), and an
assignment that panics before its read would record a vector nobody tested; a run of inert
statements is not worth the proof. A `?`, `return`, `break`, `continue` or panic inside the
initializer itself is handled by the `begin` guard as for any decision.

**Self-check.** The instrumented text is parsed again; every probe call is recognised and removed
(an expression is replaced by its payload; in a macro argument the flat tokens are replaced), and
the remaining tree must equal the original tree token for token. The set of probes found must be
exactly the set planned; a negated end probe is recognised only as the full `!end(begin(k), !(..))`
shape and is a different planned probe (`end_not`) from the plain one.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from riskrated.decisions import analyzer_rust as ar
from riskrated.decisions.ir import Decision, Span
from riskrated.decisions.solver import DEFAULT_CONDITION_CAP
from riskrated.tracing.folding import Folding
from riskrated.tracing.plan import DecisionPlan, PosTree, RewriteResult, Untraceable

CRATE = "rr_trace_rt"
_PROBES = frozenset({"cond", "cond_t", "end"})
_BEGIN = "begin"
TAINT = "side-effect"

# method / function names that change state; a leaf that calls one is marked tainted
# fmt: off
EFFECT_NAMES = frozenset(
    {
        "advance_by", "append", "borrow_mut", "clear", "compare_exchange",
        "compare_exchange_weak", "dedup", "drain", "entry", "extend", "fetch_add", "fetch_and",
        "fetch_max", "fetch_min", "fetch_nand", "fetch_or", "fetch_sub", "fetch_update",
        "fetch_xor", "first_mut", "get_mut", "get_or_insert", "get_or_insert_with", "insert",
        "iter_mut", "last_mut", "next", "next_back", "nth", "pop", "pop_back", "pop_front",
        "push", "push_back", "push_front", "push_str", "read", "read_line", "read_to_string",
        "recv", "remove", "replace", "resize", "retain", "reverse", "send", "set", "sort",
        "split_off", "store", "swap", "take", "truncate", "try_recv", "write", "write_all",
    }
)
# fmt: on
# macros whose expansion cannot change state or the control flow of the surrounding code
# fmt: off
PURE_MACROS = frozenset(
    {
        "assert", "assert_eq", "assert_ne", "cfg", "column", "concat", "debug_assert",
        "debug_assert_eq", "debug_assert_ne", "env", "file", "format", "line", "matches",
        "module_path", "option_env", "stringify", "vec",
    }
)
# fmt: on
_SKIP_INTO = frozenset({"closure_expression", "async_block", "function_item"})
_CONST_ITEMS = frozenset({"const_item", "static_item", "const_block", "const_parameter"})
_COMMENTS = frozenset({"line_comment", "block_comment"})
_STATEMENTS = frozenset({"let_declaration", "expression_statement", "empty_statement"})
_END_NOT = "end_not"
_JOINED = (
    "this decision was merged from two statements: a boolean assigned earlier is combined with "
    "other conditions here (or through a chain of such assignments), so its conditions are "
    "evaluated in two places and one vector is split between two evaluations, which one probe "
    "pair cannot record"
)


@dataclass(frozen=True, slots=True)
class _Insert:
    offset: int
    closer: bool
    text: bytes
    # openers at one offset go outermost first: longer range first, a decision before its leaf
    width: int = 0
    rank: int = 0


class _Reader(ar._Extractor):
    """The analyzer's extractor, plus the node and parsed tree of every leaf it creates."""

    def __init__(self, source: str, path: str, condition_cap: int) -> None:
        super().__init__(source, path, condition_cap)
        if self.stripped:
            # The analyzer read this file with attributes blanked (a grammar gap). Rewriting
            # would splice into the blanked text and drop them from the program under test.
            first = self.stripped[0]
            raise ar.ParseFailure(
                f"{path}: line {first.line}: attribute {first.text} on a struct-pattern field "
                "is not read by the Rust grammar (parser gap), so the file cannot be rewritten "
                "faithfully for tracing; leave the file out of the traced scan or restructure "
                "the pattern"
            )
        self.leaf_info: dict[int, tuple[ar._L, Any, ar._Cx]] = {}
        self.raw_cx: dict[int, ar._Cx] = {}

    def _leaf(self, node: Any) -> ar._L:
        leaf = super()._leaf(node)
        self.leaf_info[id(leaf)] = (leaf, node, self.cx)
        return leaf

    def _register(self, raw: ar._Raw, scope: ar._Scope, parent: Any) -> None:
        self.raw_cx[id(raw)] = self.cx
        super()._register(raw, scope, parent)

    def pairs(self) -> list[tuple[Decision, ar._Raw]]:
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


def _text(cx: ar._Cx, node: Any) -> str:
    return str(cx.src[node.start_byte : node.end_byte].decode("utf-8", errors="replace"))


def _named(node: Any) -> list[Any]:
    return [c for c in node.named_children if c.type not in _COMMENTS]


# ---------------------------------------------------------------- what can be traced


def _const_reason(reader: _Reader, start: int, end: int) -> str | None:
    """Why the decision sits in a const context (a probe call is not `const`), or None."""
    cx = reader.main
    node = reader.root.descendant_for_byte_range(start, end)
    prev = None
    while node is not None:
        t = node.type
        if t == "function_item":
            if any(
                c.type == "function_modifiers" and any(m.type == "const" for m in c.children)
                for c in node.children
            ):
                return "inside a `const fn` (a probe call is not const)"
            return None
        field = cx.fields.get(prev.id) if prev is not None else None
        if t in _CONST_ITEMS or t == "type_arguments":
            return "inside a const context (const/static item, const block or const generic)"
        if t == "enum_variant" and field == "value":
            return "inside an enum discriminant (a const context)"
        if t in ("array_expression", "array_type") and field == "length":
            return "inside an array length (a const context)"
        prev, node = node, cx.parents.get(node.id)
    return None


def _walk_nodes(node: Any) -> Iterator[Any]:
    """Every node below `node`, not entering closures, async blocks or nested fn items."""
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        if cur is not node and cur.type in _SKIP_INTO:
            continue
        stack.extend(reversed(cur.children))


def _has_await(cx: ar._Cx, root: Any) -> bool:
    for n in _walk_nodes(root):
        if n.type == "await_expression":
            return True
        if n.child_count == 0 and _text(cx, n) in ("await", "yield"):
            return True
    return False


def _call_name(cx: ar._Cx, node: Any) -> str | None:
    if node.type == "method_call_expression":
        name = node.child_by_field_name("name")
        return None if name is None else _text(cx, name)
    if node.type == "call_expression":
        fn = node.child_by_field_name("function")
        if fn is None:
            return None
        if fn.type == "field_expression":
            fn = fn.child_by_field_name("field") or fn
        elif fn.type == "scoped_identifier":
            fn = fn.child_by_field_name("name") or fn
        return _text(cx, fn)
    return None


def _macro_name(cx: ar._Cx, node: Any) -> str:
    macro = node.child_by_field_name("macro")
    if macro is None:
        return "?"
    if macro.type == "scoped_identifier":
        name = macro.child_by_field_name("name")
        if name is not None:
            return _text(cx, name)
    return _text(cx, macro)


def _tainted(cx: ar._Cx, leaf: Any) -> bool:
    """Syntactic guess that evaluating this condition changes state. Purity of called functions is
    not known; only the shapes below are caught."""
    for n in _walk_nodes(leaf):
        t = n.type
        if t in ("assignment_expression", "compound_assignment_expr", "unsafe_block"):
            return True
        if t in ("loop_expression", "while_expression", "for_expression"):
            return True
        if t == "reference_expression" and any(c.type == "mutable_specifier" for c in n.children):
            return True
        if t == "block" and any(c.type in _STATEMENTS for c in n.named_children):
            return True
        if t == "macro_invocation" and _macro_name(cx, n) not in PURE_MACROS:
            return True
        if t in ("method_call_expression", "call_expression") and _call_name(cx, n) in EFFECT_NAMES:
            return True
    return False


@dataclass(slots=True)
class _Prepared:
    decision: Decision
    start: int
    end: int
    leaves: list[tuple[ar._L, int, int, bool]]
    tree: PosTree
    cond_of: dict[str, str]
    fold: Folding
    negate: bool = False  # a merged boolean read as `!ok`: record the negated outcome


def _positions(tree: Any, counter: list[int]) -> PosTree:
    if isinstance(tree, ar._L):
        pos = counter[0]
        counter[0] += 1
        return ["c", pos]
    if isinstance(tree, ar._N):
        return ["not", _positions(tree.child, counter)]
    kids = [_positions(c, counter) for c in tree.children]
    return ["and" if isinstance(tree, ar._A) else "or", kids]


def _bare(name: str) -> str:
    """An identifier without the `r#` of a raw identifier (`r#ok` is the name `ok`)."""
    return name[2:] if name.startswith("r#") else name


def _merged_negation(reader: _Reader, current: Decision, raw: Any, start: int, end: int) -> bool:
    """Prove, from the source alone, that the decision at [start, end) is `let ok = <it>;` whose
    one read is the very next thing that runs, and return whether that read is negated (an odd
    number of `!`). Raises `Untraceable` with the specific reason otherwise. See the module
    docstring for the rule and why it is adjacency."""
    cx = reader.main
    parents = cx.parents
    if len(current.merged_from) != 1:
        raise Untraceable(_JOINED)
    rs, re_ = reader.span_range(current.merged_from[0])
    read = reader.root.descendant_for_byte_range(rs, re_)
    if read is None or read.type != "identifier" or (read.start_byte, read.end_byte) != (rs, re_):
        raise Untraceable(_JOINED)
    var = _bare(_text(cx, read))
    root = reader.root.descendant_for_byte_range(start, end)
    if root is None or (root.start_byte, root.end_byte) != (start, end):
        raise Untraceable("the decision's expression was not found at its locked position")

    # The decision is the whole initializer of a plain `let ok = ...;` directly in a block.
    cur, up = root, parents.get(root.id)
    while up is not None and up.type == "parenthesized_expression":
        cur, up = up, parents.get(up.id)
    if up is None or up.type != "let_declaration" or up.child_by_field_name("value") != cur:
        raise Untraceable(
            f"a boolean merged into this decision is not the initializer of a `let {var} = ...;`; "
            "no other assignment is followed"
        )
    decl = up
    pat = decl.child_by_field_name("pattern")
    if (
        pat is None
        or pat.type != "identifier"
        or _bare(_text(cx, pat)) != var
        or decl.child_by_field_name("alternative") is not None
    ):
        raise Untraceable(
            f"`{var}` is not a plain name bound by this `let` (no pattern, no `else`)"
        )
    if any(c.type == "mutable_specifier" for c in decl.children):
        raise Untraceable(
            f"`{var}` is declared `let mut`: it could be changed between the assignment and the "
            "read, so the read may not see the value assigned"
        )
    block = parents.get(decl.id)
    if block is None or block.type != "block":
        raise Untraceable(f"`{var}` is not declared directly in a block")

    # The statement after the assignment (comments and empty statements aside) holds the read.
    siblings = block.children
    at = next(k for k, c in enumerate(siblings) if c == decl)
    nxt = next(
        (c for c in siblings[at + 1 :] if c.type not in _COMMENTS and c.type != "empty_statement"),
        None,
    )
    if nxt is None or nxt.type == "}":
        raise Untraceable(f"the read of `{var}` does not follow its assignment in the block")

    # The read is the first thing evaluated: the whole condition of an `if` / `while`, or the
    # whole value of a `return` or of the function body, under parentheses and `!`.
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
    kind = up.type
    if (
        kind in ("if_expression", "while_expression")
        and up.child_by_field_name("condition") == slot
    ):
        first = up
    elif kind == "return_expression":
        first = up
    elif kind == "block" and up == block:
        tail = parents.get(block.id)
        if tail is None or tail.type != "function_item":
            raise Untraceable(
                f"the read of `{var}` is the value of a block that is not a function body"
            )
        first = slot
    elif kind in ("binary_expression", "let_condition", "let_chain"):
        raise Untraceable(
            f"the read of `{var}` is combined with another condition (`{var} && c`, a let chain "
            "or another boolean assigned from it), so the vector is split between two "
            "evaluations: " + _JOINED
        )
    else:
        raise Untraceable(
            f"the read of `{var}` is used as a {kind.replace('_', ' ')}, not as the whole "
            "condition of an if or while or as a returned value (a match guard, an assert! "
            "and a call argument are not followed)"
        )
    stmt = first
    while True:
        up = parents.get(stmt.id)
        if up is None:
            raise Untraceable(f"the read of `{var}` is not part of a statement")
        if up.type in ("parenthesized_expression", "return_expression"):
            stmt = up
        elif up.type == "expression_statement" or (
            up.type == "let_declaration"
            and up.child_by_field_name("value") == stmt
            and up.child_by_field_name("alternative") is None
        ):
            stmt = up
            break
        elif up == block:
            break
        else:
            raise Untraceable(
                f"the read of `{var}` sits inside another statement (an `else`, a branch, a loop "
                "body, a nested block or a larger expression), so it may not run after every "
                "execution of the assignment"
            )
    if parents.get(stmt.id) != block:
        raise Untraceable(
            f"the read of `{var}` sits inside another statement (an `else`, a branch, a loop "
            "body or a nested block), so it may not run after every execution of the assignment"
        )
    if stmt != nxt:
        raise Untraceable(
            f"the read of `{var}` is not the very next statement after its assignment: anything "
            "between them can panic or leave, and an assignment whose read never runs would "
            "record a vector nobody tested"
        )

    # The name is used exactly twice in the function: the binding and this read.
    fn = parents.get(block.id)
    while fn is not None and fn.type != "function_item":
        if fn.type == "closure_expression":
            raise Untraceable(f"`{var}` is declared inside a closure; data flow is not followed")
        fn = parents.get(fn.id)
    if fn is None:
        raise Untraceable(f"`{var}` is not declared inside a function")
    in_format = re.compile(r"\{\s*" + re.escape(var) + r"\s*[}:]")
    stack = [fn]
    while stack:
        node = stack.pop()
        if node.type in ("identifier", "shorthand_field_identifier"):
            if _bare(_text(cx, node)) == var and node != pat and node != read:
                raise Untraceable(
                    f"`{var}` appears again at line {node.start_point[0] + 1}: only a binding "
                    "and one read are followed, so the read may not see the value assigned"
                )
        elif node.type in ("string_literal", "raw_string_literal") and in_format.search(
            _text(cx, node)
        ):
            raise Untraceable(
                f"`{var}` is read inside a format string at line {node.start_point[0] + 1}"
            )
        stack.extend(node.children)

    # The negation the analyzer folded into the lock is the one read here.
    lead, base = 0, root
    while (operand := reader._bang_operand(base)) is not None:
        lead, base = lead + 1, reader._peel(operand)
    depth, tree = 0, raw.tree
    while isinstance(tree, ar._N):
        depth, tree = depth + 1, tree.child
    if depth != lead + bangs % 2:
        raise Untraceable(
            f"the analyzer and the tracer read the negation of `{var}` differently; "
            "not traced at the assignment"
        )
    return bangs % 2 == 1


def _prepare(reader: _Reader, given: Decision, current: Decision, raw: Any) -> _Prepared:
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
    if raw.let:
        raise Untraceable(
            "a `let` chain: its bindings cannot be wrapped and a failed `let` has no boolean "
            "value to observe"
        )
    if raw.bit:
        raise Untraceable(
            "a non-short-circuit `&` / `|` decision: both operands are always evaluated, which "
            "the shared gate's short-circuit replay would reject"
        )
    start, end = reader.span_range(current.span)
    why = _const_reason(reader, start, end)
    if why is not None:
        raise Untraceable(why)
    cx = reader.raw_cx[id(raw)]
    if _has_await(cx, raw.node):
        raise Untraceable(
            "an `.await` inside the decision: the evaluation would span a suspension point, "
            "where the per-thread evaluation frame is not safe"
        )
    negate = _merged_negation(reader, current, raw, start, end) if current.merged_from else False
    leaves = ar._leaves(raw.tree)
    fold = Folding(given)
    if not fold.consistent():
        raise Untraceable("the folded-operand record does not match the lock's source_hash")
    by_norm = fold.by_text
    out: list[tuple[ar._L, int, int, bool]] = []
    cond_of: dict[str, str] = {}
    cursor = start
    for leaf in leaves:
        info = reader.leaf_info.get(id(leaf))
        if info is None:
            raise Untraceable("a condition's syntax node could not be located")
        _, node, lcx = info
        ls, le = node.start_byte + lcx.shift, node.end_byte + lcx.shift
        if ls < cursor or le > end or ls >= le:
            raise Untraceable("conditions are not in source order inside the decision")
        cursor = le
        if leaf.norm not in by_norm:
            raise Untraceable("a condition of the decision is not in the lock")
        cond_of[leaf.norm] = by_norm[leaf.norm]
        out.append((leaf, ls, le, _tainted(lcx, node)))
    return _Prepared(given, start, end, out, _positions(raw.tree, [0]), by_norm, fold, negate)


def _load(source: str, path: str) -> tuple[_Reader, dict[str, tuple[Decision, Any]]]:
    if CRATE in source or "__rr_" in source:
        raise Untraceable(
            f"the file already uses the reserved name `{CRATE}` or `__rr_`; refusing to rewrite"
        )
    try:
        reader = _Reader(source, path, DEFAULT_CONDITION_CAP)
        pairs = reader.pairs()
    except ar.ParseFailure as exc:
        raise Untraceable(str(exc)) from exc
    except RecursionError as exc:
        raise Untraceable("nesting too deep to rewrite (RecursionError)") from exc
    return reader, {d.id: (d, raw) for d, raw in pairs}


# ---------------------------------------------------------------- self-check


def _probe_at(cx: Any, kids: list[Any]) -> tuple[int, str, int, list[Any]] | None:
    """`:: rr_trace_rt :: <name> ( ... )` at the start of a flat token list: (tokens used, name,
    k, payload tokens)."""
    if len(kids) < 5:
        return None
    a, b, c, d, tt = kids[:5]
    if (
        a.type != "::"
        or b.type != "identifier"
        or _text(cx, b) != CRATE
        or c.type != "::"
        or d.type != "identifier"
        or tt.type != "token_tree"
    ):
        return None
    name = _text(cx, d)
    inner = tt.children
    if name in ("cond", "cond_t") and len(inner) >= 7:
        types = [x.type for x in inner[1:5]]
        if types == ["integer_literal", ",", "integer_literal", ","]:
            return 5, name, int(_text(cx, inner[1])), list(inner[5:-1])
    if name == "end" and len(inner) >= 9:
        head = inner[1:7]
        if [x.type for x in head] == [
            "::",
            "identifier",
            "::",
            "identifier",
            "token_tree",
            ",",
        ] and (_text(cx, head[1]) == CRATE and _text(cx, head[3]) == _BEGIN):
            k_tt = head[4].children
            if len(k_tt) == 3 and k_tt[1].type == "integer_literal":
                return 5, name, int(_text(cx, k_tt[1])), list(inner[7:-1])
    return None


def _expr_probe(cx: Any, node: Any) -> tuple[Any, str, int, int | None] | None:
    """A probe call expression: (payload node, name, k, pos)."""
    if node.type != "call_expression":
        return None
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if fn is None or args is None:
        return None
    text = "".join(_text(cx, fn).split())
    prefix = f"::{CRATE}::"
    if not text.startswith(prefix):
        return None
    name = text[len(prefix) :]
    kids = _named(args)
    if name in ("cond", "cond_t") and len(kids) == 3:
        if kids[0].type == "integer_literal" and kids[1].type == "integer_literal":
            return kids[2], name, int(_text(cx, kids[0])), int(_text(cx, kids[1]))
    if name == "end" and len(kids) == 2 and kids[0].type == "call_expression":
        inner = kids[0]
        ifn = inner.child_by_field_name("function")
        iargs = inner.child_by_field_name("arguments")
        if ifn is not None and iargs is not None:
            ia = _named(iargs)
            if "".join(_text(cx, ifn).split()) == f"::{CRATE}::{_BEGIN}" and len(ia) == 1:
                if ia[0].type == "integer_literal":
                    return kids[1], name, int(_text(cx, ia[0])), None
    return None


def _negated_end(cx: Any, node: Any) -> tuple[Any, str, int, int | None] | None:
    """`!::rr_trace_rt::end(::rr_trace_rt::begin(k), !(payload))` (the probe of a merged boolean
    read as `!ok`): (payload node, name, k, None)."""
    if node.type != "unary_expression" or node.children[0].type != "!":
        return None
    outer = _named(node)
    if len(outer) != 1:
        return None
    found = _expr_probe(cx, outer[0])
    if found is None or found[1] != "end":
        return None
    inner = found[0]
    if inner.type != "unary_expression" or inner.children[0].type != "!":
        return None
    parens = _named(inner)
    if len(parens) != 1 or parens[0].type != "parenthesized_expression":
        return None
    body = _named(parens[0])
    if len(body) != 1:
        return None
    return body[0], _END_NOT, found[2], None


def _flat(root: Any, src: bytes) -> tuple[list[str], list[tuple[str, int, int | None]]]:
    """Pre-order token and shape stream of a tree with every probe removed, plus the probes."""
    cx = ar._Cx(src, 0, {}, {})
    out: list[str] = []
    probes: list[tuple[str, int, int | None]] = []
    stack: list[Any] = [root]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            out.append(item)
            continue
        node = item
        if node.type in _COMMENTS:
            continue
        found = _negated_end(cx, node) or _expr_probe(cx, node)
        if found is not None:
            payload, name, k, pos = found
            probes.append((name, k, pos))
            stack.append(payload)
            continue
        if node.child_count == 0 or node.type in ar._ATOMIC:
            out.append(f"{node.type}:{_text(cx, node)}")
            continue
        kids: list[Any] = list(node.children)
        if node.type == "token_tree":
            kids, found_tokens = _strip_tokens(cx, kids)
            probes.extend(found_tokens)
        out.append(f"{node.type}(")
        stack.append(")")
        stack.extend(reversed(kids))
    return out, probes


def _strip_tokens(cx: Any, kids: list[Any]) -> tuple[list[Any], list[tuple[str, int, int | None]]]:
    """A macro token tree's children with every flat probe call replaced by its payload tokens."""
    rest = list(kids)
    out: list[Any] = []
    found: list[tuple[str, int, int | None]] = []
    while rest:
        m = _probe_at(cx, rest)
        if m is None:
            out.append(rest.pop(0))
            continue
        used, name, k, payload = m
        pos: int | None = None
        if name != "end":
            # `pos` is the third token of the argument list: `( k , pos , ...`
            pos = int(_text(cx, rest[4].children[3]))
        found.append((name, k, pos))
        rest = payload + rest[used:]
    return out, found


def _verify(
    original: bytes, rewritten: bytes, expected: list[tuple[str, int, int | None]]
) -> str | None:
    """None when removing the probes from `rewritten` gives `original` and exactly the planned
    probes were found; else the reason."""
    parser = ar._parser()
    new_tree = parser.parse(rewritten)
    if new_tree.root_node.has_error or new_tree.root_node.is_missing:
        return "the instrumented file does not parse"
    old_tree = parser.parse(original)
    try:
        old_flat, _ = _flat(old_tree.root_node, original)
        new_flat, probes = _flat(new_tree.root_node, rewritten)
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
        last = ins.offset
    out += data[last:]
    return bytes(out)


def _inserts(prep: _Prepared, k: int) -> tuple[list[_Insert], list[tuple[str, int, int | None]]]:
    ins: list[_Insert] = []
    if prep.negate:
        probes: list[tuple[str, int, int | None]] = [(_END_NOT, k, None)]
        head = f"!::{CRATE}::end(::{CRATE}::begin({k}), !(".encode()
        tail = b"))"
    else:
        probes = [("end", k, None)]
        head = f"::{CRATE}::end(::{CRATE}::begin({k}), ".encode()
        tail = b")"
    ins.append(_Insert(prep.start, False, head, prep.end - prep.start, 0))
    ins.append(_Insert(prep.end, True, tail))
    for pos, (_leaf, ls, le, tainted) in enumerate(prep.leaves):
        name = "cond_t" if tainted else "cond"
        probes.append((name, k, pos))
        ins.append(_Insert(ls, False, f"::{CRATE}::{name}({k}, {pos}, ".encode(), le - ls, 1))
        ins.append(_Insert(le, True, b")"))
    return ins, probes


def rewrite_source(
    source: str, decisions: Sequence[Decision], k_of: Mapping[str, int]
) -> RewriteResult:
    """Instrument `decisions` (all of one file). See the module docstring."""
    bom = source.startswith("﻿")
    result = RewriteResult(source=source)
    if not decisions:
        return result
    reader, found = _load(source, decisions[0].path)
    original = reader.cx.src
    prepared: dict[str, _Prepared] = {}
    for d in decisions:
        hit = found.get(d.id)
        try:
            if hit is None:
                raise Untraceable("the decision is not in the current source")
            prepared[d.id] = _prepare(reader, d, hit[0], hit[1])
        except Untraceable as exc:
            result.untraceable[d.id] = str(exc)

    def build(ids: list[str]) -> tuple[bytes, list[tuple[str, int, int | None]]]:
        inserts: list[_Insert] = []
        expected: list[tuple[str, int, int | None]] = []
        for did in ids:
            more, probes = _inserts(prepared[did], k_of[did])
            inserts.extend(more)
            expected.extend(probes)
        return _splice(original, inserts), expected

    ids = [d.id for d in decisions if d.id in prepared]
    data, expected = build(ids)
    problem = _verify(original, data, expected) if ids else None
    if problem is not None:
        # find the decisions whose probes do not verify alone, drop them, and verify the rest
        for did in list(ids):
            one, exp = build([did])
            why = _verify(original, one, exp)
            if why is not None:
                result.untraceable[did] = f"rewrite self-check failed: {why}"
                ids.remove(did)
        data, expected = build(ids)
        if ids:
            again = _verify(original, data, expected)
            if again is not None:
                raise Untraceable(f"rewrite self-check failed for the file: {again}")
    for d in decisions:
        if d.id not in ids:
            continue
        prep = prepared[d.id]
        k = k_of[d.id]
        result.plans.append(
            DecisionPlan(
                k=k,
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
    data = _splice(reader.cx.src, inserts)
    if ar._parser().parse(data).root_node.has_error:
        raise Untraceable("the mutant does not parse")
    text = data.decode("utf-8")
    return ("﻿" + text) if source.startswith("﻿") else text
