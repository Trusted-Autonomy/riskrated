"""The Kotlin tracer: probes spliced into the source, JUnit 5 tests run by Gradle (or Maven).

A decision `a && (b || c)` becomes
`rrtrace.Rr.e(rrtrace.Rr.s(K), rrtrace.Rr.c(K, 0, a) && (rrtrace.Rr.c(K, 1, b) || rrtrace.Rr.c(K, 2,
c)))`, the same calls as the Java tracer (`langs/java.py`), into the same runtime class
`rrtrace.Rr` (Java source that the Kotlin plugin of the build compiles with the project). Each
leaf is wrapped by `c`, which returns its argument unchanged, so short-circuit order and count are
Kotlin's own. No line break, import or lambda is added.

What the tracer reads for itself, never from the analyzer's say-so: the expression tree
(parentheses, `!`, `&&`, `||`), each leaf's text against the lock's condition ids, the hash of the
rebuilt expression against `source_hash`, and, for a boolean assigned and read later, a proof of the
shape (see `_merged`). Kotlin adds three things Java does not have, each refused with its reason
when it applies: a call wrapped around a leaf ends the smart cast that leaf proves (`x != null &&
x.length > 1`); the body of an `inline` function is copied into its callers, whose line numbers are
not the source's; and a `suspend` function may resume on another thread and stack.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from riskrated.decisions.ir import And, Cond, Decision, Expr, Not, Or, expression_hash
from riskrated.tracing.langs._jvm import (
    PROBE,
    JvmTracer,
    Located,
    Syntax,
    rewrite_with,
)
from riskrated.tracing.plan import PosTree, RewriteResult, Untraceable

LANGUAGE = "kotlin"
TRACER_ID = "kotlin-junit5-v1"
CONTEXT = "boolean"

_COMMENTS = frozenset({"line_comment", "block_comment"})
_ATOMIC = frozenset({"string_literal", "character_literal", "multiline_string_literal"})
_EQUALITY = frozenset({"==", "!=", "===", "!=="})
_INFIX_LOGIC = frozenset({"and", "or"})
_FUNCTION_SCOPES = frozenset(
    {
        "function_declaration",
        "anonymous_function",
        "lambda_literal",
        "getter",
        "setter",
        "secondary_constructor",
        "anonymous_initializer",
    }
)
_CAST_SCOPES = frozenset(
    {
        "function_declaration",
        "getter",
        "setter",
        "secondary_constructor",
        "anonymous_initializer",
        "class_body",
        "source_file",
    }
)
_NULL_CONTRACTS = frozenset({"isNullOrEmpty", "isNullOrBlank"})
_INERT_NODES = frozenset({"number_literal", "float_literal", "character_literal"})
_INERT_NAMES = frozenset({"true", "false", "null"})
_MAX_DEPTH = 250

_JOINED = (
    "this decision joins booleans assigned earlier (more than one boolean merged into it, or its "
    "result is read as an operand of another expression); the tracer follows only the shape "
    "`val ok = <decision>; ... if (ok)`, so the evaluations of the joined parts cannot be "
    "attributed to this decision"
)


# --------------------------------------------------------------------------------------------
# The parsed file
# --------------------------------------------------------------------------------------------


class _Parsed:
    """A Kotlin source file as bytes, its tree-sitter tree and the rewriter's indexes."""

    def __init__(self, data: bytes, path: str) -> None:
        from riskrated.decisions import analyzer_kotlin as ak

        self.data = data
        self.path = path
        self.tree = ak._parser().parse(data)
        self.root = self.tree.root_node
        if self.root.has_error or self.root.is_missing:
            raise Untraceable("cannot parse source for rewriting (syntax error)")
        self.parents: dict[int, Any] = {}
        self.fields: dict[int, str | None] = {}
        self.by_range: dict[tuple[int, int], list[Any]] = {}
        stack = [self.root]
        while stack:
            node = stack.pop()
            self.by_range.setdefault((node.start_byte, node.end_byte), []).append(node)
            for i, child in enumerate(node.children):
                self.parents[child.id] = node
                self.fields[child.id] = node.field_name_for_child(i)
                stack.append(child)
        self.line_starts = [0]
        for m in re.finditer(b"\n", data):
            self.line_starts.append(m.end())

    def offset(self, line: int, col: int) -> int:
        return self.line_starts[line - 1] + col

    def text(self, node: Any) -> str:
        return bytes(self.data[node.start_byte : node.end_byte]).decode("utf-8", errors="replace")

    @staticmethod
    def named(node: Any) -> list[Any]:
        return [c for c in node.named_children if c.type not in _COMMENTS]

    def parent(self, node: Any) -> Any:
        return self.parents.get(node.id)

    def field(self, node: Any) -> str | None:
        return self.fields.get(node.id)

    def peel(self, node: Any) -> Any:
        while node.type == "parenthesized_expression":
            inner = self.named(node)
            if not inner:
                break
            node = inner[0]
        return node

    @staticmethod
    def operator(node: Any) -> str | None:
        op = node.child_by_field_name("operator")
        return None if op is None else str(op.type)

    def bang_operand(self, node: Any) -> Any:
        if node.type != "unary_expression" or self.operator(node) != "!":
            return None
        return node.child_by_field_name("argument")

    def infix(self, node: Any) -> tuple[Any, str, Any] | None:
        if node.type != "infix_expression":
            return None
        kids = self.named(node)
        if len(kids) != 3 or kids[1].type != "identifier":
            return None
        return kids[0], self.text(kids[1]), kids[2]

    def short_circuit(self, node: Any) -> bool:
        return node.type == "binary_expression" and self.operator(node) in ("&&", "||")

    def infix_logic(self, node: Any) -> bool:
        parts = self.infix(node)
        return parts is not None and parts[1] in _INFIX_LOGIC

    def compound(self, node: Any) -> bool:
        n = self.peel(node)
        if self.short_circuit(n) or self.infix_logic(n):
            return True
        operand = self.bang_operand(n)
        return operand is not None and self.compound(operand)

    def norm(self, node: Any) -> str:
        out: list[str] = []
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.type in _COMMENTS:
                continue
            if cur.type in _ATOMIC or cur.child_count == 0:
                out.append(self.text(cur))
                continue
            stack.extend(reversed(cur.children))
        return " ".join(out)

    def identifiers(self, node: Any) -> list[Any]:
        found: list[Any] = []
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.type == "identifier":
                found.append(cur)
            stack.extend(reversed(cur.children))
        return found


def _build(src: _Parsed, node: Any, leaves: list[Any], depth: int = 0) -> PosTree:
    """The operand tree, following the real evaluation structure (left to right, short-circuit)."""
    if depth > _MAX_DEPTH:
        raise Untraceable(f"expression nesting deeper than {_MAX_DEPTH}")
    n = src.peel(node)
    if src.short_circuit(n):
        pair = [
            _build(src, n.child_by_field_name("left"), leaves, depth + 1),
            _build(src, n.child_by_field_name("right"), leaves, depth + 1),
        ]
        return ["and" if src.operator(n) == "&&" else "or", pair]
    if src.infix_logic(n):
        raise Untraceable(
            "an infix `and` / `or` decision: both operands are always evaluated, which the shared "
            "gate's short-circuit replay would reject"
        )
    operand = src.bang_operand(n)
    if operand is not None:
        return ["not", _build(src, operand, leaves, depth + 1)]
    leaves.append(n)
    return ["c", len(leaves) - 1]


def _to_expr(tree: PosTree, cond_of_pos: Sequence[str]) -> Expr:
    kind = tree[0]
    if kind == "c":
        return Cond(cond_of_pos[tree[1]])
    if kind == "not":
        return Not(_to_expr(tree[1], cond_of_pos))
    children = tuple(_to_expr(child, cond_of_pos) for child in tree[1])
    return And(children) if kind == "and" else Or(children)


def _line(node: Any) -> int:
    return int(node.start_point[0]) + 1


# --------------------------------------------------------------------------------------------
# What a call around a leaf, or the shape of the code around the decision, would break
# --------------------------------------------------------------------------------------------


def _words(src: _Parsed, node: Any) -> set[str]:
    """The modifier keywords of a declaration (`inline`, `suspend`, `tailrec`, `const`)."""
    for child in node.children:
        if child.type == "modifiers":
            return set(re.findall(r"[A-Za-z]+", src.text(child)))
    return set()


def _context_refusal(src: _Parsed, root: Any) -> str | None:
    """A reason when the code enclosing the decision makes a probe call unsafe."""
    cur = src.parent(root)
    while cur is not None:
        words = (
            _words(src, cur)
            if cur.type in ("function_declaration", "property_declaration")
            else set()
        )
        if cur.type in ("annotation", "file_annotation"):
            return "inside an annotation argument, which must be a compile-time constant"
        if "const" in words:
            return "a `const val` initializer must be a compile-time constant, which a call is not"
        if "inline" in words:
            return (
                "inside an `inline` function: its body is copied into every caller, where the "
                "line numbers are not the source's, so the site of an evaluation cannot be "
                "checked against the decision"
            )
        if "suspend" in words:
            return (
                "inside a `suspend` function: it may resume on another thread and stack, so an "
                "evaluation cannot be attributed to the test that ran it"
            )
        if "tailrec" in words:
            return (
                "inside a `tailrec` function: a probe call around the recursive call ends its "
                "tail position, which changes how the function runs"
            )
        cur = src.parent(cur)
    return None


def _property_inline(src: _Parsed, root: Any) -> str | None:
    """A getter or setter of an `inline` property."""
    cur = src.parent(root)
    while cur is not None:
        if cur.type in ("getter", "setter"):
            owner = src.parent(cur)
            if owner is not None and "inline" in _words(src, owner):
                return "inside an `inline` property accessor (copied into every caller)"
        cur = src.parent(cur)
    return None


def _scope_of(src: _Parsed, node: Any) -> Any:
    cur = src.parent(node)
    while cur is not None and cur.type not in _CAST_SCOPES:
        cur = src.parent(cur)
    return cur if cur is not None else src.root


def _cast_subjects(src: _Parsed, leaf: Any) -> list[Any] | str:
    """The expressions a leaf may smart-cast, or a string when it casts `this` itself."""
    t = leaf.type
    if t == "is_expression":
        left = leaf.child_by_field_name("left") or src.named(leaf)[0]
        return "this" if left.type == "this_expression" else [left]
    out: list[Any] = []
    stack = [leaf]
    while stack:
        cur = stack.pop()
        if cur.type == "binary_expression" and src.operator(cur) in _EQUALITY:
            left, right = cur.child_by_field_name("left"), cur.child_by_field_name("right")
            if left is not None and right is not None:
                if src.text(right) == "null":
                    out.append(left)
                elif src.text(left) == "null":
                    out.append(right)
            if cur is leaf:
                out.extend(_safe_receivers(src, cur))
        if cur.type == "call_expression":
            callee = src.named(cur)[0] if src.named(cur) else None
            if callee is not None and callee.type == "navigation_expression":
                parts = src.named(callee)
                if len(parts) == 2 and src.text(parts[1]) in _NULL_CONTRACTS:
                    out.append(parts[0])
        if cur.type == "is_expression":
            left = cur.child_by_field_name("left") or src.named(cur)[0]
            if left.type == "this_expression":
                return "this"
            out.append(left)
        stack.extend(cur.children)
    return out


def _safe_receivers(src: _Parsed, node: Any) -> list[Any]:
    out: list[Any] = []
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type == "navigation_expression" and any(c.type == "?." for c in cur.children):
            parts = src.named(cur)
            if parts:
                out.append(parts[0])
        stack.extend(cur.children)
    return out


def _not_a_use(src: _Parsed, ident: Any, *, declarations: bool = True) -> bool:
    """A declaration of a name (a parameter, a local), or `other.x`: a member name."""
    up = src.parent(ident)
    if up is None:
        return False
    if declarations and up.type in (
        "parameter",
        "class_parameter",
        "variable_declaration",
        "lambda_parameters",
    ):
        return True
    return bool(up.type == "navigation_expression" and src.named(up)[0] != ident)


def _smart_cast_refusal(src: _Parsed, leaf: Any) -> str | None:
    """A reason when wrapping `leaf` in a call could take away a smart cast it proves.

    `x != null && x.length > 1`: the compiler learns `x` is not null from the left operand being a
    comparison it can read; once that is the argument of a call it learns nothing, and the right
    operand (or the branch the decision guards) no longer compiles. Whether a later use needs the
    cast is a question for the compiler, so the leaf is refused whenever its subject is named
    anywhere else in the enclosing function."""
    subjects = _cast_subjects(src, leaf)
    if subjects == "this":
        return (
            "a leaf that tests `this is T`: the implicit receiver is smart-cast in the code it "
            "guards, and wrapping the test in a call would end that"
        )
    assert not isinstance(subjects, str)
    scope = _scope_of(src, leaf)
    inside = {n.id for n in src.identifiers(leaf)}
    for subject in subjects:
        names = {src.text(n) for n in src.identifiers(subject)}
        for ident in src.identifiers(scope):
            if ident.id in inside or src.text(ident) not in names:
                continue
            if _not_a_use(src, ident):
                continue
            return (
                f"a leaf tests `{' '.join(src.text(subject).split())}`, which may smart-cast it "
                f"(it is used again at line {_line(ident)}); wrapping the test in a call would "
                "end the smart cast and the code might no longer compile, so the decision is "
                "not instrumented"
            )
    return None


# --------------------------------------------------------------------------------------------
# Merged booleans: `val ok = <decision>; ... if (ok)`
# --------------------------------------------------------------------------------------------


class _Merge:
    __slots__ = ("negate", "var")

    def __init__(self, var: str, negate: bool) -> None:
        self.var = var
        self.negate = negate  # the read is `!ok` (an odd number of `!`)


def _inert(src: _Parsed, stmt: Any) -> bool:
    """A statement that cannot throw, leave, run user code or observe state: only the declaration
    of a local initialised by a literal."""
    if stmt.type != "property_declaration":
        return False
    parts = src.named(stmt)
    decls = [c for c in parts if c.type == "variable_declaration"]
    others = [c for c in parts if c.type not in ("variable_declaration", "modifiers")]
    if len(decls) != 1 or len(others) != 1:
        return False
    value = src.peel(others[0])
    if value.type in _INERT_NODES:
        return True
    if value.type == "identifier":
        return src.text(value) in _INERT_NAMES
    if value.type in ("string_literal", "multiline_string_literal"):
        return "$" not in src.text(value)
    if value.type == "unary_expression" and src.operator(value) in ("-", "+"):
        arg = value.child_by_field_name("argument")
        return arg is not None and arg.type in ("number_literal", "float_literal")
    return False


def _variable_name(src: _Parsed, decl: Any) -> Any:
    variable = [c for c in src.named(decl) if c.type == "variable_declaration"]
    if len(variable) != 1:
        return None
    idents = [c for c in src.named(variable[0]) if c.type == "identifier"]
    return idents[0] if idents else None


def _merged(src: _Parsed, root: Any, decision: Decision) -> _Merge:
    """Prove the shape in which recording at the assignment is what the read sees: the same proof
    as the Java tracer (`java._merged`): a plain local declared by this initializer, one read that
    directly follows (after declarations of literal-initialised locals), the name never mentioned
    again in the function. Anything unproven raises `Untraceable` with its own reason."""
    if len(decision.merged_from) != 1:
        raise Untraceable(_JOINED)
    span = decision.merged_from[0]
    try:
        key = (src.offset(span.start_line, span.start_col), src.offset(span.end_line, span.end_col))
    except IndexError:
        raise Untraceable(_JOINED) from None
    reads = [n for n in src.by_range.get(key, []) if n.type == "identifier"]
    if not reads:
        raise Untraceable(_JOINED)
    read = reads[0]
    var = src.text(read)

    up = src.parent(root)
    while up is not None and up.type == "parenthesized_expression":
        up = src.parent(up)
    if up is None or up.type != "property_declaration":
        raise Untraceable(_JOINED)
    name = _variable_name(src, up)
    if name is None or src.text(name) != var:
        raise Untraceable(
            f"`{var}` is not a plain local declared by this initializer (`val {var} = ...`)"
        )
    block = src.parent(up)
    if block is None or block.type != "block":
        raise Untraceable(f"`{var}` is not declared directly in a block")

    stmt, negate = _consumer(src, read, var)
    if src.parent(stmt) != block:
        raise Untraceable(
            f"the read of `{var}` sits inside another statement (a branch, `else`, loop body, "
            "nested block or lambda), so it may not run after every execution of the assignment"
        )
    items = src.named(block)
    di = next((k for k, item in enumerate(items) if item == up), None)
    si = next((k for k, item in enumerate(items) if item == stmt), None)
    if di is None or si is None or si <= di:
        raise Untraceable(f"the read of `{var}` does not follow its assignment in the block")
    for part in items[di + 1 : si]:
        if not _inert(src, part):
            kind = part.type.replace("_", " ")
            raise Untraceable(
                f"`{kind}` at line {_line(part)} sits between the assignment of `{var}` and its "
                "read: a call, a property access, a cast or an operator can throw, and then the "
                "evaluation recorded at the assignment would never be seen by its reader; only a "
                "read that follows directly (or after declarations of literal-initialised "
                "locals) is followed"
            )

    fn = block
    while fn is not None and fn.type not in _FUNCTION_SCOPES and fn.type != "source_file":
        fn = src.parent(fn)
    if fn is None:
        raise Untraceable(f"`{var}` is not declared inside a function")
    for ident in src.identifiers(fn):
        if src.text(ident) != var or ident in (name, read):
            continue
        if _not_a_use(src, ident, declarations=False):
            continue
        raise Untraceable(
            f"`{var}` appears again at line {_line(ident)}: only a declaration and one read are "
            "followed, so the read may not see the value assigned (a lambda, a second read or a "
            "reassignment)"
        )
    return _Merge(var, negate)


def _consumer(src: _Parsed, read: Any, var: str) -> tuple[Any, bool]:
    """The statement that evaluates `read` first thing and whether the read is negated (an odd
    number of `!`)."""
    slot, bangs = read, 0
    while True:
        up = src.parent(slot)
        if up is not None and up.type == "parenthesized_expression":
            slot = up
        elif up is not None and src.bang_operand(up) is not None:
            slot, bangs = up, bangs + 1
        else:
            break
    up = src.parent(slot)
    if up is None:
        raise Untraceable(f"the read of `{var}` is not part of a statement")
    cond = src.field(slot) == "condition"
    if up.type == "while_statement" and cond:
        return up, bangs % 2 == 1
    if up.type == "if_expression" and cond:
        return _whole_if(src, up, var), bangs % 2 == 1
    if up.type == "return_expression" and src.field(slot) != "label":
        return up, bangs % 2 == 1
    if up.type == "do_while_statement" and cond:
        raise Untraceable(
            f"the read of `{var}` is a do-while condition, which runs after the loop body: the "
            "body may leave the block before it"
        )
    if up.type == "when_entry":
        raise Untraceable(
            f"the read of `{var}` is a `when` branch condition, evaluated only for the branches "
            "that reach it"
        )
    raise Untraceable(
        f"the read of `{var}` is used as {up.type.replace('_', ' ')}, not as the test of an if or "
        "while or as a returned value"
    )


def _whole_if(src: _Parsed, node: Any, var: str) -> Any:
    """The statement made of the `if` whose condition is read, or the declaration, assignment or
    `return` the `if` is the whole value of; nothing else runs before its condition."""
    cur, up = node, src.parent(node)
    while up is not None and up.type == "parenthesized_expression":
        cur, up = up, src.parent(up)
    if up is not None:
        if up.type in ("block",):
            return cur
        if up.type == "return_expression":
            return up
        if (
            up.type == "property_declaration"
            and len([c for c in src.named(up) if c.type == "variable_declaration"]) == 1
        ):
            return up
        if up.type == "assignment" and src.field(cur) == "right":
            left = up.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                return up
    raise Untraceable(
        f"the read of `{var}` is the condition of an `if` that is neither a statement nor the "
        "whole value of one (an `else if`, or part of a larger expression), so other operands may "
        "run before it"
    )


# --------------------------------------------------------------------------------------------
# Finding and reading one decision
# --------------------------------------------------------------------------------------------


def _locate(src: _Parsed, decision: Decision) -> Located:
    if not decision.analyzable:
        raise Untraceable(f"decision is unanalyzable ({decision.unanalyzable_reason})")
    span = decision.span
    try:
        start = src.offset(span.start_line, span.start_col)
        end = src.offset(span.end_line, span.end_col)
    except IndexError:
        raise Untraceable("the decision's recorded span is outside the file") from None
    candidates = [
        n
        for n in src.by_range.get((start, end), [])
        if n.type in ("binary_expression", "unary_expression", "infix_expression")
        and src.peel(n).id == n.id
        and src.compound(n)
    ]
    if not candidates:
        raise Untraceable("no logical expression found at the decision's recorded span")
    node = candidates[0]
    reason = _context_refusal(src, node) or _property_inline(src, node)
    if reason is not None:
        raise Untraceable(reason)
    merge = _merged(src, node, decision) if decision.merged_from else None
    leaves: list[Any] = []
    tree = _build(src, node, leaves)
    by_text = {c.normalized: c.id for c in decision.conditions}
    cond_of_pos: list[str] = []
    for leaf in leaves:
        text = src.norm(leaf)
        if text not in by_text:
            raise Untraceable(f"condition `{text}` is not one of the lock's conditions")
        reason = _smart_cast_refusal(src, leaf)
        if reason is not None:
            raise Untraceable(reason)
        cond_of_pos.append(by_text[text])
    rebuilt = _to_expr(tree, cond_of_pos)
    negate = merge is not None and merge.negate
    if negate:
        tree, rebuilt = ["not", tree], Not(rebuilt)
    if expression_hash(rebuilt, decision.texts) != decision.source_hash:
        raise Untraceable(
            "the rewriter's reading of the expression does not reproduce the analyzer's "
            "source_hash; refusing to instrument a decision it cannot read identically"
        )
    return Located(decision, node, leaves, tree, cond_of_pos, negate)


# --------------------------------------------------------------------------------------------
# Self-check: remove the probes again and compare with the original
# --------------------------------------------------------------------------------------------


def _probe_call(src: _Parsed, node: Any) -> tuple[str, list[Any]] | None:
    """(method name, argument expressions) of a call into the runtime class, else None."""
    if node.type != "call_expression":
        return None
    kids = src.named(node)
    if len(kids) != 2 or kids[1].type != "value_arguments":
        return None
    callee = src.text(kids[0])
    prefix = f"{PROBE}."
    if kids[0].type != "navigation_expression" or not callee.startswith(prefix):
        return None
    name = callee[len(prefix) :]
    if not name.isidentifier():
        return None
    items: list[Any] = []
    for arg in src.named(kids[1]):
        inner = src.named(arg)
        if arg.type != "value_argument" or len(inner) != 1:
            return None
        items.append(inner[0])
    return name, items


def _probe_payload(src: _Parsed, node: Any) -> Any:
    """The original expression wrapped by a probe call `rewrite` inserted, else None.

    Shapes: `Rr.c(K, P, X)` and `Rr.e(Rr.s(K), X)` / `Rr.n(Rr.s(K), X)`. The source may not mention
    `rrtrace`, so a call into it can only be one `rewrite` inserted."""
    call = _probe_call(src, node)
    if call is None:
        return None
    name, items = call
    if name == "c" and len(items) == 3:
        return items[2]
    if name in ("e", "n") and len(items) == 2:
        start = _probe_call(src, items[0])
        if start is not None and start[0] == "s" and len(start[1]) == 1:
            return items[1]
    return None


def _bare_operand(src: _Parsed, node: Any, strip: bool) -> Any:
    """`!(x)` and `!x` read the same when `x` is a single token: the tracer writes `!(probe(x))` for
    `!x`, so the parentheses are not part of what the check compares."""
    if node.type != "parenthesized_expression":
        return node
    up = src.parent(node)
    inner = src.named(node)
    if up is None or src.bang_operand(up) is None or len(inner) != 1:
        return node
    leaf = inner[0]
    while strip:
        payload = _probe_payload(src, leaf)
        if payload is None:
            break
        leaf = payload
    return leaf if leaf.child_count == 0 else node


def _token_stream(src: _Parsed, strip: bool) -> list[str]:
    """The syntax tree as a flat list of node types and token texts; with `strip`, every probe is
    replaced by the expression it wraps."""
    out: list[str] = []
    stack: list[Any] = [src.root]
    while stack:
        node = stack.pop()
        if node is None:
            out.append(")")
            continue
        while strip:
            payload = _probe_payload(src, node)
            if payload is None:
                break
            node = payload
        node = _bare_operand(src, node, strip)
        if node.child_count == 0:
            out.append(f"{node.type}={src.text(node)}")
            continue
        out.append(f"({node.type}")
        stack.append(None)
        stack.extend(reversed(node.children))
    return out


def _census(src: _Parsed) -> list[tuple[str, str, str]]:
    """Every call into the runtime class: (method, first argument text, second argument text)."""
    found: list[tuple[str, str, str]] = []
    stack = [src.root]
    while stack:
        node = stack.pop()
        call = _probe_call(src, node)
        if call is not None:
            name, items = call
            if name in ("c", "e", "n", "s"):
                found.append(
                    (
                        name,
                        src.text(items[0]) if items else "",
                        src.text(items[1]) if len(items) > 1 and name == "c" else "",
                    )
                )
        stack.extend(node.children)
    return found


def _paren_leaf(src: _Parsed, leaf: Any) -> bool:
    up = src.parent(leaf)
    return up is not None and src.bang_operand(up) is not None


SYNTAX = Syntax(
    parse=_Parsed,
    locate=_locate,
    token_stream=_token_stream,
    census=_census,
    context=CONTEXT,
    paren_leaf=_paren_leaf,
    negate=("(!(", "))"),
)


def rewrite_source(
    source: str,
    decisions: Sequence[Decision],
    k_of: Mapping[str, int],
    *,
    mutation: tuple[str, str] | None = None,
) -> RewriteResult:
    return rewrite_with(SYNTAX, source, decisions, k_of, mutation=mutation)


# --------------------------------------------------------------------------------------------
# The tracer
# --------------------------------------------------------------------------------------------

HOW_TRACED = """\
Each condition of a decision is wrapped in a static call into `rrtrace.Rr` (a Java class the \
tracer \
copies into the sandbox next to your sources, compiled with them by the Kotlin Gradle plugin) that \
returns the value unchanged, so short-circuit order and the number of evaluations are Kotlin's \
own. The whole decision is bracketed by a start and an end call; the runtime keeps one record per \
evaluation, keyed by the thread and the call stack, so evaluations that interleave (recursion, \
lambdas) never merge. A JUnit 5 extension, found by auto-detection, tells the runtime which \
test is \
running and reports each test's result per phase. The project is built and run by its own Gradle \
(`gradle test`) in a copy; nothing in your tree is touched. The rewritten file is parsed again and \
the probes are removed structurally; the result must equal the original syntax tree."""

LIMITS = """\
- JUnit Jupiter 5.5 or newer only; JUnit 4, TestNG and `@TestFactory` dynamic tests are refused \
with a reason. Gradle with the Kotlin JVM plugin is the tested build; Kotlin in a Maven build \
(kotlin-maven-plugin, with the runtime under `src/main/java` configured as a source root) and \
Kotlin Multiplatform or Android projects are not covered.
- Not traced, each with its reason: a decision with a leaf that may smart-cast a name used again \
in the function (`x != null && x.length > 1`, `x is T`, `isNullOrEmpty()`), since wrapping the \
leaf \
in a call would end the smart cast; a decision inside an `inline`, `suspend` or `tailrec` function \
or an `inline` property accessor, a `const val` initializer or an annotation; an infix `and` / \
`or` decision; a boolean joined from several assignments, and an assigned boolean whose read is \
not the very next thing evaluated.
- A smart cast the tracer does not recognise (a user-defined `contract`) makes the rewritten file \
fail to compile; the run stops with the compiler's message and is not a pass.
- Each evaluation costs one stack capture; a decision that recursion nests more than about 1000 \
frames deep inside itself fails the gate. Only the thread that runs a test is attributed to it; \
evaluations on other threads (including a coroutine that resumes elsewhere) are recorded under \
`<outside-test>` and never count.
- The build uses your Gradle configuration (dependencies come from your repositories; \
`offline = true` in `[tracing.options.kotlin]` passes `--offline`). Nothing is isolated from the \
network."""


class KotlinTracer(JvmTracer):
    language = LANGUAGE
    tracer_id = TRACER_ID
    runner_label = "Gradle / Maven (JUnit 5)"
    how_traced = HOW_TRACED
    limits = LIMITS

    def rewrite(
        self, source: str, decisions: Sequence[Decision], k_of: Mapping[str, int]
    ) -> RewriteResult:
        return rewrite_source(source, decisions, k_of)

    def mutate(self, source: str, decision: Decision, condition: str) -> str:
        return rewrite_source(source, [decision], {}, mutation=(decision.id, condition)).source


TRACER = KotlinTracer()
