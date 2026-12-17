"""The Java tracer: probes spliced into the source, JUnit 5 tests run by Maven or Gradle.

A decision `a && (b || c)` becomes
`rrtrace.Rr.e(rrtrace.Rr.s(K), rrtrace.Rr.c(K, 0, a) && (rrtrace.Rr.c(K, 1, b) || rrtrace.Rr.c(K, 2,
c)))`: `s` opens an evaluation, each leaf is wrapped by `c` (it returns the value unchanged, so
short-circuit order and evaluation count are the language's own), and `e` closes the evaluation
with the value of the whole expression. No line break is added, no import, no lambda: the probes are
plain static calls into the one class `rrtrace.Rr` that the tracer copies into the sandbox.

What the tracer reads for itself, never from the analyzer's say-so: the expression tree
(parentheses, `!`, `&&` and `||`; non-short-circuit `&` / `|` is refused), each leaf's text against
the lock's condition ids, the hash of the rebuilt expression against `source_hash`, and, for a
boolean assigned and read later, a proof of the shape (see `_merged`). Whatever it cannot prove
is returned as untraceable
with its own reason and left unmodified.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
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

LANGUAGE = "java"
TRACER_ID = "java-junit5-v1"
CONTEXT = "boolean"

_COMMENTS = frozenset({"line_comment", "block_comment"})
_ATOMIC = frozenset({"string_literal", "character_literal"})
_COMPARISON_OPS = frozenset({"==", "!=", "<", ">", "<=", ">="})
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
_MEMBER_PARENTS = frozenset(
    {"class_body", "interface_body", "enum_body", "enum_body_declarations", "annotation_type_body"}
)
_STOPS = frozenset(
    {
        "block",
        "lambda_expression",
        "class_body",
        "argument_list",
        "method_declaration",
        "constructor_declaration",
        "constructor_body",
        "switch_block",
        "program",
    }
)
_INERT_VALUES = frozenset(
    {
        "decimal_integer_literal",
        "hex_integer_literal",
        "octal_integer_literal",
        "binary_integer_literal",
        "decimal_floating_point_literal",
        "hex_floating_point_literal",
        "string_literal",
        "character_literal",
        "true",
        "false",
        "null_literal",
    }
)
_NUMERIC = _INERT_VALUES - {"string_literal", "character_literal", "true", "false", "null_literal"}
_BLOCKS = frozenset({"block", "constructor_body"})
_MAX_DEPTH = 250

_JOINED = (
    "this decision joins booleans assigned earlier (more than one boolean merged into it, or its "
    "result is read as an operand of another expression); the tracer follows only the shape "
    "`boolean ok = <decision>; ... if (ok)`, so the evaluations of the joined parts cannot be "
    "attributed to this decision"
)


# --------------------------------------------------------------------------------------------
# The parsed file
# --------------------------------------------------------------------------------------------


class _Parsed:
    """A Java source file as bytes, its tree-sitter tree and the rewriter's indexes."""

    def __init__(self, data: bytes, path: str) -> None:
        from riskrated.decisions import analyzer_java as aj

        self.data = data
        self.path = path
        self.tree = aj._parser().parse(data)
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
        rest = self.named(node)
        return rest[-1] if rest else None

    def strict_bool(self, node: Any) -> bool:
        n = self.peel(node)
        t = n.type
        if t in ("true", "false", "instanceof_expression"):
            return True
        if t == "binary_expression":
            op = self.operator(n)
            if op in _COMPARISON_OPS or op in ("&&", "||"):
                return True
            if op in ("&", "|", "^"):
                return self.strict_bool(n.child_by_field_name("left")) and self.strict_bool(
                    n.child_by_field_name("right")
                )
            return False
        if t == "unary_expression":
            return self.bang_operand(n) is not None
        return False

    def logic_op(self, node: Any) -> str | None:
        op = self.operator(node)
        if op in ("&&", "||"):
            return op
        if (
            op in ("&", "|", "^")
            and self.strict_bool(node.child_by_field_name("left"))
            and self.strict_bool(node.child_by_field_name("right"))
        ):
            return op
        return None

    def compound(self, node: Any) -> bool:
        n = self.peel(node)
        if n.type == "binary_expression":
            return self.logic_op(n) is not None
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


def _build(src: _Parsed, node: Any, leaves: list[Any], depth: int = 0) -> PosTree:
    """The operand tree, following the real evaluation structure (left to right, short-circuit)."""
    if depth > _MAX_DEPTH:
        raise Untraceable(f"expression nesting deeper than {_MAX_DEPTH}")
    n = src.peel(node)
    if n.type == "binary_expression":
        op = src.logic_op(n)
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if op in ("&", "|"):
            raise Untraceable(
                "a non-short-circuit `&` / `|` decision: both operands are always evaluated, "
                "which the shared gate's short-circuit replay would reject"
            )
        if op in ("&&", "||"):
            pair = [
                _build(src, left, leaves, depth + 1),
                _build(src, right, leaves, depth + 1),
            ]
            return ["and" if op == "&&" else "or", pair]
        if op == "^":
            raise Untraceable(
                "`^` between booleans is exclusive-or, not a logical operator the lock models"
            )
    else:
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


def _binds(node: Any) -> bool:
    """An `instanceof` leaf that declares a pattern variable."""
    if node.type != "instanceof_expression":
        return False
    return node.child_by_field_name("name") is not None or (
        node.child_by_field_name("pattern") is not None
    )


def _line(node: Any) -> int:
    return int(node.start_point[0]) + 1


# --------------------------------------------------------------------------------------------
# Merged booleans: `boolean ok = <decision>; ... if (ok)`
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Merge:
    var: str
    negate: bool  # the read is `!ok` (an odd number of `!`): the lock holds the negated decision


def _inert_value(src: _Parsed, node: Any) -> bool:
    n = src.peel(node)
    if n.type in _INERT_VALUES:
        return True
    if n.type == "unary_expression" and src.operator(n) in ("-", "+"):
        rest = src.named(n)
        return bool(rest) and rest[-1].type in _NUMERIC
    return False


def _inert(src: _Parsed, stmt: Any) -> bool:
    """A statement that cannot throw, leave, run user code or observe state: only the declaration
    of a local initialised by a literal (or not at all)."""
    if stmt.type != "local_variable_declaration":
        return False
    for declarator in src.named(stmt):
        if declarator.type != "variable_declarator":
            continue
        name, value = (
            declarator.child_by_field_name("name"),
            declarator.child_by_field_name("value"),
        )
        if name is None or name.type != "identifier":
            return False
        if value is not None and not _inert_value(src, value):
            return False
    return True


def _is_variable(src: _Parsed, ident: Any) -> bool:
    up = src.parent(ident)
    if up is None:
        return True
    if up.type in _NOT_A_VARIABLE:
        return False
    fld = src.field(ident)
    if up.type == "field_access" and fld == "field":
        return False
    return not (up.type == "method_invocation" and fld == "name")


def _merged(src: _Parsed, root: Any, decision: Decision) -> _Merge:
    """Prove the shape in which recording at the assignment is what the read sees.

    `boolean ok = <decision>; <inert statements>; if (ok) ...` is traced by putting the probes on
    the initializer: the vector and the value assigned are what the read tests, provided that (1)
    `ok` holds exactly that value when it is read (declared by this initializer, a plain local the
    rest of the member never mentions again) and (2) every execution of the assignment is followed
    by the read, once, and nothing between can throw or leave, or an evaluation the reader never
    saw would count as evidence. Java can throw from almost any expression, so "between" is limited
    to declarations of literal-initialised locals: the adjacency rule. Each step is read from the
    source; anything unproven raises `Untraceable` with its own reason."""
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

    cur, up = root, src.parent(root)
    while up is not None and up.type == "parenthesized_expression":
        cur, up = up, src.parent(up)
    if up is None or up.type != "variable_declarator" or src.field(cur) != "value":
        raise Untraceable(_JOINED)
    name, decl = up.child_by_field_name("name"), src.parent(up)
    if (
        name is None
        or name.type != "identifier"
        or src.text(name) != var
        or decl is None
        or decl.type != "local_variable_declaration"
    ):
        raise Untraceable(
            f"`{var}` is not a plain local declared by this initializer (`boolean {var} = ...;`)"
        )
    if sum(1 for c in src.named(decl) if c.type == "variable_declarator") != 1:
        raise Untraceable(
            f"the declaration of `{var}` declares several names; the others would run between "
            "the assignment and the read"
        )
    block = src.parent(decl)
    if block is None or block.type not in _BLOCKS:
        raise Untraceable(f"`{var}` is not declared directly in a block")

    stmt, negate, pre = _consumer(src, read, var)
    if src.parent(stmt) != block:
        raise Untraceable(
            f"the read of `{var}` sits inside another statement (a branch, `else`, loop body, "
            "nested block, `switch` or lambda), so it may not run after every execution of the "
            "assignment"
        )
    items = src.named(block)
    di = next((k for k, item in enumerate(items) if item == decl), None)
    si = next((k for k, item in enumerate(items) if item == stmt), None)
    if di is None or si is None or si <= di:
        raise Untraceable(f"the read of `{var}` does not follow its assignment in the block")
    for part in (*items[di + 1 : si], *pre):
        if not _inert(src, part):
            kind = part.type.replace("_", " ")
            raise Untraceable(
                f"`{kind}` at line {_line(part)} sits between the assignment of `{var}` and its "
                "read: Java can throw from a call, a field access, a cast, an array access or an "
                "operator, and then the evaluation recorded at the assignment would never be "
                "seen by its reader; only a read that follows directly (or after declarations of "
                "literal-initialised locals) is followed"
            )

    member = block
    while True:
        owner = src.parent(member)
        if owner is None:
            raise Untraceable(f"`{var}` is not declared inside a member of a type")
        if owner.type in _MEMBER_PARENTS:
            break
        member = owner
    stack = [member]
    while stack:
        n = stack.pop()
        if (
            n.type == "identifier"
            and src.text(n) == var
            and n != name
            and n != read
            and _is_variable(src, n)
        ):
            raise Untraceable(
                f"`{var}` appears again at line {_line(n)}: only a declaration and one read are "
                "followed, so the read may not see the value assigned (a lambda, a second read "
                "or a reassignment)"
            )
        stack.extend(n.children)
    return _Merge(var, negate)


def _consumer(src: _Parsed, read: Any, var: str) -> tuple[Any, bool, list[Any]]:
    """The statement that evaluates `read` first thing, whether the read is negated (an odd number
    of `!`), and the parts of that statement run before the read (a `for` initializer)."""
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
    pre: list[Any] = []
    if up.type in ("if_statement", "while_statement") and cond:
        stmt = up
    elif up.type == "for_statement" and cond:
        stmt = up
        pre = [c for c in up.children if src.fields.get(c.id) == "init"]
    elif up.type == "return_statement":
        stmt = up
    elif up.type == "ternary_expression" and cond:
        stmt = _ternary_statement(src, up, var)
    elif up.type == "do_statement" and cond:
        raise Untraceable(
            f"the read of `{var}` is a do-while condition, which runs after the loop body: the "
            "body may leave the block before it"
        )
    elif up.type == "assert_statement":
        raise Untraceable(
            f"the read of `{var}` is an `assert`, which runs only when assertions are enabled: "
            "the evaluation recorded at the assignment may never be read"
        )
    elif up.type == "guard":
        raise Untraceable(
            f"the read of `{var}` is a `switch` guard, evaluated only for the cases that reach it"
        )
    else:
        raise Untraceable(
            f"the read of `{var}` is used as {up.type.replace('_', ' ')}, not as the test of an "
            "if, while, for or ternary or as a returned value"
        )
    return stmt, bangs % 2 == 1, pre


def _ternary_statement(src: _Parsed, tern: Any, var: str) -> Any:
    """The statement whose whole value is the ternary `tern` (nothing runs before its condition),
    else Untraceable."""
    cur, up = tern, src.parent(tern)
    while up is not None and up.type == "parenthesized_expression":
        cur, up = up, src.parent(up)
    if up is not None:
        if up.type == "return_statement":
            return up
        if up.type == "variable_declarator" and src.field(cur) == "value":
            decl = src.parent(up)
            if (
                decl is not None
                and decl.type == "local_variable_declaration"
                and sum(1 for c in src.named(decl) if c.type == "variable_declarator") == 1
            ):
                return decl
        if up.type == "assignment_expression" and src.field(cur) == "right":
            left, stmt = up.child_by_field_name("left"), src.parent(up)
            if (
                left is not None
                and left.type == "identifier"
                and src.operator(up) == "="
                and stmt is not None
                and stmt.type == "expression_statement"
            ):
                return stmt
    raise Untraceable(
        f"the read of `{var}` is the condition of a ternary that is not the whole value of its "
        "statement, so other operands may run before it"
    )


def _constant_context(src: _Parsed, root: Any) -> str | None:
    """A reason when the decision sits in the initializer of a `final` field or an interface
    constant outside any call, lambda or body: there it may be a compile-time constant (a `case`
    label, an inlined value), which a probe call would stop it from being."""
    cur = src.parent(root)
    while cur is not None and cur.type not in _STOPS:
        if cur.type == "constant_declaration":
            return "an interface constant initializer may be a compile-time constant"
        if cur.type == "field_declaration":
            for mod in cur.children:
                if mod.type == "modifiers" and any(m.type == "final" for m in mod.children):
                    return (
                        "a `final` field initializer may be a compile-time constant (a `case` "
                        "label, an inlined value) which a probe call would stop it from being"
                    )
            return None
        cur = src.parent(cur)
    return None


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
        if n.type in ("binary_expression", "unary_expression")
        and src.peel(n).id == n.id
        and src.compound(n)
    ]
    if not candidates:
        raise Untraceable("no logical expression found at the decision's recorded span")
    node = candidates[0]
    reason = _constant_context(src, node)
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
        if _binds(leaf):
            raise Untraceable(
                f"`{' '.join(src.text(leaf).split())}` declares a pattern variable: wrapping the "
                "test in a call would end the variable's scope (flow scoping follows the "
                "operators, not a method call), so the code would not compile or would change"
            )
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
    """(method name, argument nodes) of a call into the runtime class, else None."""
    if node.type != "method_invocation":
        return None
    obj, name, args = (
        node.child_by_field_name("object"),
        node.child_by_field_name("name"),
        node.child_by_field_name("arguments"),
    )
    if obj is None or name is None or args is None or src.text(obj) != PROBE:
        return None
    return src.text(name), src.named(args)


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


# --------------------------------------------------------------------------------------------
# rewrite / mutate
# --------------------------------------------------------------------------------------------


SYNTAX = Syntax(
    parse=_Parsed,
    locate=_locate,
    token_stream=_token_stream,
    census=_census,
    context=CONTEXT,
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
Each condition of a decision is wrapped in a static call into `rrtrace.Rr` (a class the tracer \
copies into the sandbox next to your sources) that returns the value unchanged, so short-circuit \
order and the number of evaluations are Java's own. The whole decision is bracketed by a start \
and an end call; the runtime keeps one record per evaluation, keyed by the thread and the call \
stack, so evaluations that interleave (recursion, lambdas, other threads) never merge. A JUnit 5 \
extension, found by auto-detection, tells the runtime which test is running and reports each \
test's result per phase (`@BeforeEach`, the test, `@AfterEach`). The project is built and run by \
its own Maven or Gradle (`mvn test` / `gradle test`) in a copy; nothing in your tree is touched. \
The rewritten file is parsed again and the probes are removed structurally; the result must equal \
the original syntax tree."""

LIMITS = """\
- JUnit Jupiter 5.5 or newer only. JUnit 4 and TestNG tests are refused with a reason (they would \
run without being attributed to a test); `@TestFactory` dynamic tests are refused the same way.
- Each evaluation costs one stack capture. A decision that recursion nests more than about 1000 \
frames deep inside itself fails the gate (a probe whose frame cannot be told apart is an anomaly), \
rather than being merged.
- Only the thread that runs a test is attributed to it; evaluations on other threads are recorded \
under `<outside-test>` and never count.
- Not traced, each with its reason: a leaf that declares a pattern variable \
(`o instanceof Foo f`), a decision in the initializer of a `final` field or an interface \
constant, `^`, a boolean joined \
from several assignments, and an assigned boolean whose read is not the very next thing evaluated \
(see the adjacency rule).
- A decision whose probe call would turn a compile-time constant into a run-time value could stop \
a `while (CONST && CONST)` from being an endless loop for the compiler; that is a compile error, \
reported as such, not a wrong result.
- The build uses your Maven or Gradle configuration (dependencies come from your repositories; \
`offline = true` in `[tracing.options.java]` passes `-o` / `--offline`). Nothing is isolated from \
the network."""


class JavaTracer(JvmTracer):
    language = LANGUAGE
    tracer_id = TRACER_ID
    runner_label = "Maven / Gradle (JUnit 5)"
    how_traced = HOW_TRACED
    limits = LIMITS

    def rewrite(
        self, source: str, decisions: Sequence[Decision], k_of: Mapping[str, int]
    ) -> RewriteResult:
        return rewrite_source(source, decisions, k_of)

    def mutate(self, source: str, decision: Decision, condition: str) -> str:
        return rewrite_source(source, [decision], {}, mutation=(decision.id, condition)).source


TRACER = JavaTracer()
