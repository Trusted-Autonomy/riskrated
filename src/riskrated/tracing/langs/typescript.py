"""The TypeScript tracer: `node --test`, probe thunks spliced with tree-sitter byte offsets, a
standard-library-only Node runtime (`hook_node/`, three `.mjs` files pinned by SHA-256 below).

* **Rewrite.** Every decision the TypeScript analyzer reports is re-read from the syntax tree on its
  own (own peeling, own operand tree, own normalized leaf text) and must reproduce the lock's
  `source_hash`. A traceable decision becomes a thunk call around the whole expression and a probe
  call around each condition, by inserting text at tree-sitter byte offsets. Nothing is re-printed.
  After rewriting, the output is parsed again, every probe is removed again, and the token stream
  of the result must equal the original's.
* **Run.** `node --import=<runtime> --test --test-reporter=<reporter>` in the sandbox copy, with a
  scrubbed `NODE_*` environment. The reporter (controller process) writes the results; each
  test-file child process writes the observations, tagged with the test that is running.
* **Collect.** The shared JSON-lines collector (`riskrated.tracing.jsonl`).

A decision the scan merged across two statements (`const ok = a && b; ... if (ok)`: `merged_from`
set) is traced at the assignment: the thunk sits on the initializer and records the vector and the
value assigned (negated first when the read is `!ok`, see `_merged`). That is what the reader sees
only when the tracer proves, from the source alone, that the read is the very next thing that runs
after every execution of the assignment; every shape it cannot prove stays untraceable with its own
reason. The runtime, and so its pin, is unchanged.

See docs/how-it-traces.md, docs/languages.md section 3, "Tracing" and
docs/tracing-a-new-language.md. The module imports without the optional `typescript` extra.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from riskrated.decisions.ir import And, Cond, Decision, Expr, Not, Or
from riskrated.errors import ConfigError
from riskrated.tracing import evidence as ev
from riskrated.tracing import jsonl
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.folding import Folding
from riskrated.tracing.hookpin import RuntimeArtifact
from riskrated.tracing.plan import DecisionPlan, PosTree, RewriteResult, Untraceable
from riskrated.tracing.proc import run_process
from riskrated.tracing.seam import (
    MODE_PLAIN,
    MODE_TRACE,
    MUTANT_ERROR,
    MUTANT_KILLED,
    MUTANT_SURVIVED,
    MutantOutcome,
    MutantRequest,
    RunOutcome,
    RunRequest,
    TracerBase,
    trace_env,
)

RUNTIME_NAME = "__rr"  # the one global the rewritten source calls; the source may not mention it
HANDLE_NAME = "__rr_h"

HOOK_SOURCE_DIR = Path(__file__).resolve().parent.parent / "hook_node"
HOOK_FILES = ("rr_trace_jsonl.mjs", "rr_trace_reporter.mjs", "rr_trace_runtime.mjs")
RUNTIME_MODULE = "rr_trace_runtime.mjs"
REPORTER_MODULE = "rr_trace_reporter.mjs"

# SHA-256 over, for each file in HOOK_FILES: name, NUL, bytes, NUL (the algorithm of
# `RuntimeArtifact.digest`, repeated by the runtime itself as its `runtime_version`).
# `tests/tracing/test_typescript_tracer.py` fails when a hook file changes without this pin being
# updated; the failure message prints the new value.
PINNED_HOOK_DIGEST = "081a763bf66b8b0b7e550241c796d147b8ac3e81a193e23f57d1dca6bb7644f2"

NODE_RUNTIME = RuntimeArtifact(HOOK_SOURCE_DIR, HOOK_FILES, PINNED_HOOK_DIGEST)

TRACER_ID = "typescript-node-test-v1"
DEFAULT_TEST_ARGS = ("**/*.test.ts",)
FAM_TRUTH = 0  # && || !
FAM_NULLISH = 1  # ??
CONTEXT_TRUTH = "truthiness"
CONTEXT_NULLISH = "nullish"

_OPTION_KEYS = frozenset({"node", "node_args"})
_FORBIDDEN_ARGS = (
    "--test-isolation",
    "--experimental-test-isolation",
    "--test-reporter",
    "--test-reporter-destination",
    "--watch",
    "--import",
    "--require",
    "-r",
    "--loader",
    "--experimental-loader",
)
_ENV_KEEP = frozenset({"NODE_ENV"})
_ENV_SCRIPT = (
    "console.log(JSON.stringify({implementation: 'node', version: process.version, "
    "platform: process.platform, arch: process.arch, v8: process.versions.v8, "
    "typeStripping: Boolean(process.features && process.features.typescript)}))"
)
_TEST_INPUT_NAMES = ("package.json", "tsconfig.json", ".npmrc")
_FAILED_LINE = re.compile(r"^not ok \d+ - (\S.*?)(?: # (?:SKIP|TODO))?$", re.MULTILINE)
_FILE_LEVEL = "::<file>"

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
_TRANSPARENT = frozenset(
    {
        "parenthesized_expression",
        "non_null_expression",
        "as_expression",
        "satisfies_expression",
        "type_assertion",
    }
)
_LOGICAL_ASSIGN = frozenset({"&&=", "||=", "??="})
_ATOMIC = frozenset({"string", "template_string", "regex", "jsx_text"})
_COMMENT = "comment"

HOW_TRACED = """\
1. **Instrument a copy.** The target tree is copied to a temporary directory. In that copy, each
   in-scope decision (from the decisions lockfile) is wrapped in a thunk call and each condition in
   a probe call, by inserting text at the exact source positions: `a && b` becomes
   `__rr.s(7, 0, (__rr_h) => (__rr.c(__rr_h, 0, (a)) && __rr.c(__rr_h, 1, (b))))`. The probes
   record the truth value each condition actually evaluated to and return the value unchanged, so
   the program runs as before. Line numbers do not move; the rewritten decision is checked to be
   the original syntax tree plus probe calls only.
2. **Tag every observation with its test.** Each `node --test` file runs in its own process with
   the runtime preloaded. Root-level `beforeEach` / `afterEach` hooks of `node:test` set the
   "current test"; each evaluation of a decision logs one observation (which conditions were
   evaluated, in order, honouring short-circuit, their truth values and the outcome) filed under
   that test. The reporter in the controlling process writes each test's result and requirement
   tags.
"""

LIMITS = """\
- **Source-level only.** What is traced is the TypeScript source of the instrumented copy as
  Node's own type stripping runs it (`node --test` on `.ts` files, Node 23.6 or newer), not the
  bytes that ship. A bundler, transpiler or loader that is not Node's built-in type stripping is
  not covered. Syntax that type stripping rejects (enums, namespaces with values, parameter
  properties, decorators) cannot be run; such a project cannot be traced.
- **`.tsx` is rewritten but not run** by the built-in runner: Node does not run `.tsx` files, so a
  decision in a `.tsx` file is instrumented and checked only when a loader that Node can use is
  configured; without one the traced run fails closed.
- **Assigned booleans (`const ok = a && b; if (ok) {...}`).** The scan merges the declaration and
  the test into one decision. It is traced at the assignment, and only where the tracer proves
  from the source that the read is the next thing that runs after every execution of the
  assignment: `ok` is a `const` or `let` declared by that one initializer directly in a block of
  a function, the name occurs exactly twice in the function (the declaration and one read), the
  read is the whole condition of an `if`, `while` or `for` (not `do`-`while`), the whole test of
  a ternary that is the whole value of its statement, or a `return` value, in the same block, and
  the statements between them are only declarations of literals and functions, never anything
  that can throw (a call, a property access, `await`, `new`) or leave. A negated read (`if
  (!ok)`) records the negated outcome and stores `Boolean(value)` instead of the value; that is
  only done when the read is a `!`, where only truthiness can be seen. A read as a value
  (`return ok`) is traced with the value stored unchanged. Not traceable, each with its own
  reason: `ok && c` or any other combination, a chain, `var`, a name used a third time (a
  closure, a callback, a second read, a reassignment), a read inside a branch or loop body, a
  call or property access in between, `yield`, `??` (the later read tests truthiness, not
  nullishness), and a function that uses `eval` or `with`.
- **Not traceable, reported with a reason and failing closed:** logical assignment (`x ||= y`), a
  decision whose operands contain `yield`, assigned booleans merged from another statement that
  fail the proof above, `switch (true)`, and a source file that already mentions `__rr`.
- **Asynchronous decisions.** A decision whose operands contain `await` runs inside an extra async
  thunk, which adds a few microtask ticks before the value reaches its consumer. The value is not
  changed (it travels in a one-element array, so a promise-valued decision is not unwrapped), but a
  test that depends on exact microtask ordering can change behavior; that shows up as a result
  difference between the plain and the instrumented run and fails the gate.
- **Truthiness.** JavaScript truthiness has no side effects, so the probes never run user code and
  never mark an observation tainted. The exception is `document.all`, which is falsy and not
  nullish.
- **Concurrency.** Observations are filed under the test whose hooks are active; when two tests of
  one file overlap (`concurrency` options), or work runs outside a test (module load, `before`
  hooks, timers that outlive a test), it is filed under a pseudo test that never counts. Setup and
  teardown hooks of a test are filed under that test.
- **Call site.** The runtime refuses a probe call that does not come from the decision's own lines
  of the decision's own file (it reads V8 call sites), but it cannot see column positions.
- **Subprocesses and workers.** Code run in a child process, a worker thread or a different
  runtime is not traced. Tests must be self-contained: `node_modules` is not copied into the
  sandbox, so tests may only use Node built-ins and the project's own files.
- **Test discovery and names.** Tests are the `node:test` tests of the files in `test_args`
  (default `**/*.test.ts`); a test is named `<file>::<describe > it>`. Two tests with the same full
  name in one file are one test to the gate. Requirement tags are read from the `// vv: req:ID`
  comment lines directly above the `it(` / `test(` call, as the `vv` scanner attaches them.
"""


# --------------------------------------------------------------------------------------------
# Reading one source file
# --------------------------------------------------------------------------------------------


class _Parsed:
    """A TypeScript source file as bytes, its tree-sitter tree and the rewriter's indexes."""

    def __init__(self, data: bytes, path: str) -> None:
        from riskrated.decisions import analyzer_typescript as ts

        self.data = data
        self.path = path
        # same grammar choice as the analyzer: `tsx` for .tsx, `typescript` otherwise
        self.tree = ts._parser(ts._grammar_name(path)).parse(data)
        self.root = self.tree.root_node
        if self.root.has_error or self.root.is_missing:
            raise Untraceable("cannot parse source for rewriting (syntax error)")
        self.parents: dict[int, Any] = {}
        self.by_range: dict[tuple[int, int], list[Any]] = {}
        stack = [self.root]
        while stack:
            node = stack.pop()
            self.by_range.setdefault((node.start_byte, node.end_byte), []).append(node)
            for child in reversed(node.children):
                self.parents[child.id] = node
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
        return [c for c in node.named_children if c.type != _COMMENT]

    def peel(self, node: Any) -> Any:
        while node.type in _TRANSPARENT:
            kids = self.named(node)
            if not kids:
                break
            node = kids[-1] if node.type == "type_assertion" else kids[0]
        return node

    @staticmethod
    def operator(node: Any) -> str | None:
        op = node.child_by_field_name("operator")
        return None if op is None else str(op.type)

    def bang_operand(self, node: Any) -> Any:
        if node.type != "unary_expression" or self.operator(node) != "!":
            return None
        return node.child_by_field_name("argument")

    def logic(self, node: Any) -> bool:
        n = self.peel(node)
        if n.type == "binary_expression":
            return self.operator(n) in ("&&", "||")
        operand = self.bang_operand(n)
        return operand is not None and self.logic(operand)

    def compound(self, node: Any) -> bool:
        n = self.peel(node)
        if n.type == "binary_expression":
            return self.operator(n) in ("&&", "||", "??")
        if n.type == "augmented_assignment_expression":
            return self.operator(n) in _LOGICAL_ASSIGN
        operand = self.bang_operand(n)
        return operand is not None and self.logic(operand)

    def norm(self, node: Any) -> str:
        """The leaf text the lock hashes: its tokens joined by spaces, comments dropped, the `!`
        of a non-null assertion dropped."""
        out: list[str] = []
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.type == _COMMENT:
                continue
            if cur.type in _ATOMIC or cur.child_count == 0:
                if cur.type == "!":
                    up = self.parents.get(cur.id)
                    if up is not None and up.type == "non_null_expression":
                        continue
                out.append(self.text(cur))
                continue
            stack.extend(reversed(cur.children))
        return " ".join(out)


@dataclass(slots=True)
class _Located:
    decision: Decision
    node: Any
    leaves: list[Any]
    tree: PosTree
    nullish: bool
    cond_of_pos: list[str]
    is_async: bool
    fold: Folding
    negate: bool = False


def _build(src: _Parsed, node: Any, nullish: bool, leaves: list[Any], depth: int = 0) -> PosTree:
    """The operand tree of one family, following the real evaluation structure; the operands of
    the other family are single (opaque) leaves."""
    if depth > 250:
        raise Untraceable("expression nesting deeper than 250")
    n = src.peel(node)
    if n.type == "binary_expression":
        op = src.operator(n)
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if left is not None and right is not None:
            if not nullish and op in ("&&", "||"):
                pair = [
                    _build(src, left, False, leaves, depth + 1),
                    _build(src, right, False, leaves, depth + 1),
                ]
                return ["and" if op == "&&" else "or", pair]
            if nullish and op == "??":
                pair = [
                    _build(src, left, True, leaves, depth + 1),
                    _build(src, right, True, leaves, depth + 1),
                ]
                return ["or", pair]
    if not nullish:
        operand = src.bang_operand(n)
        if operand is not None:
            return ["not", _build(src, operand, False, leaves, depth + 1)]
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


def _scope_features(node: Any) -> set[str]:
    """`await` / `yield` below `node`, outside nested functions."""
    found: set[str] = set()
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur is not node and cur.type in _FUNCTIONS:
            continue
        if cur.type in ("await_expression", "yield_expression"):
            found.add(cur.type)
        stack.extend(cur.children)
    return found


# --------------------------------------------------------------------------------------------
# A boolean assigned in one statement and read in a later one (`merged_from`)
# --------------------------------------------------------------------------------------------

_JOINED = (
    "this decision was merged from two statements: a boolean assigned earlier is combined with "
    "other conditions here (or through a chain of such assignments), so its conditions are "
    "evaluated in two places and one vector is split between two evaluations, which one probe "
    "thunk cannot record"
)
_NAME_NODES = frozenset(
    {"identifier", "shorthand_property_identifier", "shorthand_property_identifier_pattern"}
)
_INERT_STATEMENTS = frozenset(
    {
        "empty_statement",
        "function_declaration",
        "generator_function_declaration",
        "interface_declaration",
        "type_alias_declaration",
    }
)
_INERT_VALUES = frozenset(
    {
        "number",
        "string",
        "true",
        "false",
        "null",
        "regex",
        "function_expression",
        "generator_function",
        "arrow_function",
    }
)


@dataclass(frozen=True, slots=True)
class _Merge:
    var: str
    negate: bool  # the read is `!ok` (an odd number of `!`): the lock holds the negated decision


def _line(node: Any) -> int:
    return int(node.start_point[0]) + 1


def _inert_value(src: _Parsed, node: Any) -> bool:
    """An initializer that cannot throw, run user code or observe state."""
    n = src.peel(node)
    if n.type in _INERT_VALUES:
        return True
    if n.type == "template_string":
        return not any(c.type == "template_substitution" for c in n.children)
    if n.type == "unary_expression" and src.operator(n) in ("-", "+"):
        arg = n.child_by_field_name("argument")
        return arg is not None and arg.type == "number"
    return False


def _inert(src: _Parsed, stmt: Any) -> bool:
    """A statement that cannot throw, leave or run user code: defining a function does not run it,
    types are erased, a `const n = 1;` only binds a literal."""
    if stmt.type in _INERT_STATEMENTS:
        return True
    if stmt.type != "lexical_declaration":
        return False
    for declarator in src.named(stmt):
        if declarator.type != "variable_declarator":
            return False
        name, value = (
            declarator.child_by_field_name("name"),
            declarator.child_by_field_name("value"),
        )
        if name is None or name.type != "identifier":
            return False
        if value is not None and not _inert_value(src, value):
            return False
    return True


def _merged(src: _Parsed, root: Any, decision: Decision) -> _Merge:
    """Prove the shape in which recording at the assignment is what the read sees.

    `const ok = <decision>; <inert statements>; if (ok) ...` is traced by putting the thunk on the
    initializer: the vector and the value assigned are what the read tests, provided that (1) `ok`
    holds exactly that value when it is read: declared by this initializer, a `const` or `let`
    that the rest of the function never mentions, and (2) every execution of the assignment is
    followed by the read, once, and nothing between can throw or leave, or an evaluation the
    reader never saw would count as evidence. JavaScript can throw from almost any expression (a
    getter, a `valueOf`, a call, a missing object), so "between" is limited to statements that
    provably cannot: this is the adjacency rule. None of this is taken from the analyzer; each
    step is read from the source and anything unproven raises `Untraceable` with its own reason."""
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

    # The decision is the whole initializer of `const var = ...;` directly in a block.
    cur, up = root, src.parents.get(root.id)
    while up is not None and up.type in _TRANSPARENT:
        cur, up = up, src.parents.get(up.id)
    if up is None or up.type != "variable_declarator" or _field(up, "value") != cur.id:
        raise Untraceable(
            f"a boolean merged into this decision is not the whole initializer of a `const` or "
            f"`let` declaration (`const {var} = ...;`); no other assignment is followed"
        )
    name, decl = up.child_by_field_name("name"), src.parents.get(up.id)
    if decl is not None and decl.type == "variable_declaration":
        raise Untraceable(
            f"`{var}` is declared with `var`: the binding is hoisted to the function and outlives "
            "a loop iteration, so the read may not see the value assigned"
        )
    kind = None if decl is None else decl.child_by_field_name("kind")
    if (
        name is None
        or name.type != "identifier"
        or src.text(name) != var
        or decl is None
        or decl.type != "lexical_declaration"
        or kind is None
        or kind.type not in ("const", "let")
    ):
        raise Untraceable(
            f"`{var}` is not a plain `const` or `let` name declared by this initializer"
        )
    if sum(1 for c in src.named(decl) if c.type == "variable_declarator") != 1:
        raise Untraceable(
            f"the declaration of `{var}` declares several names; the others would run between "
            "the assignment and the read"
        )
    block = src.parents.get(decl.id)
    if block is None or block.type not in ("statement_block", "program"):
        raise Untraceable(f"`{var}` is not declared directly in a block")

    # The read is the first thing the statement after the assignment evaluates.
    stmt, negate, pre = _consumer(src, read, var)
    if src.parents.get(stmt.id) != block:
        raise Untraceable(
            f"the read of `{var}` sits inside another statement (a branch, `else`, loop body, "
            "nested block or callback), so it may not run after every execution of the assignment"
        )
    items = src.named(block)
    di = next((k for k, item in enumerate(items) if item == decl), None)
    si = next((k for k, item in enumerate(items) if item == stmt), None)
    if di is None or si is None or si <= di:
        raise Untraceable(f"the read of `{var}` does not follow its assignment in the block")

    # Nothing between the assignment and the read can throw or leave.
    for part in (*items[di + 1 : si], *([pre] if pre is not None else [])):
        if not _inert(src, part):
            kind = part.type.replace("_", " ")
            raise Untraceable(
                f"`{kind}` at line {_line(part)} sits between the assignment of `{var}` and its "
                "read: JavaScript can throw from a call, a property access, `await`, `new` or an "
                "operator, and then the evaluation recorded at the assignment would never be "
                "seen by its reader; only a read that follows directly (or after declarations "
                "of literals and functions) is followed"
            )

    # The name has exactly two occurrences in the function: the declaration and the read.
    fn = src.parents.get(block.id)
    while fn is not None and fn.type not in _FUNCTIONS:
        fn = src.parents.get(fn.id)
    if fn is None:
        raise Untraceable(f"`{var}` is not declared inside a function body")
    stack = [fn]
    while stack:
        n = stack.pop()
        if n.type in _NAME_NODES and src.text(n) == var and n != name and n != read:
            raise Untraceable(
                f"`{var}` appears again at line {_line(n)}: only a declaration and one read are "
                "followed, so the read may not see the value assigned (a closure, a second read "
                "or a reassignment)"
            )
        dynamic = "with" if n.type == "with_statement" else None
        if n.type == "call_expression":
            callee = n.child_by_field_name("function")
            if callee is not None and callee.type == "identifier" and src.text(callee) == "eval":
                dynamic = "eval"
        if dynamic is not None:
            raise Untraceable(
                f"the function uses `{dynamic}` (line {_line(n)}): it can reach `{var}` by name"
            )
        stack.extend(n.children)
    return _Merge(var, negate)


def _field(node: Any, name: str) -> int | None:
    child = node.child_by_field_name(name)
    return None if child is None else int(child.id)


def _consumer(src: _Parsed, read: Any, var: str) -> tuple[Any, bool, Any]:
    """The statement that evaluates `read` first thing, whether the read is negated (an odd number
    of `!`), and the part of that statement run before the read (a `for` initializer)."""
    slot, bangs = read, 0
    while True:
        up = src.parents.get(slot.id)
        if up is not None and up.type in _TRANSPARENT:
            slot = up
        elif up is not None and src.bang_operand(up) is not None:
            slot, bangs = up, bangs + 1
        else:
            break
    up = src.parents.get(slot.id)
    if up is None:
        raise Untraceable(f"the read of `{var}` is not part of a statement")
    cond = _field(up, "condition") == slot.id
    pre = None
    if up.type in ("if_statement", "while_statement") and cond:
        stmt = up
    elif up.type == "for_statement" and cond:
        stmt, pre = up, up.child_by_field_name("initializer")
    elif up.type == "return_statement":
        stmt = up
    elif up.type == "ternary_expression" and cond:
        stmt = _ternary_statement(src, up, var)
    elif up.type == "do_statement" and cond:
        raise Untraceable(
            f"the read of `{var}` is a do-while condition, which runs after the loop body: the "
            "body may leave the block before it"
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
    cur, up = tern, src.parents.get(tern.id)
    while up is not None and up.type in _TRANSPARENT:
        cur, up = up, src.parents.get(up.id)
    if up is not None:
        if up.type in ("return_statement", "expression_statement"):
            return up
        if up.type == "variable_declarator" and _field(up, "value") == cur.id:
            decl = src.parents.get(up.id)
            if (
                decl is not None
                and decl.type == "lexical_declaration"
                and sum(1 for c in src.named(decl) if c.type == "variable_declarator") == 1
            ):
                return decl
        if up.type == "assignment_expression" and _field(up, "right") == cur.id:
            left, stmt = up.child_by_field_name("left"), src.parents.get(up.id)
            if (
                left is not None
                and left.type == "identifier"
                and any(c.type == "=" for c in up.children)
                and stmt is not None
                and stmt.type == "expression_statement"
            ):
                return stmt
    raise Untraceable(
        f"the read of `{var}` is the condition of a ternary that is not the whole value of its "
        "statement, so other operands may run before it"
    )


def _locate(src: _Parsed, decision: Decision) -> _Located:
    if not decision.analyzable:
        raise Untraceable(f"decision is unanalyzable ({decision.unanalyzable_reason})")
    if decision.form == "switch":
        raise Untraceable("switch (true) is a list of guards, not one expression; not traceable")
    span = decision.span
    try:
        start = src.offset(span.start_line, span.start_col)
        end = src.offset(span.end_line, span.end_col)
    except IndexError:
        raise Untraceable("the decision's recorded span is outside the file") from None
    candidates = [
        n
        for n in src.by_range.get((start, end), [])
        if n.type in ("binary_expression", "unary_expression", "augmented_assignment_expression")
        and src.peel(n) is not None
        and src.peel(n).id == n.id
        and src.compound(n)
    ]
    if not candidates:
        raise Untraceable("no logical expression found at the decision's recorded span")
    node = candidates[0]
    if node.type == "augmented_assignment_expression":
        raise Untraceable(
            f"logical assignment `{src.operator(node)}` also assigns; its left operand cannot be "
            "wrapped without changing the assignment, so it is not traceable"
        )
    features = _scope_features(node)
    if "yield_expression" in features:
        raise Untraceable(
            "an operand contains `yield`, which cannot appear inside the probe thunk; not traceable"
        )
    nullish = node.type == "binary_expression" and src.operator(node) == "??"
    merge = None
    if decision.merged_from:
        if nullish:
            raise Untraceable(
                "a `??` decision cannot be merged: it tests null and undefined, but a later read "
                "of the assigned value tests truthiness"
            )
        merge = _merged(src, node, decision)
    leaves: list[Any] = []
    tree = _build(src, node, nullish, leaves)
    fold = Folding(decision)
    cond_of_pos: list[str] = []
    for leaf in leaves:
        text = src.norm(leaf) + (" != null" if nullish else "")
        cond = fold.cond(text)
        if cond is None:
            raise fold.untraceable_text(text)
        cond_of_pos.append(cond)
    rebuilt = _to_expr(tree, cond_of_pos)
    negate = merge is not None and merge.negate
    if negate:
        # The read is `!ok`: the decision the lock holds is the negation of the initializer.
        tree, rebuilt = ["not", tree], Not(rebuilt)
    if not fold.reproduces(rebuilt):
        raise Untraceable(
            "the rewriter's reading of the expression does not reproduce the analyzer's "
            "source_hash; refusing to instrument a decision it cannot read identically"
        )
    return _Located(
        decision,
        node,
        leaves,
        tree,
        nullish,
        cond_of_pos,
        "await_expression" in features,
        fold,
        negate,
    )


# --------------------------------------------------------------------------------------------
# Splicing
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Wrap:
    start: int
    end: int
    open: str
    close: str
    rank: int  # equal ranges: the lower rank is the outer wrap (a leaf probe outside a thunk)


def _apply(data: bytes, wraps: Sequence[_Wrap]) -> bytes:
    """Insert every wrap's text before `start` and after `end`, properly nested. At one offset the
    closers come first (innermost first), then the openers (outermost first)."""
    inserts: dict[int, list[tuple[tuple[int, ...], str]]] = {}
    for w in wraps:
        # sort key: closers (0) before openers (1)
        inserts.setdefault(w.end, []).append(((0, -w.start, -w.rank), w.close))
        inserts.setdefault(w.start, []).append(((1, -w.end, w.rank), w.open))
    out = bytearray()
    last = 0
    for offset in sorted(inserts):
        out += data[last:offset]
        for _, text in sorted(inserts[offset], key=lambda item: item[0]):
            out += text.encode("utf-8")
        last = offset
    out += data[last:]
    return bytes(out)


# --------------------------------------------------------------------------------------------
# The self-check: remove the probes again and compare syntax trees
# --------------------------------------------------------------------------------------------


def _is_name(src: _Parsed, node: Any, name: str) -> bool:
    return bool(node is not None and node.type == "identifier" and src.text(node) == name)


def _probe_call(src: _Parsed, node: Any, member: str) -> Any:
    """The `arguments` node of a `__rr.<member>(...)` call, else None."""
    if node is None or node.type != "call_expression":
        return None
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if fn is None or args is None or fn.type != "member_expression":
        return None
    obj, prop = fn.child_by_field_name("object"), fn.child_by_field_name("property")
    if not _is_name(src, obj, RUNTIME_NAME) or prop is None or src.text(prop) != member:
        return None
    return args


def _only_child(src: _Parsed, node: Any, kind: str) -> Any:
    if node is None or node.type != kind:
        return None
    kids = src.named(node)
    return kids[0] if len(kids) == 1 else None


def _thunk_value(src: _Parsed, node: Any) -> Any:
    """The expression inside a thunk call that `rewrite` inserted (`X`, or `!(X)` for a negated
    merged boolean), else None.

    Shapes: `__rr.s(k, fam, (h) => (V))` and `(await __rr.a(k, fam, async (h) => [(V)]))[0]`."""
    if node.type == "subscript_expression":
        index = node.child_by_field_name("index")
        obj = node.child_by_field_name("object")
        if index is None or src.text(index) != "0":
            return None
        awaited = _only_child(src, obj, "parenthesized_expression")
        call = _only_child(src, awaited, "await_expression")
        args = _probe_call(src, call, "a")
        if args is None:
            return None
        items = src.named(args)
        if len(items) != 3 or items[2].type != "arrow_function":
            return None
        array = items[2].child_by_field_name("body")
        item = _only_child(src, array, "array")
        return _only_child(src, item, "parenthesized_expression")
    args = _probe_call(src, node, "s")
    if args is not None:
        items = src.named(args)
        if len(items) == 3 and items[2].type == "arrow_function":
            body = items[2].child_by_field_name("body")
            return _only_child(src, body, "parenthesized_expression")
    return None


def _probe_payload(src: _Parsed, node: Any) -> Any:
    """The original expression wrapped by a probe or thunk call that `rewrite` inserted, else None.

    Shapes: `__rr.c(h, pos, (X))`, a thunk around `X` (`_thunk_value`) and, for a merged boolean
    whose read is negated, `!THUNK(!(X))`: the stored value is the negation of the negated
    outcome. The source may not mention `__rr`, so a `!` directly in front of a thunk call can only
    be the one `rewrite` inserted."""
    bang = src.bang_operand(node)
    if bang is not None:
        value = _thunk_value(src, bang)
        inner = None if value is None else src.bang_operand(value)
        return None if inner is None else _only_child(src, inner, "parenthesized_expression")
    value = _thunk_value(src, node)
    if value is not None:
        return value
    args = _probe_call(src, node, "c")
    if args is not None:
        items = src.named(args)
        if len(items) == 3 and _is_name(src, items[0], HANDLE_NAME):
            return _only_child(src, items[2], "parenthesized_expression")
    return None


def _token_stream(src: _Parsed, strip: bool) -> list[str]:
    """The syntax tree as a flat list of node types and token texts; with `strip`, every probe
    and thunk is replaced by the expression it wraps."""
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


# --------------------------------------------------------------------------------------------
# rewrite / mutate
# --------------------------------------------------------------------------------------------


def _thunk(k: int, fam: int, is_async: bool, negate: bool = False) -> tuple[str, str]:
    """The text around a decision. With `negate` (a merged boolean read as `!ok`) the thunk
    returns, and so records, the negated value, and the program gets that negation negated again:
    `!__rr.s(k, 0, (h) => (!(X)))` stores `Boolean(X)`, which the read `!ok` cannot tell from X."""
    inner_open, inner_close = ("!(", ")") if negate else ("", "")
    if is_async:
        return (
            f"{'!' if negate else ''}(await {RUNTIME_NAME}.a({k}, {fam}, async ({HANDLE_NAME}) => "
            f"[({inner_open}",
            f"{inner_close})]))[0]",
        )
    return (
        f"{'!' if negate else ''}{RUNTIME_NAME}.s({k}, {fam}, ({HANDLE_NAME}) => ({inner_open}",
        f"{inner_close}))",
    )


def _split_bom(source: str) -> tuple[str, str]:
    return ("\ufeff", source[1:]) if source.startswith("\ufeff") else ("", source)


def rewrite_source(
    source: str,
    decisions: Sequence[Decision],
    k_of: Mapping[str, int],
    *,
    mutation: tuple[str, str] | None = None,
) -> RewriteResult:
    """Instrument `decisions` (all from this file) or, with `mutation=(decision id, condition id)`,
    produce a mutant that negates one condition and carries no probes."""
    if RUNTIME_NAME in source:
        raise Untraceable(f"source already mentions the reserved name {RUNTIME_NAME}")
    result = RewriteResult(source=source)
    if not decisions:
        return result
    bom, text = _split_bom(source)
    data = text.encode("utf-8")
    src = _Parsed(data, decisions[0].path)

    wraps: list[_Wrap] = []
    for decision in sorted(decisions, key=lambda d: (d.span.start_line, d.span.start_col)):
        if mutation is not None and decision.id != mutation[0]:
            continue
        try:
            loc = _locate(src, decision)
        except Untraceable as exc:
            if mutation is not None:
                raise
            result.untraceable[decision.id] = str(exc)
            continue
        if mutation is not None:
            positions = [p for p, c in enumerate(loc.cond_of_pos) if c == mutation[1]]
            if not positions:
                raise Untraceable(
                    f"decision {decision.id} has no condition {mutation[1]!r} to mutate"
                )
            before, after = (
                ("((", ") == null ? false : undefined)") if loc.nullish else ("(!(", "))")
            )
            for p in positions:
                leaf = loc.leaves[p]
                wraps.append(_Wrap(leaf.start_byte, leaf.end_byte, before, after, 0))
            continue
        k = k_of[decision.id]
        fam = FAM_NULLISH if loc.nullish else FAM_TRUTH
        opener, closer = _thunk(k, fam, loc.is_async, loc.negate)
        node = loc.node
        wraps.append(_Wrap(node.start_byte, node.end_byte, opener, closer, 1))
        for p, leaf in enumerate(loc.leaves):
            wraps.append(
                _Wrap(
                    leaf.start_byte,
                    leaf.end_byte,
                    f"{RUNTIME_NAME}.c({HANDLE_NAME}, {p}, (",
                    "))",
                    0,
                )
            )
        result.plans.append(
            DecisionPlan(
                k=k,
                decision_id=decision.id,
                path=decision.path,
                source_hash=decision.source_hash,
                context=CONTEXT_NULLISH if loc.nullish else CONTEXT_TRUTH,
                leaves=tuple(
                    loc.fold.leaf(p, loc.cond_of_pos[p], " ".join(src.text(leaf).split()))
                    for p, leaf in enumerate(loc.leaves)
                ),
                tree=loc.tree,
                line_start=node.start_point[0] + 1,
                line_end=node.end_point[0] + 1,
            )
        )
    if not wraps:
        return result

    new_data = _apply(data, wraps)
    try:
        new_src = _Parsed(new_data, decisions[0].path)
    except Untraceable as exc:
        raise Untraceable(f"rewritten source does not parse: {exc}") from exc
    if mutation is None and _token_stream(new_src, True) != _token_stream(src, False):
        raise Untraceable(
            "structural check failed: removing the probes from the rewritten file does not give "
            "back the original syntax tree"
        )
    result.source = bom + new_data.decode("utf-8")
    return result


# --------------------------------------------------------------------------------------------
# Running node
# --------------------------------------------------------------------------------------------


def resolve_node(settings: TraceSettings, project_root: Path) -> str:
    node = str(settings.options.get("typescript", {}).get("node") or "node")
    if os.sep in node or (os.altsep and os.altsep in node):
        candidate = Path(node)
        return str(candidate if candidate.is_absolute() else (project_root / candidate).resolve())
    return node


def _node_args(settings: TraceSettings) -> list[str]:
    return [str(a) for a in settings.options.get("typescript", {}).get("node_args", [])]


def _base_env() -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not (k.startswith("NODE_") and k not in _ENV_KEEP) and k != "FORCE_COLOR"
    }
    env["NO_COLOR"] = "1"
    env["NODE_NO_WARNINGS"] = "1"
    return env


def _name_pattern(test_id: str) -> str:
    """An anchored regular expression for one test's full name (ancestor names joined by space,
    which is how `--test-name-pattern` matches nested tests)."""
    full = test_id.split("::", 1)[1] if "::" in test_id else test_id
    return "^" + " ".join(re.escape(part) for part in full.split(" > ")) + "$"


def _selection(ids: Sequence[str]) -> list[str]:
    """`node --test` arguments that select exactly the given test ids (files and name patterns)."""
    files: list[str] = []
    patterns: list[str] = []
    for test_id in ids:
        file, sep, _ = test_id.partition("::")
        if not sep:
            continue
        if file not in files:
            files.append(file)
        pattern = _name_pattern(test_id)
        if pattern not in patterns:
            patterns.append(pattern)
    return [*(f"--test-name-pattern={p}" for p in patterns), *files]


def _module_arg(path: Path) -> str:
    return path.resolve().as_uri()


def _command(
    node: str, extra: Sequence[str], runtime_dir: Path, mode: str, args: Sequence[str]
) -> list[str]:
    command = [node, *extra]
    if mode == MODE_TRACE:
        command.append(f"--import={_module_arg(runtime_dir / RUNTIME_MODULE)}")
    command += [
        "--test",
        f"--test-reporter={(runtime_dir / REPORTER_MODULE).resolve()}",
        "--test-reporter-destination=stdout",
        *args,
    ]
    return command


def _portable_command(command: Sequence[str], node: str, runtime_dir: Path) -> list[str]:
    """The node command as stored in the evidence: no absolute local paths."""
    real = runtime_dir.resolve()
    uri = real.as_uri()
    out: list[str] = []
    for i, token in enumerate(command):
        token = token.replace(uri, "<run>/hook").replace(str(real), "<run>/hook")
        out.append((Path(node).name or "node") if i == 0 else token)
    return out


def _is_rerun(role: str) -> bool:
    return role.startswith("rerun-")


class TypeScriptTracer(TracerBase):
    language = "typescript"
    tracer_id = TRACER_ID
    runtime = NODE_RUNTIME
    runner_label = "node --test"
    how_traced = HOW_TRACED
    limits = LIMITS

    def validate_settings(self, settings: TraceSettings) -> None:
        options = settings.options.get("typescript", {})
        unknown = sorted(set(options) - _OPTION_KEYS)
        if unknown:
            raise ConfigError(
                f"[tracing.options.typescript]: unknown key(s) {', '.join(unknown)} "
                f"(known: {', '.join(sorted(_OPTION_KEYS))})"
            )
        node = options.get("node", "node")
        if not isinstance(node, str) or not node:
            raise ConfigError("[tracing.options.typescript].node must be a non-empty string")
        extra = options.get("node_args", [])
        if not isinstance(extra, list) or not all(isinstance(a, str) for a in extra):
            raise ConfigError("[tracing.options.typescript].node_args must be a list of strings")
        for arg in [*extra, *settings.test_args]:
            if arg.split("=", 1)[0] in _FORBIDDEN_ARGS:
                raise ConfigError(
                    f"the node argument {arg!r} is set by the tracer and cannot be given "
                    "(isolation, reporter, loader and preload options are not configurable)"
                )
        if shutil.which(node) is None and not Path(node).is_file():
            raise ConfigError(f"the node executable {node!r} was not found on PATH")

    def rewrite(
        self, source: str, decisions: Sequence[Decision], k_of: Mapping[str, int]
    ) -> RewriteResult:
        return rewrite_source(source, decisions, k_of)

    def mutate(self, source: str, decision: Decision, condition: str) -> str:
        return rewrite_source(source, [decision], {}, mutation=(decision.id, condition)).source

    def _test_args(self, request: RunRequest) -> list[str]:
        if _is_rerun(request.role):
            return _selection(request.args)
        return list(request.args or request.settings.test_args or DEFAULT_TEST_ARGS)

    def run_tests(self, request: RunRequest) -> RunOutcome:
        node = request.executable or resolve_node(request.settings, request.project_root)
        env = _base_env()
        env.update(trace_env(request))
        command = _command(
            node,
            _node_args(request.settings),
            request.runtime_dir,
            request.mode,
            self._test_args(request),
        )
        (request.run_dir / ev.LOGS_DIR).mkdir(exist_ok=True)
        done = run_process(
            command,
            request.sandbox,
            env,
            request.settings.timeout_seconds,
            request.run_dir / ev.LOGS_DIR / f"{request.role}.log",
        )
        return RunOutcome(
            done.exit_code,
            done.seconds,
            _portable_command(done.command, node, request.runtime_dir),
            done.timed_out,
        )

    def run_mutant(self, request: MutantRequest) -> MutantOutcome:
        node = request.executable or resolve_node(request.settings, request.project_root)
        env = _base_env()
        env.update(
            trace_env(
                RunRequest(
                    settings=request.settings,
                    project_root=request.project_root,
                    sandbox=request.sandbox,
                    run_dir=request.scratch,
                    runtime_dir=request.runtime_dir,
                    trace_dir=request.scratch,
                    run_id=request.run_id,
                    role=request.role,
                    mode=MODE_PLAIN,
                    plan_hash="",
                    plan_path=None,
                    manifest_path=None,
                    args=(),
                )
            )
        )
        command = _command(
            node,
            _node_args(request.settings),
            request.runtime_dir,
            MODE_PLAIN,
            _selection(request.tests),
        )
        done = run_process(
            command, request.sandbox, env, request.settings.timeout_seconds, request.log_path
        )
        text = request.log_path.read_text(encoding="utf-8", errors="replace")
        if done.timed_out:
            return MutantOutcome(
                MUTANT_KILLED, (), done.exit_code, "mutant timed out (counts as killed)"
            )
        if done.exit_code == 1:
            failed = sorted({m for m in _FAILED_LINE.findall(text) if not m.endswith(_FILE_LEVEL)})
            if failed:
                return MutantOutcome(MUTANT_KILLED, tuple(failed), done.exit_code, "")
            return MutantOutcome(
                MUTANT_ERROR,
                (),
                done.exit_code,
                "a test file failed to load or run without a failing test (the mutant may not run)",
            )
        if done.exit_code == 0:
            return MutantOutcome(
                MUTANT_SURVIVED,
                (),
                done.exit_code,
                "every exercising test still passed with the condition negated",
            )
        return MutantOutcome(
            MUTANT_ERROR,
            (),
            done.exit_code,
            f"node exit {done.exit_code}: not a test failure",
        )

    def trace_files(self, trace_dir: Path, role: str) -> dict[str, str]:
        return jsonl.list_trace_files(trace_dir, role)

    def collect(
        self, run_dir: Path, record: Mapping[str, Any], role: str
    ) -> tuple[ev.RunData | None, list[str]]:
        return jsonl.collect(run_dir, record, role, tracer_id=self.tracer_id)

    def test_inputs(self, sandbox: Path, traced: ev.RunData) -> dict[str, str]:
        files: set[str] = {n for n in _TEST_INPUT_NAMES if (sandbox / n).is_file()}
        for meta in traced.meta.values():
            rel = Path(meta["file"])
            if not rel.is_absolute() and ".." not in rel.parts:
                files.add(rel.as_posix())
        return {
            rel: ev.sha256_file(sandbox / rel) for rel in sorted(files) if (sandbox / rel).is_file()
        }

    def environment(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]:
        node = resolve_node(settings, project_root)
        try:
            done = subprocess.run(
                [node, "-p", _ENV_SCRIPT],
                cwd=project_root,
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            info = json.loads(done.stdout.strip().splitlines()[-1])
            return info if isinstance(info, dict) else {}
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError, IndexError):
            return {"error": "could not capture the node environment"}

    def portable_settings(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]:
        out = settings.to_json()
        options = out.get("options", {}).get("typescript")
        node = options.get("node") if isinstance(options, dict) else None
        if isinstance(options, dict) and isinstance(node, str) and Path(node).is_absolute():
            try:
                options["node"] = Path(node).relative_to(project_root).as_posix()
            except ValueError:
                options["node"] = Path(node).name
        return out


TRACER = TypeScriptTracer()
