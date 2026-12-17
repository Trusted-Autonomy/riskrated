"""The C and C++ tracers' shared implementation (`langs/c.py`, `langs/cpp.py` are thin).

Instruments source, not binaries: a probe is spliced around each condition and around each whole
decision of a copy of the project, a build command the project configures compiles the copy with a
small pinned C runtime (`runtime_c/`), and a test command runs the result. Operators are never
touched, so `&&` / `||` keep their evaluation order. Apple clang has no `-fcoverage-mcdc`, and an
instrumented source is the same for every compiler, which is why this is the design. See
docs/languages.md section 4 and docs/how-it-traces.md.

A decision the scan merged across two statements (`int ok = a && b; ... if (ok)`: `merged_from`
set) is traced at the assignment: the probes sit on the initializer and the outcome probe records
the value assigned (negated first when the read is `!ok`, see `_Reader._merged`). That is what the
reader sees only when the tracer proves, from the source alone, that the read is the very next
thing that runs after every execution of the assignment; every shape it cannot prove stays
untraceable with its own reason.

Nothing here imports tree-sitter at module level: the module loads without the optional grammars,
and a missing grammar surfaces only when a file is actually rewritten.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import platform
import re
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from riskrated.decisions import analyzer_cfamily as cf
from riskrated.decisions.ir import (
    And,
    Cond,
    Decision,
    Expr,
    Not,
    Or,
    expression_hash,
    normalize,
)
from riskrated.errors import ConfigError
from riskrated.tracing import evidence as ev
from riskrated.tracing import jsonl
from riskrated.tracing.config import TraceSettings
from riskrated.tracing.hookpin import HookPinError, RuntimeArtifact
from riskrated.tracing.plan import DecisionPlan, Leaf, PosTree, RewriteResult, Untraceable
from riskrated.tracing.proc import RunnerError, run_process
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

RUNTIME_DIR = Path(__file__).resolve().parent.parent / "runtime_c"
RUNTIME_FILES = ("riskrated_trace.h", "riskrated_probe.h", "riskrated_trace.c")
# SHA-256 over, for each file in RUNTIME_FILES: name, NUL, bytes, NUL (`RuntimeArtifact.digest`).
# tests/tracing/test_c_runtime_pin.py fails when a runtime file changes and prints the new value.
PINNED_RUNTIME_DIGEST = "5c3956852a175bc11e1151e60788ee6e6b64b18ea0aabddaaafdb0a75765c30d"
RUNTIME = RuntimeArtifact(RUNTIME_DIR, RUNTIME_FILES, PINNED_RUNTIME_DIGEST)

SITES_FILE = "c-sites.tsv"
_OPTION_KEYS = ("build", "test", "executables", "requirements", "test_files")
_SCRUBBED_ENV = (
    "LD_PRELOAD",
    "LD_AUDIT",
    "CPATH",
    "C_INCLUDE_PATH",
    "CPLUS_INCLUDE_PATH",
    "OBJC_INCLUDE_PATH",
    "LIBRARY_PATH",
    "GCC_EXEC_PREFIX",
    "COMPILER_PATH",
    "MAKEFLAGS",
    "MAKEFILES",
    "MFLAGS",
)
_SCRUBBED_PREFIXES = ("DYLD_", "RR_TRACE_")
_SOURCE_SUFFIXES = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".inc", ".inl")
_BUILD_FILE_NAMES = ("Makefile", "makefile", "GNUmakefile", "CMakeLists.txt", "meson.build")
_RESERVED = re.compile(r"\b(?:RRP|rrp)_")
_ESCAPES = frozenset(
    {
        "setjmp",
        "_setjmp",
        "sigsetjmp",
        "longjmp",
        "_longjmp",
        "siglongjmp",
        "vfork",
        "getcontext",
        "swapcontext",
        "makecontext",
        "exit",
        "_exit",
        "_Exit",
        "quick_exit",
        "abort",
        "pthread_exit",
    }
)
_CONSTEXPR = frozenset({"constexpr", "consteval"})
_SIDE_EFFECTS_C = frozenset({"assignment_expression", "update_expression"})
_SIDE_EFFECTS_CPP = _SIDE_EFFECTS_C | frozenset({"new_expression", "delete_expression"})
_SUSPENDS = frozenset({"co_await_expression", "co_yield_statement", "co_yield_expression"})
_LOGIC_OPERATOR_TOKENS = frozenset({"&&", "||", "!", "and", "or", "not"})
_PROBE_MACROS = frozenset({"RRP_C", "RRP_T"})
_MAX_DEPTH = 250
# A merged boolean (see `_Reader._merged`).
_REENTRY = frozenset({"setjmp", "_setjmp", "sigsetjmp", "getcontext"})
_LOOPS = frozenset({"for_statement", "while_statement", "do_statement", "for_range_loop"})
_JUMPS = frozenset({"return_statement", "co_return_statement", "goto_statement", "throw_statement"})
_MAY_THROW = frozenset({"call_expression", "new_expression", "delete_expression", "for_range_loop"})
_SCALAR_TYPES = frozenset({"primitive_type", "sized_type_specifier"})
_JOINED = (
    "this decision was merged from two statements: a boolean assigned earlier is combined with "
    "other conditions here (or through a chain of such assignments), so its conditions are "
    "evaluated in two places and one vector is split between two evaluations, which one probe "
    "pair cannot record"
)

HOW_TRACED = """\
1. **Instrument a copy.** The project is copied to a temporary directory. In the copy, each
   in-scope decision from the decisions lockfile gets a probe call around each condition
   (`RRP_C(k, pos, line, (cond))`) and a begin/end pair around the whole decision. Operators stay
   where they were, so `&&` and `||` short-circuit exactly as before and each condition is
   evaluated once. A probe records the truth value its condition had and returns it. Line numbers
   do not move: a short preamble is prepended and `#line 1` restores the count.
2. **Build and run with the project's own commands.** `[tracing.options.<language>]` names the
   build command (run in the copy, with the pinned runtime on the include path) and the test
   command. The runtime is a small C file the build compiles and links; it writes one JSON-lines
   evidence file per process. The test harness tags each test with `rr_trace_test_begin` and
   `rr_trace_test_end`, or the whole test executable is tagged by its name and its exit code is the
   result.
3. **Same checks as every language.** The rewrite is re-parsed and, with the probes removed, must
   give back the original token stream. The suite is run uninstrumented and instrumented and must
   give identical results. The gate replays every recorded condition vector against the decision's
   short-circuit structure before it counts it.
"""

LIMITS = """\
- **Source level only.** What is traced is the instrumented source built by the project's own
  build command, not the binary that ships. Optimisation, other compilers and other build
  configurations are not covered. The build must be deterministic, must rebuild from source on
  every call, and must compile with the probes in place (a build error fails the whole run).
- **The preprocessor is not run.** A decision written inside a `#define` body is not instrumented
  (it is reported as not analyzable). Code inside `#if` regions is instrumented as written; a branch
  the build does not compile produces no evidence and its decisions fail for want of it. A
  lower-case function-like macro that takes a decision as an argument looks like a call: its
  expansion is not visible, and if it stringizes or discards its argument the probes go with it.
- **Constant-expression contexts fail closed.** Decisions the build must evaluate at compile time
  cannot hold a function call: they are reported as not traceable. That covers `constexpr` and
  `consteval` functions and lambdas, C static-storage initializers, C subscript designators, code
  outside any function body, and bit-wise `&` / `|` between boolean operands (both operands are
  always evaluated, so there is no short-circuit order to record).
- **Side effects.** A condition that contains an assignment, `++` / `--`, `new` or `delete` is
  recorded as tainted and is not used as evidence. A call to a function that has side effects is
  not tainted: the tracer cannot see inside it, and a condition that calls such a function is
  evidence only if the function is idempotent. The gate's tainted-observation text mentions the
  Python wording; it applies here as written.
- **Control flow that leaves an evaluation.** A condition that calls `setjmp`, `longjmp`, `exit`,
  `abort`, `vfork` or a context-switch function, a GNU statement expression, and a C++ `co_await`
  or `co_yield` make the decision not traceable. C++ exceptions are handled (an evaluation an
  exception leaves is closed by a destructor and counted as interrupted); a C `longjmp` or a
  signal handler that leaves an evaluation is not, and the runtime is not async-signal-safe.
- **A boolean assigned, then tested.** `int ok = a && b;` ... `if (ok)` is one merged decision. It
  is traced at the assignment: the conditions' vector and the value assigned are what the read
  sees (`if (!ok)` records the negation; the stored value is unchanged). The tracer proves that
  from the source alone, so only this shape is traced: a plain local of a built-in scalar type
  (in C++ also `auto`; no `static`, `volatile` or class type) declared by this initializer in a
  block, never touched again except by one read; that read is the test of an `if`, `while` or
  `for`, the condition of a ternary that is the whole value of a statement, or a `return`, in a
  later statement of the same block; and nothing in between can leave the block (`return`,
  `goto`, `throw`, `exit`, `longjmp`, a `break` or `continue` that leaves it; in C++ also any
  call, `new`, `delete`, range-`for` or class-type declaration, which can throw), because an
  assignment that runs without its read would record a vector nobody tested. Anything else (a
  read inside another statement, branch, `else` or loop body, `do`-`while`, an `if` with an
  initializer, `ok && c` or a chain of such booleans, a function with `setjmp`) stays not
  traceable with its reason. Not detected: a `longjmp` or signal out of a called function, and in
  C++ an overloaded operator or conversion that throws.
- **C++.** A file that declares `operator&&`, `operator||` or `operator!` is not traceable (a use
  of an overload elsewhere is not detectable). A template or inline function is one source
  decision whatever its instantiations: observations from all of them merge. A `.h` file shared by
  C and C++ is read as C.
- **Tests, threads and processes.** Setup and teardown are not distinguished: everything an
  evaluation does is filed under the test that was current when it began. Threads share the
  process-wide current test. A forked child writes its own evidence file; a child that leaves
  through `_exit` without `rr_trace_finish`, a process that is killed or that calls `exec`, and a
  crashing test leave an unfinished file, which fails the run. Recursion deeper than 64 open
  evaluations of decisions loses the deeper evidence (counted, not guessed).
- **Trust.** The runtime's version string reaches it through an environment variable set by the
  tracer, not by the runtime itself. The tracer checks the runtime directory against its pin before
  every build, but a test that forges evidence is not detected beyond the replay check.
- **Platform.** POSIX only (pthreads, `fork`, `open`), GCC or Clang (GNU attributes), no MSVC. The
  compiler's own `-fcoverage-mcdc` is not used.
"""


# --------------------------------------------------------------------------------------------
# options
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class COptions:
    build: tuple[tuple[str, ...], ...]
    test: tuple[str, ...]
    executables: tuple[str, ...]
    requirements: Mapping[str, tuple[str, ...]]
    test_files: tuple[str, ...]


def _strings(value: object, what: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f"{what} must be a non-empty list of non-empty strings")
    return tuple(value)


def _relative(paths: Sequence[str], what: str) -> None:
    for p in paths:
        if os.path.isabs(p) or ".." in Path(p).parts:
            raise ConfigError(f"{what}: {p!r} must be a path inside the project (no absolute path)")


def parse_options(settings: TraceSettings) -> COptions:
    table = dict(settings.options.get(settings.language, {}))
    unknown = sorted(set(table) - set(_OPTION_KEYS))
    where = f"[tracing.options.{settings.language}]"
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {', '.join(unknown)}; known: {_OPTION_KEYS}")
    raw_build = table.get("build")
    if raw_build is None:
        raise ConfigError(f"{where}: `build` is required (the command that builds the tests)")
    if isinstance(raw_build, list) and raw_build and all(isinstance(s, list) for s in raw_build):
        build = tuple(_strings(step, f"{where} build step") for step in raw_build)
    else:
        build = (_strings(raw_build, f"{where} build"),)
    has_test = "test" in table
    has_exes = "executables" in table
    if has_test == has_exes:
        raise ConfigError(f"{where}: set exactly one of `test` (a harness) or `executables`")
    test = _strings(table["test"], f"{where} test") if has_test else ()
    exes = _strings(table["executables"], f"{where} executables") if has_exes else ()
    _relative(test[:1], f"{where} test")
    _relative(exes, f"{where} executables")
    if len(set(exes)) != len(exes):
        raise ConfigError(f"{where}: `executables` lists a name twice")
    requirements: dict[str, tuple[str, ...]] = {}
    raw_req = table.get("requirements", {})
    if not isinstance(raw_req, dict):
        raise ConfigError(f"{where}: `requirements` must map an executable to requirement ids")
    for name, ids in raw_req.items():
        if name not in exes:
            raise ConfigError(f"{where}: `requirements` names {name!r}, which is not an executable")
        requirements[str(name)] = _strings(ids, f"{where} requirements.{name}")
    test_files: tuple[str, ...] = ()
    if "test_files" in table:
        test_files = _strings(table["test_files"], f"{where} test_files")
        _relative(test_files, f"{where} test_files")
    return COptions(build, test, exes, requirements, test_files)


def _substitute(argv: Sequence[str], runtime_dir: Path) -> list[str]:
    return [a.replace("{runtime}", str(runtime_dir)) for a in argv]


def _stored_command(options: COptions, settings: TraceSettings) -> list[str]:
    """The build and test commands as stored in the record: placeholders, no absolute paths."""
    out: list[str] = []
    for step in options.build:
        out.extend([*step, "&&"])
    if options.test:
        out.extend([*options.test, *settings.test_args])
    else:
        out.extend(["<each of:", *options.executables, ">"])
    return out


# --------------------------------------------------------------------------------------------
# reading a source file (independent of the analyzer; the hash check ties them together)
# --------------------------------------------------------------------------------------------

_PARSERS: dict[bool, Any] = {}


def _parser(cpp: bool) -> Any:
    if cpp not in _PARSERS:
        try:
            ts = importlib.import_module("tree_sitter")
            grammar = importlib.import_module("tree_sitter_cpp" if cpp else "tree_sitter_c")
        except ImportError as exc:
            raise RunnerError(
                "cannot trace C/C++: the optional grammar packages are not installed "
                "(pip install 'riskrated[c]' or 'riskrated[cpp]')"
            ) from exc
        _PARSERS[cpp] = ts.Parser(ts.Language(grammar.language()))
    return _PARSERS[cpp]


@dataclass(slots=True)
class _Located:
    root: Any
    tree: PosTree
    leaves: list[Any]
    conds: list[str]
    texts: list[str]
    tainted: list[bool]
    negated: bool = False  # a merged boolean whose read is `!ok`: the outcome is recorded negated


@dataclass(frozen=True, slots=True)
class _Merge:
    var: str
    negate: bool


@dataclass(slots=True)
class _Wrap:
    start: int
    end: int
    open_text: str
    close_text: str
    order: int


def _collapse(text: str) -> str:
    return " ".join(text.split())


class _Reader:
    """One parsed source file: finds a decision's nodes and checks them against the lock."""

    def __init__(self, source: str, cpp: bool) -> None:
        self.cpp = cpp
        self.bom = source.startswith("\ufeff")
        text = source[1:] if self.bom else source
        self.text = text
        self.original = text.encode("utf-8")
        parse_text = text
        if not cpp:
            parse_text = cf._CPP_GUARD.sub(lambda m: re.sub(r"[^\n]", " ", m.group()), text)
        self.data = parse_text.encode("utf-8")
        tree = _parser(cpp).parse(self.data)
        if tree.root_node.has_error or tree.root_node.is_missing:
            raise Untraceable("tree-sitter cannot parse this file, so no probes can be placed")
        self.tree = tree  # keep alive: nodes point into it
        self.root = tree.root_node
        self.side_effects = _SIDE_EFFECTS_CPP if cpp else _SIDE_EFFECTS_C
        self.file_reason = self._file_reason()

    # ------------------------------------------------------------------ helpers

    def node_text(self, node: Any) -> str:
        return self.data[node.start_byte : node.end_byte].decode("utf-8", errors="replace")

    @staticmethod
    def named(node: Any) -> list[Any]:
        return [c for c in node.named_children if c.type not in cf._COMMENTS]

    def peel(self, node: Any) -> Any:
        while node.type == "parenthesized_expression":
            inner = self.named(node)
            if len(inner) != 1:
                break
            node = inner[0]
        return node

    @staticmethod
    def operator(node: Any) -> str | None:
        op = node.child_by_field_name("operator")
        return None if op is None else str(op.type)

    def bang_operand(self, node: Any) -> Any:
        if node.type != "unary_expression" or self.operator(node) not in cf._NOT:
            return None
        return node.child_by_field_name("argument")

    def strict_bool(self, node: Any) -> bool:
        n = self.peel(node)
        if n.type in ("true", "false"):
            return True
        if n.type == "binary_expression":
            op = self.operator(n)
            if op in cf._COMPARISON_OPS or op in cf._AND or op in cf._OR:
                return True
            if op in cf._BIT_AND or op in cf._BIT_OR:
                return self.strict_bool(n.child_by_field_name("left")) and self.strict_bool(
                    n.child_by_field_name("right")
                )
            return False
        return self.bang_operand(n) is not None

    def compound(self, node: Any) -> bool:
        n = self.peel(node)
        if n.type == "binary_expression":
            op = self.operator(n)
            if op in cf._AND or op in cf._OR:
                return True
            if op in cf._BIT_AND or op in cf._BIT_OR:
                return self.strict_bool(n.child_by_field_name("left")) and self.strict_bool(
                    n.child_by_field_name("right")
                )
            return False
        if n.type == "unary_expression":
            operand = self.bang_operand(n)
            return operand is not None and self.compound(operand)
        return False

    def norm(self, node: Any) -> str:
        out: list[str] = []
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.type in cf._COMMENTS:
                continue
            if cur.type in cf._ATOMIC or cur.child_count == 0:
                out.append(self.node_text(cur))
                continue
            stack.extend(reversed(cur.children))
        return " ".join(out)

    @staticmethod
    def descendants(node: Any, *, into_lambdas: bool = True) -> Any:
        stack = [node]
        while stack:
            cur = stack.pop()
            yield cur
            if not into_lambdas and cur.type == "lambda_expression":
                continue
            stack.extend(cur.children)

    def _file_reason(self) -> str | None:
        if _RESERVED.search(self.text):
            return "the file uses names reserved for the probe runtime (RRP_ / rrp_ prefixes)"
        if self.cpp:
            for node in self.descendants(self.root):
                if node.type == "operator_name" and any(
                    c.type in _LOGIC_OPERATOR_TOKENS for c in node.children
                ):
                    return (
                        "this file declares operator&&, operator|| or operator!: for class "
                        "operands those are function calls, so the short-circuit model and the "
                        "probes' truth-value reading may not hold"
                    )
        return None

    # ------------------------------------------------------------------ locating a decision

    def locate(self, decision: Decision) -> _Located:
        if self.file_reason is not None:
            raise Untraceable(self.file_reason)
        if not decision.analyzable:
            raise Untraceable(
                f"the decision is not analyzable ({decision.unanalyzable_reason}); "
                "probes cannot be placed on an opaque expression"
            )
        node = self._node_at(decision.span)
        if (
            node is None
            or node.type not in ("binary_expression", "unary_expression")
            or not self.compound(node)
        ):
            raise Untraceable("the decision's expression was not found at its locked position")
        merge = self._merged(node, decision) if decision.merged_from else None
        located = self._read(node, decision, negate=merge is not None and merge.negate)
        self._context_checks(node, located)
        return located

    def _node_at(self, span: Any) -> Any:
        """The node that spans exactly `span`, else None."""
        start = (span.start_line - 1, span.start_col)
        end = (span.end_line - 1, span.end_col)
        node = self.root.descendant_for_point_range(start, end)
        if node is None or node.start_point != start or node.end_point != end:
            return None
        return node

    def _read(self, root: Any, decision: Decision, *, negate: bool = False) -> _Located:
        by_norm = {c.normalized: c.id for c in decision.conditions}
        leaves: list[Any] = []
        conds: list[str] = []
        used_bit = False

        def build(node: Any, depth: int) -> tuple[PosTree, Expr]:
            nonlocal used_bit
            if depth > _MAX_DEPTH:
                raise Untraceable("the expression nests too deeply")
            n = self.peel(node)
            if n.type == "binary_expression":
                op = self.operator(n)
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                is_logic = op in cf._AND or op in cf._OR
                is_bit = (
                    (op in cf._BIT_AND or op in cf._BIT_OR)
                    and self.strict_bool(left)
                    and self.strict_bool(right)
                )
                if is_logic or is_bit:
                    used_bit = used_bit or is_bit
                    lt, le = build(left, depth + 1)
                    rt, re_ = build(right, depth + 1)
                    is_and = op in cf._AND or op in cf._BIT_AND
                    return (
                        ["and" if is_and else "or", [lt, rt]],
                        And((le, re_)) if is_and else Or((le, re_)),
                    )
            if n.type == "unary_expression":
                operand = self.bang_operand(n)
                if operand is not None:
                    sub, sub_e = build(operand, depth + 1)
                    return ["not", sub], Not(sub_e)
            norm = self.norm(n)
            cond = by_norm.get(norm)
            if cond is None:
                raise Untraceable("a condition's text does not match the decisions lockfile")
            leaves.append(n)
            conds.append(cond)
            return ["c", len(leaves) - 1], Cond(cond)

        tree, expr = build(root, 0)
        if used_bit:
            raise Untraceable(
                "the decision uses a non-short-circuit & or | between boolean operands: both "
                "operands are always evaluated, so a short-circuit replay cannot accept the "
                "recorded vectors"
            )
        if negate:
            # The read is `!ok`: the decision the lock holds is the negation of the initializer.
            tree, expr = ["not", tree], Not(expr)
        if expression_hash(normalize(expr), decision.texts) != decision.source_hash:
            raise Untraceable(
                "the expression read for instrumentation does not hash to the locked decision "
                "(the analyzer and the tracer read it differently)"
            )
        texts = [_collapse(self.node_text(leaf)) for leaf in leaves]
        tainted = [self._tainted(leaf) for leaf in leaves]
        return _Located(root, tree, leaves, conds, texts, tainted, negate)

    def _tainted(self, leaf: Any) -> bool:
        return any(n.type in self.side_effects for n in self.descendants(leaf, into_lambdas=False))

    def _context_checks(self, root: Any, located: _Located) -> None:
        for n in self.descendants(root, into_lambdas=False):
            if n.type in _SUSPENDS:
                raise Untraceable(
                    "the decision contains co_await or co_yield: an evaluation that can suspend "
                    "cannot be recorded"
                )
            if n.type == "parenthesized_expression" and any(
                c.type == "compound_statement" for c in n.named_children
            ):
                raise Untraceable(
                    "the decision contains a GNU statement expression: control flow can leave "
                    "the evaluation"
                )
            if n.type == "call_expression":
                fn = n.child_by_field_name("function")
                name = self.node_text(fn) if fn is not None and fn.type == "identifier" else ""
                if name in _ESCAPES:
                    raise Untraceable(
                        f"a condition calls {name}(): control can leave the evaluation half way"
                    )
        function: Any = None
        node = root.parent
        while node is not None:
            if node.type == "function_definition" and function is None:
                function = node
            if node.type == "function_definition" and any(
                c.type == "type_qualifier" and self.node_text(c) in _CONSTEXPR
                for c in node.children
            ):
                raise Untraceable(
                    "the decision is inside a constexpr or consteval function: a probe is a "
                    "function call and is not allowed in constant evaluation"
                )
            if node.type == "lambda_expression" and any(
                c.type == "type_qualifier" and self.node_text(c) in _CONSTEXPR
                for d in node.children
                for c in ([d, *d.children] if d.type != "compound_statement" else [])
            ):
                raise Untraceable(
                    "the decision is inside a constexpr lambda: a probe is not allowed in "
                    "constant evaluation"
                )
            if not self.cpp and node.type == "declaration":
                if any(
                    c.type == "storage_class_specifier" and self.node_text(c) in cf._STATIC_STORAGE
                    for c in node.children
                ):
                    raise Untraceable(
                        "the decision initializes an object of static storage duration: C "
                        "requires a constant expression there and a probe is a function call"
                    )
            if not self.cpp and node.type == "subscript_designator":
                raise Untraceable(
                    "the decision is a designator index: C requires a constant expression there"
                )
            node = node.parent
        if function is None:
            raise Untraceable("the decision is outside any function body (a static initializer)")
        body = function.child_by_field_name("body")
        inits = [c for c in function.children if c.type == "field_initializer_list"]
        inside = [x for x in (body, *inits) if x is not None]
        if not any(root.start_byte >= x.start_byte and root.end_byte <= x.end_byte for x in inside):
            raise Untraceable(
                "the decision is in a declaration of the function (a default argument), not in "
                "its body"
            )

    # ------------------------------------------------------------------ a merged boolean

    def _merged(self, root: Any, decision: Decision) -> _Merge:
        """Prove the shape in which recording at the assignment is what the read sees.

        `T ok = <decision>; <statements>; if (ok) ...` is traced by putting the probes on the
        initializer and recording the value assigned as the outcome. The gate then counts the
        vector and outcome the read tested, provided that (1) `ok` holds exactly that value when it
        is read: it is a built-in scalar, declared by this initializer, never touched again except
        by the one read; and (2) every execution of the assignment is followed by the read, once,
        with nothing in between that can leave: otherwise an evaluation the reader never saw
        (a `continue` that repeats the assignment in a loop, a `return`, a read in a branch) would
        be recorded as evidence. None of this is taken from the analyzer; each step is read from
        the source and anything unproven raises `Untraceable` with its own reason."""
        read = self._node_at(decision.merged_from[0]) if len(decision.merged_from) == 1 else None
        if read is None or read.type != "identifier":
            raise Untraceable(_JOINED)
        var = self.node_text(read)

        # The decision is the whole initializer of `T var = ...;` directly in a block.
        cur, up = root, root.parent
        while up is not None and up.type == "parenthesized_expression":
            cur, up = up, up.parent
        if up is None or up.type != "init_declarator" or up.child_by_field_name("value") != cur:
            raise Untraceable(
                f"a boolean merged into this decision is not the initializer of a local "
                f"declaration (`T {var} = ...;`); no other assignment is followed"
            )
        name, decl = up.child_by_field_name("declarator"), up.parent
        block = None if decl is None else decl.parent
        if (
            name is None
            or name.type != "identifier"
            or self.node_text(name) != var
            or decl is None
            or decl.type != "declaration"
            or block is None
            or block.type != "compound_statement"
        ):
            raise Untraceable(
                f"`{var}` is not a plain name declared directly in a block by this initializer"
            )
        self._merged_type(decl, var)

        # The read is the first thing the statement after the assignment evaluates.
        stmt, negate, pre = self._consumer(read, var)
        if stmt.parent != block:
            raise Untraceable(
                f"the read of `{var}` sits inside another statement (a branch, `else`, loop body "
                "or nested block), so it may not run after every execution of the assignment"
            )
        di, si = self._index_in(block, decl), self._index_in(block, stmt)
        if di is None or si is None or si <= di:
            raise Untraceable(f"the read of `{var}` does not follow its assignment in the block")

        # Nothing between the assignment and the read can leave the block.
        later = decl.children[decl.children.index(up) + 1 :]
        for part in (*block.children[di + 1 : si], *later, *([pre] if pre is not None else [])):
            self._flow(part, block, var)

        # The name has exactly two occurrences in the function: the declaration and the read.
        fn = block.parent
        while fn is not None and fn.type != "function_definition":
            fn = fn.parent
        if fn is None:
            raise Untraceable(f"`{var}` is not declared inside a function body")
        for n in self.descendants(fn):
            if n.type == "labeled_statement":
                raise Untraceable(
                    f"the function uses a label (line {_line(n)}): a `goto` could enter between "
                    f"the assignment of `{var}` and its read"
                )
            if n.type == "identifier" and self.node_text(n) == var and n != name and n != read:
                raise Untraceable(
                    f"`{var}` appears again at line {_line(n)}: only a declaration and one read "
                    "are followed, so the read may not see the value assigned"
                )
            if n.type == "call_expression":
                fname = self._callee(n)
                if fname in _REENTRY:
                    raise Untraceable(
                        f"the function calls {fname}(): control can re-enter it, so an assignment "
                        "could run again before its read"
                    )
        return _Merge(var, negate)

    def _merged_type(self, decl: Any, var: str) -> None:
        for c in decl.children:
            text = self.node_text(c)
            if c.type == "storage_class_specifier" or (
                c.type == "type_qualifier" and text != "const"
            ):
                raise Untraceable(
                    f"`{var}` is declared `{text}`: a static, volatile or otherwise qualified "
                    "variable may hold another value, or an older one, when it is read"
                )
        typ = decl.child_by_field_name("type")
        if typ is None or not (
            typ.type in _SCALAR_TYPES
            or (
                self.cpp
                and typ.type == "placeholder_type_specifier"
                and self.node_text(typ) == "auto"
            )
            or (not self.cpp and typ.type == "type_identifier")
        ):
            shown = "?" if typ is None else _collapse(self.node_text(typ))
            raise Untraceable(
                f"`{var}` is declared as `{shown}`: only a built-in scalar type (in C++ also "
                "`auto`) is followed, because a class type is tested through its own conversion, "
                "not through the value assigned"
            )

    def _consumer(self, read: Any, var: str) -> tuple[Any, bool, Any]:
        """The statement that evaluates `read` first thing, whether the read is negated (an odd
        number of `!`), and the part of that statement run before the read (a `for` initializer)."""
        slot, bangs = read, 0
        up = slot.parent
        while up is not None:
            if up.type == "parenthesized_expression":
                slot = up
            elif self.bang_operand(up) is not None:
                slot, bangs = up, bangs + 1
            else:
                break
            up = slot.parent
        if (
            up is not None
            and up.type == "condition_clause"
            and up.child_by_field_name("value") == slot
        ):
            if up.child_by_field_name("initializer") is not None:
                raise Untraceable(
                    f"the read of `{var}` is the condition of an `if` with an initializer, "
                    "which runs before it"
                )
            slot, up = up, up.parent
        if up is None:
            raise Untraceable(f"the read of `{var}` is not part of a statement")
        cond = up.child_by_field_name("condition") == slot
        pre = None
        if up.type in ("if_statement", "while_statement") and cond:
            stmt = up
        elif up.type == "for_statement" and cond:
            stmt, pre = up, up.child_by_field_name("initializer")
        elif up.type == "return_statement":
            stmt = up
        elif up.type == "conditional_expression" and cond:
            stmt = self._ternary_statement(up, var)
        elif up.type == "do_statement":
            raise Untraceable(
                f"the read of `{var}` is a do-while condition, which runs after the loop body: "
                "the body may leave the block before it"
            )
        else:
            raise Untraceable(
                f"the read of `{var}` is used as a {up.type.replace('_', ' ')}, not as the test "
                "of an if, while, for or ternary or as a returned value"
            )
        return stmt, bangs % 2 == 1, pre

    def _ternary_statement(self, tern: Any, var: str) -> Any:
        """The statement whose whole value is the ternary `tern` (nothing runs before its
        condition), else Untraceable."""
        cur, up = tern, tern.parent
        while up is not None and up.type == "parenthesized_expression":
            cur, up = up, up.parent
        if up is not None:
            if up.type in ("return_statement", "expression_statement"):
                return up
            if up.type == "init_declarator" and up.child_by_field_name("value") == cur:
                decl = up.parent
                if (
                    decl is not None
                    and decl.type == "declaration"
                    and len(decl.children_by_field_name("declarator")) == 1
                ):
                    return decl
            if up.type == "assignment_expression" and up.child_by_field_name("right") == cur:
                left, stmt = up.child_by_field_name("left"), up.parent
                if (
                    left is not None
                    and left.type == "identifier"
                    and self.operator(up) == "="
                    and stmt is not None
                    and stmt.type == "expression_statement"
                ):
                    return stmt
        raise Untraceable(
            f"the read of `{var}` is the condition of a ternary that is not the whole value of "
            "its statement, so other operands may run before it"
        )

    @staticmethod
    def _index_in(block: Any, node: Any) -> int | None:
        for k, item in enumerate(block.children):
            if item == node:
                return k
        return None

    def _callee(self, node: Any) -> str:
        fn = node.child_by_field_name("function")
        return self.node_text(fn) if fn is not None and fn.type == "identifier" else ""

    def _flow(self, node: Any, block: Any, var: str) -> None:
        """`node` runs between a recorded assignment and its read: it must not be able to leave."""
        where = f"between the assignment of `{var}` and its read"
        stack = [node]
        while stack:
            cur = stack.pop()
            kind = cur.type
            if kind in cf._COMMENTS:
                continue
            word = kind.removesuffix("_statement").removesuffix("_expression").replace("_", "-")
            if kind in _JUMPS or kind in _SUSPENDS:
                raise Untraceable(
                    f"`{word}` at line {_line(cur)}, {where}, can leave before the read: the "
                    "evaluation recorded at the assignment would never be seen by its reader"
                )
            if kind in ("break_statement", "continue_statement") and not self._stays(cur, block):
                raise Untraceable(
                    f"`{word}` at line {_line(cur)}, {where}, leaves the block before the read "
                    "(in a loop the assignment would run again unread): the evaluation recorded "
                    "at the assignment would never be seen by its reader"
                )
            if kind == "call_expression" and self._callee(cur) in _ESCAPES:
                raise Untraceable(
                    f"a call to {self._callee(cur)}() at line {_line(cur)}, {where}, can leave "
                    "before the read"
                )
            if self.cpp and (
                kind in _MAY_THROW or (kind == "declaration" and not self._scalar(cur))
            ):
                raise Untraceable(
                    f"C++ code at line {_line(cur)}, {where}, can throw (a call, `new`, "
                    "`delete`, a range-for or a class-type declaration): the read would be "
                    "skipped and the evaluation recorded at the assignment never seen"
                )
            if kind == "lambda_expression":  # defining a lambda does not run its body
                body = cur.child_by_field_name("body")
                stack.extend(c for c in cur.children if c != body)
                continue
            stack.extend(cur.children)

    def _scalar(self, decl: Any) -> bool:
        typ = decl.child_by_field_name("type")
        return typ is not None and (
            typ.type in _SCALAR_TYPES
            or (typ.type == "placeholder_type_specifier" and self.node_text(typ) == "auto")
        )

    @staticmethod
    def _stays(jump: Any, block: Any) -> bool:
        """Does the `break` / `continue` end at a loop (or, for `break`, a switch) inside the
        statement it sits in, so that it does not leave the block?"""
        targets = _LOOPS | ({"switch_statement"} if jump.type == "break_statement" else frozenset())
        cur = jump.parent
        while cur is not None and cur != block:
            if cur.type in targets:
                return True
            cur = cur.parent
        return False


# --------------------------------------------------------------------------------------------
# splicing
# --------------------------------------------------------------------------------------------


def _apply(source: bytes, wraps: Sequence[_Wrap]) -> bytes:
    """Insert the open/close texts of properly nested wrappers (outer first at equal starts)."""
    opens: dict[int, list[_Wrap]] = {}
    closes: dict[int, list[_Wrap]] = {}
    for w in wraps:
        opens.setdefault(w.start, []).append(w)
        closes.setdefault(w.end, []).append(w)
    out = bytearray()
    cursor = 0
    for pos in sorted(set(opens) | set(closes)):
        out += source[cursor:pos]
        cursor = pos
        for w in sorted(closes.get(pos, ()), key=lambda x: (-x.start, -x.order)):
            out += w.close_text.encode()
        for w in sorted(opens.get(pos, ()), key=lambda x: (-x.end, x.order)):
            out += w.open_text.encode()
    out += source[cursor:]
    return bytes(out)


def _file_tag(path: str) -> str:
    return "f" + hashlib.sha256(path.encode("utf-8")).hexdigest()[:10]


def _preamble(path: str, ks: Sequence[int]) -> str:
    tag = _file_tag(path)
    return (
        "#include <riskrated_probe.h>\n"
        f"#ifndef RRP_TU_{tag}\n"
        f"#define RRP_TU_{tag}\n"
        f"RRP_LOADED({tag}, {', '.join(str(k) for k in ks)});\n"
        "#endif\n"
        "#line 1\n"
    )


def _line(node: Any) -> int:
    return int(node.start_point[0]) + 1


def _tokens(reader: _Reader, node: Any, *, strip: bool) -> list[str]:
    out: list[str] = []
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type in cf._COMMENTS:
            continue
        if strip:
            payload = _payload(reader, cur)
            if payload is not None:
                stack.append(payload)
                continue
        if cur.type in cf._ATOMIC or cur.child_count == 0:
            out.append(reader.node_text(cur))
            continue
        stack.extend(reversed(cur.children))
    return out


def _call_args(reader: _Reader, node: Any, names: frozenset[str]) -> list[Any] | None:
    if node.type != "call_expression":
        return None
    fn = node.child_by_field_name("function")
    if fn is None or fn.type != "identifier" or reader.node_text(fn) not in names:
        return None
    args = node.child_by_field_name("arguments")
    return None if args is None else reader.named(args)


def _only_child(reader: _Reader, node: Any) -> Any:
    if node is None or node.type != "parenthesized_expression":
        return None
    kids = reader.named(node)
    return kids[0] if len(kids) == 1 else None


def _decision_payload(reader: _Reader, node: Any) -> Any:
    """What the begin/end pair around a whole decision wraps, else None."""
    if node.type == "parenthesized_expression":
        inner = _only_child(reader, node)
        if inner is not None and inner.type == "comma_expression":
            left, right = inner.child_by_field_name("left"), inner.child_by_field_name("right")
            if (
                left is not None
                and right is not None
                and _call_args(reader, left, frozenset({"RRP_BEGIN"})) is not None
            ):
                end_args = _call_args(reader, right, frozenset({"RRP_END"}))
                if end_args is not None and len(end_args) == 3:
                    return _only_child(reader, end_args[2])
    return None


def _payload(reader: _Reader, node: Any) -> Any:
    """What a probe wraps, if `node` is one of the shapes the tracer writes; else None.

    The shapes: `RRP_C(k, pos, line, (cond))`; `(RRP_BEGIN(k), RRP_END(k, line, (decision)))`; and
    for a merged boolean read as `!ok`, `!(RRP_BEGIN(k), RRP_END(k, line, (!(decision))))`, whose
    two added `!` cancel, so the value stored is the decision's own."""
    args = _call_args(reader, node, _PROBE_MACROS)
    if args is not None and len(args) == 4:
        return _only_child(reader, args[3])
    decision = _decision_payload(reader, node)
    if decision is not None:
        return decision
    operand = reader.bang_operand(node)
    if operand is not None:
        negated = _decision_payload(reader, operand)
        if negated is not None and reader.bang_operand(negated) is not None:
            return _only_child(reader, reader.bang_operand(negated))
    return None


def _check_rewrite(original: _Reader, rewritten: bytes, cpp: bool) -> None:
    """The rewritten body must parse, and with the probes removed be the original token stream."""
    text = rewritten.decode("utf-8")
    after = _Reader(text, cpp)
    if _tokens(after, after.root, strip=True) != _tokens(original, original.root, strip=False):
        raise Untraceable(
            "self-check failed: with the probes removed the rewritten file is not the original "
            "token stream"
        )


def rewrite_cfamily(
    source: str, decisions: Sequence[Decision], k_of: Mapping[str, int], *, cpp: bool
) -> RewriteResult:
    result = RewriteResult(source)
    if not decisions:
        return result
    reader = _Reader(source, cpp)
    wraps: list[_Wrap] = []
    order = 0
    traced: list[int] = []
    for decision in sorted(decisions, key=lambda d: (d.span.start_line, d.span.start_col)):
        try:
            loc = reader.locate(decision)
        except Untraceable as exc:
            result.untraceable[decision.id] = str(exc)
            continue
        k = k_of[decision.id]
        line = _line(loc.root)
        if loc.negated:
            # The read is `!ok` but `ok` must keep the initializer's value: record the negation
            # (the decision the lock holds) and negate it back.
            open_text = f"!(RRP_BEGIN({k}), RRP_END({k}, {line}, (!("
            close_text = "))))"
        else:
            open_text = f"(RRP_BEGIN({k}), RRP_END({k}, {line}, ("
            close_text = ")))"
        wraps.append(_Wrap(loc.root.start_byte, loc.root.end_byte, open_text, close_text, order))
        order += 1
        for pos, leaf in enumerate(loc.leaves):
            macro = "RRP_T" if loc.tainted[pos] else "RRP_C"
            wraps.append(
                _Wrap(
                    leaf.start_byte,
                    leaf.end_byte,
                    f"{macro}({k}, {pos}, {_line(leaf)}, (",
                    "))",
                    order,
                )
            )
            order += 1
        traced.append(k)
        result.plans.append(
            DecisionPlan(
                k=k,
                decision_id=decision.id,
                path=decision.path,
                source_hash=decision.source_hash,
                context=decision.form,
                leaves=tuple(Leaf(p, loc.conds[p], loc.texts[p]) for p in range(len(loc.leaves))),
                tree=loc.tree,
                line_start=_line(loc.root),
                line_end=int(loc.root.end_point[0]) + 1,
            )
        )
    if not wraps:
        return result
    body = _apply(reader.original, wraps)
    _check_rewrite(reader, body, cpp)
    path = decisions[0].path
    text = ("\ufeff" if reader.bom else "") + _preamble(path, sorted(traced)) + body.decode("utf-8")
    result.source = text
    return result


def mutate_cfamily(source: str, decision: Decision, condition: str, *, cpp: bool) -> str:
    reader = _Reader(source, cpp)
    loc = reader.locate(decision)
    targets = [leaf for leaf, cond in zip(loc.leaves, loc.conds, strict=True) if cond == condition]
    if not targets:
        raise Untraceable(f"condition {condition} does not occur in {decision.id}")
    wraps = [
        _Wrap(leaf.start_byte, leaf.end_byte, "(!(", "))", i) for i, leaf in enumerate(targets)
    ]
    body = _apply(reader.original, wraps)
    _Reader(body.decode("utf-8"), cpp)  # the mutant must still parse
    return ("\ufeff" if reader.bom else "") + body.decode("utf-8")


# --------------------------------------------------------------------------------------------
# running
# --------------------------------------------------------------------------------------------


def _exit_status(code: int) -> int:
    return 128 + -code if code < 0 else code


def _base_env() -> dict[str, str]:
    return {
        k: v
        for k, v in os.environ.items()
        if k not in _SCRUBBED_ENV and not k.startswith(_SCRUBBED_PREFIXES)
    }


def _write_sites(plan_path: Path, dest: Path) -> None:
    doc = json.loads(plan_path.read_text(encoding="utf-8"))
    rows: list[str] = []
    for d in doc["decisions"]:
        if any(ch in d["file"] for ch in "\t\n\r"):
            raise RunnerError(f"cannot trace {d['file']!r}: a tab or newline in the file name")
        rows.append(f"{d['k']}\t{d['file']}\t{d['line_start']}\t{d['line_end']}")
    dest.write_text("\n".join(rows) + ("\n" if rows else ""), encoding="utf-8")


def _failed_results(scratch: Path) -> set[str]:
    failed: set[str] = set()
    for path in sorted(scratch.glob("process-*.jsonl")):
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(rec, dict) and rec.get("t") == "result":
                phases = rec.get("phases", {})
                if isinstance(phases, dict) and any(v != "passed" for v in phases.values()):
                    failed.add(str(rec.get("test")))
    return failed


def _adapter_file(
    request: RunRequest,
    tracer_id: str,
    version: str,
    rows: Sequence[tuple[str, int, tuple[str, ...]]],
) -> None:
    """One file from this controller: the `test` and `result` lines of every executable, whose pass
    or fail is its exit status. Same format and same checks as a runtime's file."""
    lines: list[dict[str, Any]] = [
        {
            "t": "header",
            "schema": jsonl.SCHEMA,
            "run_id": request.run_id,
            "role": request.role,
            "tracer_id": tracer_id,
            "runtime_version": version,
            "plan_hash": request.plan_hash if request.mode == MODE_TRACE else "",
            "worker": "adapter",
            "pid": os.getpid(),
        }
    ]
    worst = 0
    for name, status, req in rows:
        worst = max(worst, status)
        lines.append(
            {
                "t": "test",
                "test": name,
                "file": name,
                "req": list(req),
                "mcdc": [],
                "scaffold_marker": False,
                "scaffold_sentinel": False,
            }
        )
        lines.append(
            {
                "t": "result",
                "test": name,
                "xfail": False,
                "phases": {
                    "setup": "passed",
                    "call": "passed" if status == 0 else "failed",
                    "teardown": "passed",
                },
            }
        )
    body = b"".join(json.dumps(rec, sort_keys=True).encode() + b"\n" for rec in lines)
    end = {
        "t": "end",
        "lines": len(lines),
        "digest": hashlib.sha256(body).hexdigest(),
        "exit_status": worst,
    }
    path = request.trace_dir / f"process-{request.role}-adapter-{os.getpid()}.jsonl"
    path.write_bytes(body + json.dumps(end, sort_keys=True).encode() + b"\n")


class CFamilyTracer(TracerBase):
    """Shared by `langs/c.py` and `langs/cpp.py`; each sets `language`, `tracer_id` and `cpp`."""

    cpp: bool = False
    runtime = RUNTIME
    runner_label = "the configured test command"
    how_traced = HOW_TRACED
    limits = LIMITS

    # ------------------------------------------------------------------ settings

    def validate_settings(self, settings: TraceSettings) -> None:
        parse_options(settings)

    def rewrite(
        self, source: str, decisions: Sequence[Decision], k_of: Mapping[str, int]
    ) -> RewriteResult:
        return rewrite_cfamily(source, decisions, k_of, cpp=self.cpp)

    def mutate(self, source: str, decision: Decision, condition: str) -> str:
        return mutate_cfamily(source, decision, condition, cpp=self.cpp)

    # ------------------------------------------------------------------ launching

    def _check_runtime(self, runtime_dir: Path) -> str:
        actual = self.runtime.digest(runtime_dir)
        if actual != self.runtime.pinned_digest:
            raise HookPinError(
                f"the runtime copy in {runtime_dir.name} does not match the pinned digest "
                f"(expected {self.runtime.pinned_digest}, found {actual}); refusing to build it"
            )
        return actual

    def _env(self, request: RunRequest) -> dict[str, str]:
        env = _base_env()
        env.update(trace_env(request))
        env["RR_TRACE_RUNTIME_DIR"] = str(request.runtime_dir)
        env["RR_TRACE_RUNTIME_VERSION"] = self.runtime.pinned_digest
        env["RR_TRACE_TRACER_ID"] = self.tracer_id
        if request.mode == MODE_TRACE and request.plan_path is not None:
            sites = request.run_dir / SITES_FILE
            if not sites.is_file():
                _write_sites(request.plan_path, sites)
            env["RR_TRACE_SITES"] = str(sites)
        return env

    def _build(
        self,
        options: COptions,
        env: Mapping[str, str],
        sandbox: Path,
        runtime_dir: Path,
        settings: TraceSettings,
        log_dir: Path,
        stem: str,
    ) -> tuple[int, float, bool]:
        """Run the build steps; (exit code of the first failing step or 0, seconds, timed out)."""
        total = 0.0
        for i, step in enumerate(options.build):
            done = run_process(
                _substitute(step, runtime_dir),
                sandbox,
                dict(env),
                settings.timeout_seconds,
                log_dir / f"{stem}-build-{i + 1}.log",
            )
            total += done.seconds
            if done.exit_code != 0:
                return done.exit_code, total, done.timed_out
        return 0, total, False

    def run_tests(self, request: RunRequest) -> RunOutcome:
        options = parse_options(request.settings)
        version = self._check_runtime(request.runtime_dir)
        env = self._env(request)
        logs = request.run_dir / ev.LOGS_DIR
        logs.mkdir(exist_ok=True)
        rerun = request.role.startswith("rerun-")
        if rerun:
            only = request.run_dir / f"only-{request.role}.txt"
            only.write_text("".join(f"{name}\n" for name in request.args), encoding="utf-8")
            env["RR_TRACE_ONLY_FILE"] = str(only)
        command = _stored_command(options, request.settings)
        code, seconds, timed_out = self._build(
            options, env, request.sandbox, request.runtime_dir, request.settings, logs, request.role
        )
        if code != 0:
            return RunOutcome(code, round(seconds, 3), command, timed_out)
        if options.test:
            done = run_process(
                [*_substitute(options.test, request.runtime_dir), *request.settings.test_args],
                request.sandbox,
                env,
                request.settings.timeout_seconds,
                logs / f"{request.role}.log",
            )
            return RunOutcome(
                done.exit_code, round(seconds + done.seconds, 3), command, done.timed_out
            )
        selected = [e for e in options.executables if not rerun or e in set(request.args)]
        rows: list[tuple[str, int, tuple[str, ...]]] = []
        any_timeout = False
        worst = 0
        for index, exe in enumerate(selected):
            run_env = dict(env)
            run_env["RR_TRACE_TEST_NAME"] = exe
            done = run_process(
                [exe, *request.settings.test_args],
                request.sandbox,
                run_env,
                request.settings.timeout_seconds,
                logs / f"{request.role}-{index + 1}.log",
            )
            seconds += done.seconds
            any_timeout = any_timeout or done.timed_out
            status = _exit_status(done.exit_code)
            worst = max(worst, status)
            rows.append((exe, status, options.requirements.get(exe, ())))
        _adapter_file(request, self.tracer_id, version, rows)
        return RunOutcome(worst, round(seconds, 3), command, any_timeout)

    def run_mutant(self, request: MutantRequest) -> MutantOutcome:
        options = parse_options(request.settings)
        try:
            self._check_runtime(request.runtime_dir)
        except HookPinError as exc:
            return MutantOutcome(MUTANT_ERROR, (), None, str(exc))
        probe = RunRequest(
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
        env = self._env(probe)
        only = request.scratch / "only.txt"
        only.write_text("".join(f"{t}\n" for t in request.tests), encoding="utf-8")
        env["RR_TRACE_ONLY_FILE"] = str(only)
        logs = request.scratch
        code, _, timed_out = self._build(
            options, env, request.sandbox, request.runtime_dir, request.settings, logs, "mutant"
        )
        if timed_out:
            return MutantOutcome(MUTANT_KILLED, (), code, "mutant build timed out")
        if code != 0:
            return MutantOutcome(
                MUTANT_ERROR,
                (),
                code,
                f"the mutant did not build (exit {code}); not a test failure",
            )
        if options.test:
            done = run_process(
                [*_substitute(options.test, request.runtime_dir), *request.settings.test_args],
                request.sandbox,
                env,
                request.settings.timeout_seconds,
                request.log_path,
            )
            failed = _failed_results(request.scratch)
            if done.timed_out:
                return MutantOutcome(
                    MUTANT_KILLED,
                    tuple(sorted(failed)),
                    done.exit_code,
                    "mutant timed out (counts as killed)",
                )
            if failed or done.exit_code != 0:
                note = "" if failed else f"test command exit status {done.exit_code}"
                return MutantOutcome(MUTANT_KILLED, tuple(sorted(failed)), done.exit_code, note)
            return MutantOutcome(
                MUTANT_SURVIVED,
                (),
                0,
                "every exercising test still passed with the condition negated",
            )
        killed: list[str] = []
        timed = False
        for exe in options.executables:
            if exe not in request.tests:
                continue
            run_env = dict(env)
            run_env["RR_TRACE_TEST_NAME"] = exe
            done = run_process(
                [exe, *request.settings.test_args],
                request.sandbox,
                run_env,
                request.settings.timeout_seconds,
                request.log_path,
            )
            timed = timed or done.timed_out
            if done.exit_code != 0:
                killed.append(exe)
        if killed:
            note = "mutant timed out (counts as killed)" if timed else ""
            return MutantOutcome(MUTANT_KILLED, tuple(sorted(killed)), 1, note)
        return MutantOutcome(
            MUTANT_SURVIVED, (), 0, "every exercising test still passed with the condition negated"
        )

    # ------------------------------------------------------------------ evidence

    def trace_files(self, trace_dir: Path, role: str) -> dict[str, str]:
        return jsonl.list_trace_files(trace_dir, role)

    def collect(
        self, run_dir: Path, record: Mapping[str, Any], role: str
    ) -> tuple[ev.RunData | None, list[str]]:
        data, problems = jsonl.collect(run_dir, record, role, tracer_id=self.tracer_id)
        if data is not None:
            # The runtime cannot know how its process ended; the launcher does.
            code = record["runs"][role]["exit_code"]
            data.exit_statuses.append(_exit_status(int(code)))
        return data, problems

    def test_inputs(self, sandbox: Path, traced: ev.RunData) -> dict[str, str]:
        files: set[str] = {n for n in _BUILD_FILE_NAMES if (sandbox / n).is_file()}
        for meta in traced.meta.values():
            rel = Path(meta["file"]).as_posix()
            if rel and rel.endswith(_SOURCE_SUFFIXES):
                files.add(rel)
        return {
            rel: ev.sha256_file(sandbox / rel)
            for rel in sorted(files)
            if (sandbox / rel).is_file() and ".." not in Path(rel).parts
        }

    def environment(self, settings: TraceSettings, project_root: Path) -> dict[str, Any]:
        info: dict[str, Any] = {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "tools": {},
        }
        try:
            options = parse_options(settings)
        except ConfigError:
            return info
        for name in sorted({step[0] for step in options.build if "{" not in step[0]}):
            try:
                done = subprocess.run(
                    [name, "--version"],
                    cwd=project_root,
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
                out = (done.stdout or done.stderr).splitlines()
                keep = [out[0]] if out else []
                keep += [x for x in out[1:] if x.startswith("Target:")]
                info["tools"][Path(name).name] = keep
            except (OSError, subprocess.SubprocessError):
                info["tools"][Path(name).name] = ["version not available"]
        return info
