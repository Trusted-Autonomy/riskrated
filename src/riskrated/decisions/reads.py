"""Which variables a condition reads, per language (input to the coupling class).

Coupling asks whether two conditions of one decision mention the same variable. This module answers
that from each language's own parse, never from regular expressions over text:

* Python: the ``ast`` of the condition.
* Rust, TypeScript, Go, Java, Kotlin, C and C++: the tree-sitter tree. Identifier nodes are walked;
  what is *not* a variable read is left out: the member name after ``.`` / ``?.`` / ``->`` / ``::``,
  a callee that is a bare name (``f(x)`` reads ``x``, not ``f``), type names, literals (``null``,
  ``nil``, ``true``, ``undefined``), enum / module paths, and a closure's own parameters (``|l|
  l > 0`` in Rust, ``x => x > 0`` in TypeScript, a lambda in Java / Kotlin / C++ / Go).

The answer is the set of *root* names (``a.b.c()`` reads ``a``) or, when the reader cannot read the
condition, ``None`` plus a reason. ``None`` is never turned into "reads nothing": coupling reports
``unknown`` for it. Aliasing is not modelled: two names for one value read as two variables.

A reader is conservative toward *more* reads: a construct it does not special-case is walked and
every identifier in it counts. The only way to get ``None`` is a syntax error inside the condition
or a construct whose arguments the grammar does not parse (a Rust user macro).
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterable, Mapping
from typing import Any

Push = Callable[[tuple[Any, frozenset[str]]], None]
Handler = Callable[[Any, frozenset[str], set[str], Push], None]


class Unreadable(Exception):
    """The reader cannot say what the condition reads."""


def _text(node: Any) -> str:
    raw = node.text
    return str(raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw)


# --------------------------------------------------------------------------------------------
# Python
# --------------------------------------------------------------------------------------------


def _py_targets(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def python_reads(node: ast.AST) -> frozenset[str]:
    """Names a Python expression reads: attribute chains give their root, a call's bare-name callee
    is not a read, a lambda's parameters and a comprehension's targets are its own."""
    out: set[str] = set()
    stack: list[tuple[ast.AST, frozenset[str]]] = [(node, frozenset())]
    while stack:
        cur, bound = stack.pop()
        if isinstance(cur, ast.Name):
            if cur.id not in bound:
                out.add(cur.id)
        elif isinstance(cur, ast.Call):
            if not isinstance(cur.func, ast.Name):
                stack.append((cur.func, bound))
            stack.extend((a, bound) for a in cur.args)
            stack.extend((k.value, bound) for k in cur.keywords)
        elif isinstance(cur, ast.Lambda):
            args = cur.args
            own = {
                a.arg
                for a in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg)
                if a is not None
            }
            stack.extend((d, bound) for d in (*args.defaults, *args.kw_defaults) if d is not None)
            stack.append((cur.body, bound | own))
        elif isinstance(cur, ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp):
            inner = bound
            for gen in cur.generators:
                stack.append((gen.iter, inner))  # the iterable is read before its target exists
                inner = inner | _py_targets(gen.target)
                stack.extend((cond, inner) for cond in gen.ifs)
            if isinstance(cur, ast.DictComp):
                stack.extend([(cur.key, inner), (cur.value, inner)])
            else:
                stack.append((cur.elt, inner))
        else:
            stack.extend((child, bound) for child in ast.iter_child_nodes(cur))
    return frozenset(out)


# --------------------------------------------------------------------------------------------
# tree-sitter readers
# --------------------------------------------------------------------------------------------


class Reader:
    """Walk a tree-sitter subtree and collect the variable names it reads."""

    names: frozenset[str] = frozenset({"identifier"})
    literals: frozenset[str] = frozenset()  # identifier texts that are literals, not variables
    skip: frozenset[str] = frozenset()  # node types ignored with their subtree
    skip_suffix: tuple[str, ...] = ("_type",)
    members: Mapping[str, frozenset[str]] = {}  # node type -> fields that name a member
    callees: Mapping[str, str] = {}  # call node type -> field holding the callee
    callee_types: frozenset[str] = frozenset({"identifier"})  # callees that are not a read

    def __init__(self) -> None:
        self.handlers: dict[str, Handler] = {}

    def read(self, root: Any) -> tuple[frozenset[str] | None, str]:
        """(names, "") or (None, reason)."""
        out: set[str] = set()
        try:
            self._run(root, out)
        except Unreadable as exc:
            return None, str(exc)
        return frozenset(out), ""

    def _run(self, root: Any, out: set[str]) -> None:
        stack: list[tuple[Any, frozenset[str]]] = [(root, frozenset())]
        push = stack.append
        while stack:
            node, bound = stack.pop()
            if node.is_error or node.is_missing:
                line = node.start_point[0] + 1
                raise Unreadable(f"syntax error in the condition (line {line})")
            kind = node.type
            if kind in self.skip or kind.endswith(self.skip_suffix):
                continue
            handler = self.handlers.get(kind)
            if handler is not None:
                handler(node, bound, out, push)
                continue
            if kind in self.names:
                name = _text(node)
                if name not in self.literals and name not in bound:
                    out.add(name)
                continue
            members = self.members.get(kind)
            callee = self.callees.get(kind)
            for i, child in enumerate(node.children):
                fld = node.field_name_for_child(i)
                if members is not None and fld in members:
                    continue
                if callee is not None and fld == callee and child.type in self.callee_types:
                    continue
                push((child, bound))

    # helpers for subclasses ------------------------------------------------------------------

    @staticmethod
    def descendants(node: Any) -> Iterable[Any]:
        stack = [node]
        while stack:
            cur = stack.pop()
            yield cur
            stack.extend(cur.children)


# ---------------------------------------------------------------------------------- Rust


class RustReader(Reader):
    """Rust. `macro_exprs(node)` returns the expression roots a macro invocation reads (re-parsed
    from its token tree by the analyzer) or None when its arguments cannot be read."""

    names = frozenset({"identifier", "self"})
    skip = frozenset(
        {
            "scoped_identifier",
            "scoped_type_identifier",
            "field_identifier",
            "type_identifier",
            "primitive_type",
            "lifetime",
            "label",
            "string_literal",
            "raw_string_literal",
            "char_literal",
            "boolean_literal",
            "integer_literal",
            "float_literal",
            "crate",
            "super",
            "metavariable",
        }
    )
    members = {"field_expression": frozenset({"field"})}
    callees = {"call_expression": "function"}

    def __init__(self, macro_exprs: Callable[[Any], list[Any] | None] | None = None) -> None:
        super().__init__()
        self.macro_exprs = macro_exprs
        self.handlers.update(
            {
                "closure_expression": self._closure,
                "let_condition": self._let,
                "match_arm": self._arm,
                "macro_invocation": self._macro,
                "struct_expression": self._struct,
                "field_initializer": self._field_init,
                "generic_function": self._generic_fn,
                "identifier": self._identifier,
            }
        )

    def _identifier(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        name = _text(node)
        # `None`, `MAX`, `Foo`: a variant, constant or unit struct, not a local variable
        if not name[:1].isupper() and name not in bound:
            out.add(name)

    def binders(self, pattern: Any) -> set[str]:
        """Names a pattern binds (lower-case identifiers; ``Some``, ``MAX`` and paths are not)."""
        out: set[str] = set()
        stack = [pattern]
        while stack:
            cur = stack.pop()
            kind = cur.type
            if kind in ("identifier", "shorthand_field_identifier"):
                name = _text(cur)
                if not name[:1].isupper():
                    out.add(name)
                continue
            if kind in self.skip or kind.endswith("_type"):
                continue
            for i, child in enumerate(cur.children):
                if cur.field_name_for_child(i) in ("type", "field"):
                    continue
                stack.append(child)
        return out

    def _closure(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        params = node.child_by_field_name("parameters")
        own = self.binders(params) if params is not None else set()
        body = node.child_by_field_name("body")
        if body is not None:
            push((body, bound | own))

    def _let(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        pattern = node.child_by_field_name("pattern")
        if pattern is not None:
            # a later condition of a let chain reads what this one binds: it counts as mentioned
            out.update(self.binders(pattern) - bound)
        value = node.child_by_field_name("value")
        if value is not None:
            push((value, bound))

    def _arm(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        pattern = node.child_by_field_name("pattern")
        own = self.binders(pattern) if pattern is not None else set()
        inner = bound | own
        if pattern is not None:
            guard = pattern.child_by_field_name("condition")
            if guard is not None:
                push((guard, inner))
        value = node.child_by_field_name("value")
        if value is not None:
            push((value, inner))

    def _struct(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        body = node.child_by_field_name("body")
        if body is not None:
            push((body, bound))

    def _field_init(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        value = node.child_by_field_name("value")
        if value is not None:
            push((value, bound))

    def _generic_fn(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        fn = node.child_by_field_name("function")
        if fn is not None and fn.type not in self.callee_types and fn.type != "scoped_identifier":
            push((fn, bound))

    def _macro(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        roots = self.macro_exprs(node) if self.macro_exprs is not None else None
        if roots is None:
            macro = node.child_by_field_name("macro")
            name = _text(macro) if macro is not None else "?"
            raise Unreadable(f"macro {name}! takes tokens the grammar does not parse")
        for root in roots:
            push((root, bound))


# ---------------------------------------------------------------------------------- TypeScript


class TypeScriptReader(Reader):
    names = frozenset({"identifier", "this", "shorthand_property_identifier"})
    literals = frozenset({"undefined", "NaN", "Infinity"})
    skip = frozenset(
        {
            "property_identifier",
            "private_property_identifier",
            "type_identifier",
            "nested_type_identifier",
            "predefined_type",
            "type_annotation",
            "type_arguments",
            "type_parameters",
            "string_fragment",
            "escape_sequence",
            "jsx_text",
            "regex_pattern",
            "regex_flags",
            "optional_chain",
        }
    )
    members = {"member_expression": frozenset({"property"})}
    callees = {"call_expression": "function", "new_expression": "constructor"}

    def __init__(self) -> None:
        super().__init__()
        self.handlers.update(
            {
                "arrow_function": self._function,
                "function_expression": self._function,
                "function": self._function,
                "generator_function": self._function,
                "binary_expression": self._binary,
                "variable_declarator": self._declarator,
            }
        )

    def binders(self, params: Any, push: Push, bound: frozenset[str]) -> set[str]:
        """Names a parameter list binds; default-value expressions are pushed to be read."""
        out: set[str] = set()
        stack = [params]
        while stack:
            cur = stack.pop()
            kind = cur.type
            if kind in ("identifier", "shorthand_property_identifier_pattern"):
                out.add(_text(cur))
                continue
            if kind in ("type_annotation", "type_identifier", "property_identifier"):
                continue
            for i, child in enumerate(cur.children):
                fld = cur.field_name_for_child(i)
                if fld in ("right", "value") and kind in (
                    "assignment_pattern",
                    "object_assignment_pattern",
                    "required_parameter",
                    "optional_parameter",
                ):
                    push((child, bound))
                    continue
                if kind == "pair_pattern" and fld == "key":
                    continue
                stack.append(child)
        return out

    def _function(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        own: set[str] = set()
        single = node.child_by_field_name("parameter")  # `x => ...`
        if single is not None:
            own |= self.binders(single, push, bound)
        params = node.child_by_field_name("parameters")
        if params is not None:
            own |= self.binders(params, push, bound)
        name = node.child_by_field_name("name")
        if name is not None:
            own.add(_text(name))
        body = node.child_by_field_name("body")
        if body is not None:
            push((body, bound | own))

    def _binary(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        op = node.child_by_field_name("operator")
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if op is not None and op.type == "instanceof":
            if left is not None:
                push((left, bound))  # the right side is a class, not a variable
            return
        for child in (left, right):
            if child is not None:
                push((child, bound))

    def _declarator(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        value = node.child_by_field_name("value")
        if value is not None:
            push((value, bound))


# ---------------------------------------------------------------------------------- Go


class GoReader(Reader):
    literals = frozenset({"iota"})
    skip = frozenset(
        {
            "field_identifier",
            "type_identifier",
            "package_identifier",
            "label_name",
            "nil",
            "true",
            "false",
            "int_literal",
            "float_literal",
            "imaginary_literal",
            "rune_literal",
            "interpreted_string_literal",
            "raw_string_literal",
            "type_arguments",
            "type_elem",
            "qualified_type",
        }
    )
    members = {"selector_expression": frozenset({"field"})}
    callees = {"call_expression": "function"}

    def __init__(self) -> None:
        super().__init__()
        self.handlers["func_literal"] = self._func

    def _func(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        own: set[str] = set()
        params = node.child_by_field_name("parameters")
        if params is not None:
            for cur in self.descendants(params):
                if cur.type == "identifier" and params is not cur:
                    parent = cur.parent
                    # `name` fields of parameter declarations, not their type
                    if parent is not None and parent.type in (
                        "parameter_declaration",
                        "variadic_parameter_declaration",
                    ):
                        own.add(_text(cur))
        body = node.child_by_field_name("body")
        if body is not None:
            push((body, bound | own))


# ---------------------------------------------------------------------------------- Java


class JavaReader(Reader):
    names = frozenset({"identifier", "this"})
    skip = frozenset(
        {
            "type_identifier",
            "scoped_type_identifier",
            "scoped_identifier",
            "null_literal",
            "true",
            "false",
            "string_fragment",
            "escape_sequence",
            "type_arguments",
        }
    )
    skip_suffix = ("_type", "_literal")
    members = {
        "field_access": frozenset({"field"}),
        "method_invocation": frozenset({"name"}),
        "instanceof_expression": frozenset({"right"}),
    }

    def __init__(self) -> None:
        super().__init__()
        self.handlers.update(
            {
                "lambda_expression": self._lambda,
                "instanceof_expression": self._instanceof,
            }
        )

    def _lambda(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        own: set[str] = set()
        params = node.child_by_field_name("parameters")
        if params is not None:
            if params.type == "identifier":
                own.add(_text(params))
            else:
                for cur in self.descendants(params):
                    parent = cur.parent
                    if cur.type == "identifier" and (
                        parent is not None
                        and (
                            parent.type in ("inferred_parameters", "formal_parameter")
                            or (parent.type == "spread_parameter")
                        )
                    ):
                        own.add(_text(cur))
        body = node.child_by_field_name("body")
        if body is not None:
            push((body, bound | own))

    def _instanceof(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        left = node.child_by_field_name("left")
        if left is not None:
            push((left, bound))
        # `o instanceof String s`: `s` is in scope for the rest of the condition
        name = node.child_by_field_name("name")
        if name is not None:
            out.add(_text(name))
        pattern = node.child_by_field_name("pattern")
        if pattern is not None:
            for cur in self.descendants(pattern):
                if cur.type == "identifier":
                    out.add(_text(cur))


# ---------------------------------------------------------------------------------- Kotlin


class KotlinReader(Reader):
    names = frozenset({"identifier", "this"})
    literals = frozenset({"null", "true", "false"})
    skip = frozenset({"type_arguments", "type_projection", "type_modifiers"})
    # Not `_literal`: that would swallow `lambda_literal` (its handler below) and a string
    # literal with `${...}` interpolations. Literals without identifier children read nothing.
    skip_suffix = ("_type",)
    _TEMPLATE = re.compile(r"\$([A-Za-z_]\w*)")

    def __init__(self) -> None:
        super().__init__()
        self.handlers.update(
            {
                "navigation_expression": self._navigation,
                "call_expression": self._call,
                "lambda_literal": self._lambda,
                "value_argument": self._argument,
                "string_literal": self._string,
            }
        )

    def _string(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        # The grammar gives `"$name"` as the text `$` followed by the text `name`, so the names
        # are read from each run of text; `${expr}` is an ordinary subtree. An escape (`\$`)
        # ends a run, so `"\$a"` reads nothing.
        run = ""
        for child in node.children:
            if child.type == "string_content":
                run += _text(child)
                continue
            out.update(n for n in self._TEMPLATE.findall(run) if n not in bound)
            run = ""
            if child.type not in ("escape_sequence", '"', '"""'):
                push((child, bound))
        out.update(n for n in self._TEMPLATE.findall(run) if n not in bound)

    def _navigation(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        # `a?.b.c`: only the first child is read; the identifiers after `.` / `?.` name members
        for i, child in enumerate(node.children):
            if i == 0 or child.type not in ("identifier", ".", "?.", "::"):
                push((child, bound))

    def _call(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        for i, child in enumerate(node.children):
            if i == 0 and child.type == "identifier":
                continue  # a bare callee
            push((child, bound))

    def _argument(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        kids = list(node.children)
        if len(kids) >= 3 and kids[0].type == "identifier" and kids[1].type == "=":
            kids = kids[2:]  # a named argument `name = value`
        for child in kids:
            push((child, bound))

    def _lambda(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        own: set[str] = set()
        has_params = False
        for child in node.children:
            if child.type == "lambda_parameters":
                has_params = True
                own |= {_text(c) for c in self.descendants(child) if c.type == "identifier"}
        if not has_params:
            own.add("it")
        for child in node.children:
            if child.type != "lambda_parameters":
                push((child, bound | own))


# ---------------------------------------------------------------------------------- C and C++


class CReader(Reader):
    names = frozenset({"identifier", "this"})
    skip = frozenset(
        {
            "field_identifier",
            "type_identifier",
            "primitive_type",
            "sized_type_specifier",
            "namespace_identifier",
            "statement_identifier",
            "number_literal",
            "string_literal",
            "raw_string_literal",
            "char_literal",
            "concatenated_string",
            "null",
            "true",
            "false",
            "type_descriptor",
            "qualified_identifier",
            "template_argument_list",
            "escape_sequence",
        }
    )
    members = {"field_expression": frozenset({"field"})}
    callees = {"call_expression": "function"}
    callee_types = frozenset({"identifier", "qualified_identifier", "template_function"})

    def __init__(self) -> None:
        super().__init__()
        self.handlers.update(
            {
                "lambda_expression": self._lambda,
                "template_function": self._template_fn,
            }
        )

    def _template_fn(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        return  # `static_cast<T>(x)`, `f<T>(x)`: the name and its type arguments are not reads

    def _lambda(self, node: Any, bound: frozenset[str], out: set[str], push: Push) -> None:
        own: set[str] = set()
        decl = node.child_by_field_name("declarator")
        if decl is not None:
            for cur in self.descendants(decl):
                parent = cur.parent
                if cur.type == "identifier" and parent is not None:
                    if parent.type in (
                        "parameter_declaration",
                        "optional_parameter_declaration",
                        "variadic_parameter_declaration",
                    ):
                        own.add(_text(cur))
                    elif parent.type in ("pointer_declarator", "reference_declarator"):
                        own.add(_text(cur))
        captures = node.child_by_field_name("captures")
        if captures is not None:
            push((captures, bound))
        body = node.child_by_field_name("body")
        if body is not None:
            push((body, bound | own))


def tree_reads(reader: Reader, node: Any) -> tuple[tuple[str, ...] | None, str]:
    """`reader.read(node)` as a sorted tuple, the shape `Condition.reads` stores."""
    got, why = reader.read(node)
    return (None if got is None else tuple(sorted(got))), why


__all__ = [
    "CReader",
    "GoReader",
    "JavaReader",
    "KotlinReader",
    "Reader",
    "RustReader",
    "TypeScriptReader",
    "Unreadable",
    "python_reads",
    "tree_reads",
]
