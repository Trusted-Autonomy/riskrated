"""TypeScript / JavaScript conditions read as tests of operands (input to value-coupling).

`operand_test` reads one leaf condition from its tree-sitter node and says what it tests, in the
form `jsvalues` can evaluate: an operand compared with a literal, ``typeof`` of an operand, a bare
operand (truthiness), or two operands compared. Anything else is ``opaque``: coupling then knows
only the variables the condition reads (the shared-variable rule), never a value relation.

What counts as an *operand*: a plain identifier, ``this``, or a chain of property reads off one
(``a.b``, ``a?.b.c``, ``this.x``, ``this.#p``), looking through parentheses, ``!``, ``as`` and
``satisfies``. ``a?.b`` and ``a.b`` are one operand: in any vector where both were evaluated
without throwing, ``a`` was not nullish and they gave the same value. Not operands: calls,
subscripts (``a[i]``, ``a['k']``), ``super``, and the identifiers ``undefined`` / ``NaN`` /
``Infinity`` (they are values, and ``NaN`` / ``Infinity`` can be shadowed).

What counts as a *literal*: a number (decimal, hex, octal, binary, with ``_`` separators; not a
bigint and not a legacy octal), a string without escape sequences, ``true``, ``false``, ``null``,
``undefined`` and a negated number. Orderings (``<`` ``<=`` ``>`` ``>=``) are read only against
numbers.

Not modelled, on purpose (docs/how-it-scans.md): ``in``, ``instanceof``, calls, template
strings, bigint literals, ``NaN`` / ``Infinity`` literals, string escapes, orderings against
strings, ``null`` or booleans, ``void 0``, ``typeof`` against anything but a string literal.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import replace
from typing import Any

from riskrated.decisions.ir import OperandTest
from riskrated.decisions.jsvalues import ORDERING, UNDEFINED

OPAQUE = OperandTest()

_EQUALITY = frozenset({"===", "!==", "==", "!="})
_NOT_OPERANDS = frozenset({"undefined", "NaN", "Infinity"})
_PROPERTY = frozenset({"property_identifier", "private_property_identifier"})
_FLIP = {
    "<": ">",
    "<=": ">=",
    ">": "<",
    ">=": "<=",
    "===": "===",
    "!==": "!==",
    "==": "==",
    "!=": "!=",
}
_LEGACY_OCTAL = re.compile(r"0[0-9]+")
_EFFECTS = frozenset(
    {
        "call_expression",
        "new_expression",
        "await_expression",
        "yield_expression",
        "assignment_expression",
        "augmented_assignment_expression",
        "update_expression",
    }
)

Peel = Callable[[Any], Any]
Text = Callable[[Any], str]
_NO = object()


def has_effect(node: Any) -> bool:
    """The leaf can run code or change state (a call, ``new``, ``await``, ``yield``, an
    assignment, ``++``, ``delete``): an operand read before it and one read after it may differ."""
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type in _EFFECTS:
            return True
        if cur.type == "unary_expression":
            op = cur.child_by_field_name("operator")
            if op is not None and op.type == "delete":
                return True
        stack.extend(cur.children)
    return False


def in_segment(test: OperandTest, segment: int) -> OperandTest:
    """`test` with its operands renamed for the stretch of the decision after `segment` effects:
    an operand read after a call is not the operand read before it."""
    if segment == 0 or test.kind == "opaque":
        return test

    def tag(term: str) -> str:
        return f"{term}#{segment}" if term else term

    return replace(test, term=tag(test.term), left=tag(test.left), right=tag(test.right))


def _number(raw: str) -> float | None:
    s = raw.replace("_", "")
    if s.endswith("n") or _LEGACY_OCTAL.fullmatch(s):
        return None
    try:
        if s[:2].lower() in ("0x", "0o", "0b"):
            return float(int(s, 0))
        return float(s)
    except (ValueError, OverflowError):
        return None


class _Reader:
    def __init__(self, peel: Peel, text: Text) -> None:
        self.peel = peel
        self.text = text

    def term(self, node: Any) -> str | None:
        n = self.peel(node)
        kind = n.type
        if kind == "identifier":
            name = self.text(n)
            return None if name in _NOT_OPERANDS else name
        if kind == "this":
            return "this"
        if kind == "member_expression":
            obj, prop = n.child_by_field_name("object"), n.child_by_field_name("property")
            if obj is None or prop is None or prop.type not in _PROPERTY:
                return None
            base = self.term(obj)
            return None if base is None else f"{base}.{self.text(prop)}"
        return None

    def const(self, node: Any) -> object:
        """The literal's value, or `_NO`."""
        n = self.peel(node)
        kind = n.type
        if kind == "number":
            value = _number(self.text(n))
            return _NO if value is None else value
        if kind == "string":
            body = self.text(n)[1:-1]
            return _NO if "\\" in body or "\n" in body or "\r" in body else body
        if kind == "true":
            return True
        if kind == "false":
            return False
        if kind == "null":
            return None
        if kind == "undefined" or (kind == "identifier" and self.text(n) == "undefined"):
            return UNDEFINED
        if kind == "unary_expression":
            op, arg = n.child_by_field_name("operator"), n.child_by_field_name("argument")
            if op is not None and op.type == "-" and arg is not None:
                inner = self.peel(arg)
                if inner.type == "number":
                    value = _number(self.text(inner))
                    return _NO if value is None else -value
        return _NO

    def typeof_term(self, node: Any) -> str | None:
        n = self.peel(node)
        if n.type != "unary_expression":
            return None
        op, arg = n.child_by_field_name("operator"), n.child_by_field_name("argument")
        if op is None or op.type != "typeof" or arg is None:
            return None
        return self.term(arg)

    def compare(self, op: str, left: Any, right: Any) -> OperandTest:
        lt, rt = self.term(left), self.term(right)
        lc, rc = self.const(left), self.const(right)
        if lt is not None and rc is not _NO:
            return self._const_test(lt, op, rc)
        if rt is not None and lc is not _NO:
            return self._const_test(rt, _FLIP[op], lc)
        lty, rty = self.typeof_term(left), self.typeof_term(right)
        if op in _EQUALITY:
            if lty is not None and isinstance(rc, str):
                return OperandTest("typeof", term=lty, op=op, const=rc)
            if rty is not None and isinstance(lc, str):
                return OperandTest("typeof", term=rty, op=op, const=lc)
        if lt is not None and rt is not None and lt != rt:
            return OperandTest("relation", op=op, left=lt, right=rt)
        return OPAQUE

    @staticmethod
    def _const_test(term: str, op: str, const: object) -> OperandTest:
        if op in ORDERING and not isinstance(const, float):
            return OPAQUE
        return OperandTest("const", term=term, op=op, const=const)


def operand_test(node: Any, peel: Peel, text: Text) -> OperandTest:
    """What the leaf condition `node` tests (see the module docstring)."""
    reader = _Reader(peel, text)
    n = peel(node)
    if n.type == "binary_expression":
        op_node = n.child_by_field_name("operator")
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if op_node is None or left is None or right is None:
            return OPAQUE
        op = str(op_node.type)
        if op in _EQUALITY or op in ORDERING:
            return reader.compare(op, left, right)
        return OPAQUE
    term = reader.term(n)
    return OPAQUE if term is None else OperandTest("truthy", term=term)
