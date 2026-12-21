"""Which operands are true literals, and what truth value each has (input to `fold.build`).

A function here returns the operand's value as a condition, True or False, or None when the
operand is not a literal this module may fold. None is the default and the safe answer: only
syntax that cannot change at run time is folded. An identifier is never folded, even one named
``DEBUG`` or ``None``-like, and neither is a call, a member access, an operator expression, an
interpolated string or a container holding anything but literals.

Truthiness is per language:

* Python: ``0``, ``0.0``, ``''``, ``b''``, ``[]``, ``()``, ``{}``, ``None``, ``False`` are falsy;
  every other literal is truthy.
* JavaScript / TypeScript: ``0``, ``-0``, ``''``, ``null``, ``undefined``, ``false`` are falsy;
  ``[]`` and ``{}`` are truthy. In the ``??`` / ``?.`` family (`nullish=True`) the condition is
  "is not null or undefined": only ``null`` and ``undefined`` are False.
* Rust, Go, Java, Kotlin: only ``true`` / ``false``.
* C and C++: ``true`` / ``false`` and plain integer literals (``0`` is false). Not ``NULL``.
"""

from __future__ import annotations

import ast
import re
from typing import Any


def _text(node: Any) -> str:
    raw = node.text
    return str(raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw)


# ---------------------------------------------------------------------------------- Python


def python_const(node: ast.AST) -> bool | None:
    if isinstance(node, ast.JoinedStr):
        if any(isinstance(v, ast.FormattedValue) for v in node.values):
            return None
        return bool(node.values)
    if isinstance(node, ast.Constant):
        return None if node.value is Ellipsis else bool(node.value)
    if isinstance(node, ast.Tuple | ast.List | ast.Set | ast.Dict | ast.UnaryOp):
        if isinstance(node, ast.UnaryOp) and not (
            isinstance(node.op, ast.USub | ast.UAdd)
            and isinstance(node.operand, ast.Constant)
            and isinstance(node.operand.value, int | float | complex)
            and not isinstance(node.operand.value, bool)
        ):
            return None
        try:
            return bool(ast.literal_eval(node))
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
            return None
    return None


# ---------------------------------------------------------------------------------- JS / TS


def _js_number(text: str) -> float | None:
    clean = text.replace("_", "")
    if clean.endswith("n"):  # bigint
        clean = clean[:-1]
    try:
        if clean[:2].lower() in ("0x", "0o", "0b"):
            return float(int(clean, 0))
        return float(clean)
    except ValueError:
        return None


def _ts_literal(node: Any) -> tuple[bool, bool] | None:
    """(truthy, non-nullish) for a literal operand, else None."""
    kind = node.type
    while kind == "parenthesized_expression" and node.named_child_count == 1:
        node = node.named_children[0]
        kind = node.type
    if kind == "string":
        return len(_text(node)) > 2, True
    if kind == "template_string":
        if any(c.type == "template_substitution" for c in node.children):
            return None
        return len(_text(node)) > 2, True
    if kind == "number":
        value = _js_number(_text(node))
        return None if value is None else (value != 0.0, True)
    if kind == "unary_expression":
        op = node.child_by_field_name("operator")
        arg = node.child_by_field_name("argument")
        if op is not None and arg is not None and op.type in ("-", "+") and arg.type == "number":
            return _ts_literal(arg)
        return None
    if kind in ("true", "false"):
        return kind == "true", True
    if kind == "null":
        return False, False
    if kind == "undefined" or (kind == "identifier" and _text(node) == "undefined"):
        return False, False
    if kind == "array":
        items = [c for c in node.named_children if c.type != "comment"]
        return (True, True) if all(_plain_value(c) for c in items) else None
    if kind == "object":
        for c in node.named_children:
            if c.type == "comment":
                continue
            if c.type != "pair":
                return None
            key, value = c.child_by_field_name("key"), c.child_by_field_name("value")
            if key is None or value is None:
                return None
            if key.type not in ("property_identifier", "string", "number"):
                return None
            if not _plain_value(value):
                return None
        return True, True
    return None


def _plain_value(node: Any) -> bool:
    return _ts_literal(node) is not None


def ts_const(node: Any, *, nullish: bool) -> bool | None:
    got = _ts_literal(node)
    if got is None:
        return None
    return got[1] if nullish else got[0]


# ---------------------------------------------------------------------------------- others


def bool_const(node: Any, *, keyword_identifiers: bool = False) -> bool | None:
    """A boolean literal (parentheses looked through). `keyword_identifiers`: the grammar parses
    `true` / `false` as plain identifiers (Kotlin); they are keywords there, never shadowed."""
    while node.type == "parenthesized_expression" and node.named_child_count == 1:
        node = node.named_children[0]
    kind = node.type
    if kind == "true":
        return True
    if kind == "false":
        return False
    if kind == "boolean_literal":
        return _text(node) == "true"
    if keyword_identifiers and kind == "identifier" and _text(node) in ("true", "false"):
        return _text(node) == "true"
    return None


_C_INT = re.compile(
    r"(0[xX][0-9a-fA-F]+|0[bB][01]+|0[0-7]*|[1-9][0-9]*)([uU]?[lL]{0,2}|[lL]{1,2}[uU])"
)


def c_const(node: Any) -> bool | None:
    """`true` / `false` and plain integer literals. Not `NULL`, not floats, not macros."""
    while node.type == "parenthesized_expression" and node.named_child_count == 1:
        node = node.named_children[0]
    if node.type == "true":
        return True
    if node.type == "false":
        return False
    if node.type == "number_literal":
        match = _C_INT.fullmatch(_text(node))
        if match is None:
            return None
        return _c_int_value(match.group(1)) != 0
    return None


def _c_int_value(digits: str) -> int:
    if digits[:2].lower() == "0x":
        return int(digits, 16)
    if digits[:2].lower() == "0b":
        return int(digits, 2)
    if len(digits) > 1 and digits[0] == "0":
        return int(digits, 8)
    return int(digits)
