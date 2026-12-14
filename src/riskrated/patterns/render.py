"""The template language of a pattern pack: data lookups, loops and conditions, nothing else.

A template is a UTF-8 text file (a Python file, a YAML file) with two constructs:

* directive lines, alone on their line, removed from the output:
  `#@ for NAME in PATH` ... `#@ endfor`, `#@ if PATH` / `#@ if not PATH` ... `#@ endif`;
* inline values `@@PATH@@`, `@@PATH|json@@` (a JSON string/number: also a valid YAML scalar) and
  `@@PATH|py@@` (a Python literal, multi-line for a mapping or a long list) and `@@PATH|upper@@`
  (the text, upper-cased: stable register row ids such as `RR-ERASURE-CRM`).

`PATH` is dotted (`spec.resources`, `r.method`, `derived.fixture_names`). There are no
expressions, no calls, no includes and no file reads. A value is inserted verbatim and never
re-scanned, so a value containing `@@x@@` cannot inject anything. An unknown name is an error that
names the template and the line.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .schema import PatternError

_DIRECTIVE = re.compile(r"^[ \t]*#@[ \t]+(if not|if|for|endif|endfor)\b[ \t]*(.*?)[ \t]*$")
_FOR_ARGS = re.compile(r"([a-z_][a-z0-9_]*)[ \t]+in[ \t]+([A-Za-z_][\w.]*)")
_PATH = re.compile(r"[A-Za-z_][\w.]*")
_INLINE = re.compile(r"@@[ \t]*([A-Za-z_][\w.]*)[ \t]*(?:\|[ \t]*(\w+)[ \t]*)?@@")
_MAX_LOOP = 5000


@dataclass
class _Node:
    kind: str  # text | if | for
    line: int
    text: str = ""
    path: str = ""
    var: str = ""
    negate: bool = False
    body: list[_Node] = field(default_factory=list)


def parse(text: str, origin: str) -> list[_Node]:
    """Parse into a tree; an unbalanced or malformed directive is an error naming the line."""
    root: list[_Node] = []
    stack: list[_Node] = []

    def target() -> list[_Node]:
        return stack[-1].body if stack else root

    for number, line in enumerate(text.splitlines(keepends=True), start=1):
        m = _DIRECTIVE.match(line.rstrip("\r\n"))
        if m is None:
            target().append(_Node("text", number, text=line))
            continue
        word, rest = m.group(1), m.group(2)
        if word in ("if", "if not"):
            if not _PATH.fullmatch(rest):
                raise PatternError(f"{origin}:{number}: `#@ {word}` needs a dotted name")
            node = _Node("if", number, path=rest, negate=word == "if not")
            target().append(node)
            stack.append(node)
        elif word == "for":
            fm = _FOR_ARGS.fullmatch(rest)
            if fm is None:
                raise PatternError(f"{origin}:{number}: expected `#@ for NAME in PATH`")
            node = _Node("for", number, var=fm.group(1), path=fm.group(2))
            target().append(node)
            stack.append(node)
        else:
            want = "if" if word == "endif" else "for"
            if not stack or stack[-1].kind != want:
                raise PatternError(f"{origin}:{number}: `#@ {word}` has no matching `#@ {want}`")
            stack.pop()
    if stack:
        raise PatternError(f"{origin}:{stack[-1].line}: `#@ {stack[-1].kind}` is never closed")
    return root


def _lookup(path: str, scope: Mapping[str, Any], origin: str, line: int) -> Any:
    head, *rest = path.split(".")
    if head not in scope:
        raise PatternError(
            f"{origin}:{line}: unknown name {head!r} (known here: {', '.join(sorted(scope))})"
        )
    value = scope[head]
    for part in rest:
        if isinstance(value, dict) and part in value:
            value = value[part]
        else:
            raise PatternError(f"{origin}:{line}: {path!r} has no part {part!r}")
    return value


def py_literal(value: Any, indent: int = 0) -> str:
    """A deterministic, readable Python literal for JSON-like data."""
    pad = " " * indent
    if isinstance(value, dict):
        if not value:
            return "{}"
        inner = ",\n".join(f"{pad}    {k!r}: {py_literal(v, indent + 4)}" for k, v in value.items())
        return "{\n" + inner + ",\n" + pad + "}"
    if isinstance(value, list):
        if not value:
            return "[]"
        if all(not isinstance(v, dict | list) for v in value):
            flat = "[" + ", ".join(repr(v) for v in value) + "]"
            if len(flat) + indent <= 80:
                return flat
        inner = ",\n".join(f"{pad}    {py_literal(v, indent + 4)}" for v in value)
        return "[\n" + inner + ",\n" + pad + "]"
    return repr(value)


def _format(value: Any, fmt: str | None, origin: str, line: int) -> str:
    if fmt is not None and fmt not in ("json", "py", "upper"):
        raise PatternError(f"{origin}:{line}: unknown format {fmt!r}; use |json, |py or |upper")
    if fmt == "upper":
        return _format(value, None, origin, line).upper()
    if fmt == "json":
        return json.dumps(value, ensure_ascii=True, sort_keys=False)
    if fmt == "py":
        return py_literal(value)
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _render_nodes(nodes: list[_Node], scope: dict[str, Any], origin: str, out: list[str]) -> None:
    for node in nodes:
        if node.kind == "text":
            line = node.line

            def sub(m: re.Match[str], line: int = line) -> str:
                return _format(_lookup(m.group(1), scope, origin, line), m.group(2), origin, line)

            out.append(_INLINE.sub(sub, node.text))
        elif node.kind == "if":
            truthy = bool(_lookup(node.path, scope, origin, node.line))
            if truthy != node.negate:
                _render_nodes(node.body, scope, origin, out)
        else:
            items = _lookup(node.path, scope, origin, node.line)
            if not isinstance(items, list):
                raise PatternError(f"{origin}:{node.line}: {node.path!r} is not a list")
            if len(items) > _MAX_LOOP:
                raise PatternError(f"{origin}:{node.line}: loop over more than {_MAX_LOOP} items")
            for item in items:
                _render_nodes(node.body, {**scope, node.var: item}, origin, out)


def render(text: str, scope: Mapping[str, Any], origin: str) -> str:
    out: list[str] = []
    _render_nodes(parse(text, origin), dict(scope), origin, out)
    return "".join(out)
