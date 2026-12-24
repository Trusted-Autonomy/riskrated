"""GraphQL server hardening: query cost limits and introspection.

Kind: source. Languages: Python (syntax tree), JavaScript and TypeScript (lexed).

One rule with a `check` argument:

* `limits`: a project that serves GraphQL names some depth, cost, size or allow-list control.
* `introspection`: a project that serves GraphQL does not leave introspection or an in-browser IDE
  switched on, and for libraries that enable it by default, names something that turns it off.

The rule is `unavailable` when no file imports a GraphQL server library.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator

from ..monitorkit import Arg, Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_b import js_imports, py_imports

_PY_SERVERS = frozenset(
    {
        "graphene",
        "graphene_django",
        "strawberry",
        "ariadne",
        "flask_graphql",
        "graphql_server",
        "tartiflette",
        "graphql_ws",
    }
)
_JS_APOLLO = frozenset(
    {
        "apollo-server",
        "apollo-server-core",
        "apollo-server-express",
        "apollo-server-fastify",
        "apollo-server-koa",
        "apollo-server-micro",
        "apollo-server-lambda",
        "@apollo/server",
    }
)
_JS_SERVERS = _JS_APOLLO | {
    "graphql-yoga",
    "@graphql-yoga/node",
    "express-graphql",
    "graphql-http",
    "graphql-helix",
    "mercurius",
    "@nestjs/graphql",
    "@nestjs/apollo",
    "graphql-ws",
}

_LIMIT_TOKEN = re.compile(
    r"depth.?limit|max.?depth|query.?depth|complexity|cost.?(?:limit|analysis|validator)|"
    r"armor|max.?(?:aliases|tokens)|persisted|trusted.?documents|allow.?list"
)
_OFF_TOKEN = re.compile(
    r"disable.?introspection|no.?introspection|introspection.?(?:disabled|off)|"
    r"noschemaintrospection|introspection.?control"
)
_JS_NOT_TRUE = re.compile(r"\bintrospection\s*:\s*(?!true\b)(?=[^\s,}])")
_JS_ON = re.compile(r"\b(introspection|graphiql|playground)\s*:\s*true\b")
_ON_KEYS = {"introspection", "graphiql", "playground"}


class _Info:
    """What one file says about GraphQL."""

    def __init__(self, f: SourceFile) -> None:
        self.file = f
        self.server = False
        self.default_on = False
        self.limits = False
        self.handled = False
        self.explicit_on: list[tuple[int, str]] = []
        if f.tree is not None:
            self._python(f.tree)
        elif f.lexed is not None:
            self._js(f)

    def _python(self, tree: ast.Module) -> None:
        mods = py_imports(tree)
        self.server = bool(mods & _PY_SERVERS)
        self.default_on = self.server
        idents: list[str] = [m.lower() for m in mods]
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                idents.append(node.id.lower())
            elif isinstance(node, ast.Attribute):
                idents.append(node.attr.lower())
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                idents.append(node.name.lower())
            elif isinstance(node, ast.keyword) and node.arg:
                idents.append(node.arg.lower())
                if node.arg in _ON_KEYS:
                    if isinstance(node.value, ast.Constant) and node.value.value is True:
                        self.explicit_on.append((node.value.lineno, node.arg))
                    elif node.arg == "introspection":
                        self.handled = True
        joined = " ".join(idents)
        self.limits = bool(_LIMIT_TOKEN.search(joined))
        self.handled = self.handled or bool(_OFF_TOKEN.search(joined))

    def _js(self, f: SourceFile) -> None:
        assert f.lexed is not None
        mods = js_imports(f)
        self.server = bool(mods & _JS_SERVERS)
        self.default_on = bool(mods & (_JS_SERVERS - _JS_APOLLO))
        text = (f.lexed.code + " " + " ".join(sorted(mods))).lower()
        self.limits = bool(_LIMIT_TOKEN.search(text))
        self.handled = bool(_OFF_TOKEN.search(text)) or bool(_JS_NOT_TRUE.search(f.lexed.code))
        for m in _JS_ON.finditer(f.lexed.code):
            self.explicit_on.append((f.lexed.line_of(m.start()), m.group(1)))


def _graphql(scan: Scan) -> Iterable[Finding]:
    infos = [_Info(f) for f in scan.files]
    servers = [i for i in infos if i.server]
    if not servers:
        raise NotApplicable("no source file imports a GraphQL server library")
    check = scan.args["check"]
    first = servers[0].file
    if check == "limits":
        if not any(i.limits for i in infos):
            yield Finding(
                first.path,
                1,
                "a GraphQL server is set up and no source names a depth, cost, size or "
                "allow-list control",
            )
        return
    if any(i.handled for i in infos):
        return
    findings = list(_explicit(infos))
    yield from findings
    if not findings and any(i.default_on for i in servers):
        yield Finding(
            first.path,
            1,
            "the GraphQL library enables introspection by default and no source turns it off",
        )


def _explicit(infos: list[_Info]) -> Iterator[Finding]:
    for i in infos:
        for line, key in i.explicit_on:
            yield Finding(i.file.path, line, f"{key} is switched on")


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsbgraphql.server-hardening",
        title="GraphQL servers limit query cost and keep introspection off",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_graphql,
        args=(
            Arg(
                "check",
                "which control to look for",
                choices=("limits", "introspection"),
                required=True,
            ),
        ),
        blind_spots=(
            "Looks for the names of depth, cost, size and allow-list controls anywhere in the "
            "project, and for introspection set off or set from a variable. It cannot tell that a "
            "limit is configured with a useful value, that a limit applies to every endpoint, "
            "or that a production deployment is configured differently from the code. "
            "Servers configured in files other than source, such as a gateway, are not read."
        ),
        remedy="Add a depth or cost limit; disable introspection and the IDE outside development.",
    ),
)
