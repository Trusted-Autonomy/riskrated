"""Per-argument behaviour of the `asvsb*` rules that the one-argument case files do not reach."""
# ruff: noqa: E501  (one-line fixtures are the readable form of these cases)

from __future__ import annotations

from pathlib import Path

import pytest

from riskrated.standards import monitors
from riskrated.standards.monitorkit.run import EVIDENCE, FINDING, UNAVAILABLE, scan_rule

FLASK = "from flask import Flask, make_response\napp = Flask(__name__)\n"
EXPRESS = "import express from 'express';\nconst app = express();\n"
HELMET = "import helmet from 'helmet';\n"
CSP = "res.setHeader('Content-Security-Policy', \"{}\");\n"


def _py_header(name: str, value: str) -> dict[str, str]:
    return {"a.py": FLASK + f"def f(r):\n    r.headers['{name}'] = '{value}'\n"}


HEADER_CASES = [
    ("csp", {"s.js": EXPRESS + CSP.format("default-src 'self'")}, EVIDENCE),
    ("csp", {"s.js": EXPRESS + "res.setHeader('X-Frame-Options', 'DENY');\n"}, FINDING),
    (
        "csp",
        {"s.js": EXPRESS + HELMET + "app.use(helmet({ contentSecurityPolicy: false }));\n"},
        FINDING,
    ),
    (
        "csp-baseline",
        {"s.js": EXPRESS + CSP.format("object-src 'none'; base-uri 'self'")},
        EVIDENCE,
    ),
    ("csp-baseline", {"s.js": EXPRESS + CSP.format("default-src 'self'")}, FINDING),
    ("csp-baseline", {"s.js": EXPRESS + CSP.format("object-src 'none'")}, FINDING),
    ("csp-baseline", {"s.js": EXPRESS + HELMET + "app.use(helmet());\n"}, EVIDENCE),
    (
        "csp-baseline",
        {
            "s.js": EXPRESS
            + HELMET
            + "app.use(helmet({ contentSecurityPolicy: { useDefaults: false, directives: { defaultSrc: [\"'self'\"] } } }));\n"
        },
        FINDING,
    ),
    ("csp-frame-ancestors", {"s.js": EXPRESS + CSP.format("frame-ancestors 'none'")}, EVIDENCE),
    ("csp-frame-ancestors", {"s.js": EXPRESS + CSP.format("default-src 'self'")}, FINDING),
    ("csp-report", {"s.js": EXPRESS + CSP.format("default-src 'self'; report-uri /r")}, EVIDENCE),
    ("csp-report", {"s.js": EXPRESS + HELMET + "app.use(helmet());\n"}, FINDING),
    ("referrer-policy", _py_header("Referrer-Policy", "strict-origin-when-cross-origin"), EVIDENCE),
    ("referrer-policy", _py_header("Referrer-Policy", "unsafe-url"), FINDING),
    ("referrer-policy", _py_header("Referrer-Policy", "no-referrer-when-downgrade"), FINDING),
    ("referrer-policy", _py_header("X-Other", "1"), FINDING),
    ("coop", _py_header("Cross-Origin-Opener-Policy", "same-origin"), EVIDENCE),
    ("coop", _py_header("Cross-Origin-Opener-Policy", "unsafe-none"), FINDING),
    ("coop", {"s.js": EXPRESS + HELMET + "app.use(helmet());\n"}, EVIDENCE),
    (
        "csp-frame-ancestors",
        {"a.py": FLASK + "from flask_talisman import Talisman\nTalisman(app)\n"},
        FINDING,
    ),
    ("nosniff", {"a.py": "import requests\nrequests.get('http://x.test')\n"}, UNAVAILABLE),
]


@pytest.mark.parametrize(("header", "tree", "expected"), HEADER_CASES)
def test_response_header_checks(
    header: str, tree: dict[str, str], expected: str, tmp_path: Path
) -> None:
    out = _run("asvsbheaders.response-header", {"header": header}, tree, tmp_path)
    assert out.result == expected, (out.reason, [f.text() for f in out.findings])


def _run(rule_id: str, args: dict[str, object], tree: dict[str, str], root: Path):  # type: ignore[no-untyped-def]
    for rel, text in tree.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    return scan_rule(monitors.get(rule_id), args, root, sorted(tree))


def _cookie(extra: str, name: str = "sid") -> dict[str, str]:
    return {
        "a.py": FLASK
        + f"def f():\n    r = make_response('x')\n    r.set_cookie('{name}', 'v'{extra})\n    return r\n"
    }


COOKIE_CASES = [
    (["secure"], _cookie(", secure=True"), EVIDENCE),
    (["secure"], _cookie(""), FINDING),
    (["secure"], _cookie(", secure=False"), FINDING),
    (["httponly"], _cookie(", httponly=True"), EVIDENCE),
    (["httponly"], _cookie(""), FINDING),
    (["httponly"], _cookie("", name="theme"), EVIDENCE),
    (["samesite"], _cookie(", samesite='Lax'"), EVIDENCE),
    (["samesite"], _cookie(", samesite='None'"), FINDING),
    (["samesite"], _cookie(""), FINDING),
    (["prefix-host"], _cookie(", secure=True, path='/'", name="__Host-sid"), EVIDENCE),
    (["prefix-host"], _cookie(", secure=True", name="__Secure-sid"), FINDING),
    (["prefix-any"], _cookie(", secure=True", name="__Secure-sid"), EVIDENCE),
    (["prefix-any"], _cookie(", secure=True"), FINDING),
    (["secure"], _cookie(", **opts"), EVIDENCE),
]


@pytest.mark.parametrize(("require", "tree", "expected"), COOKIE_CASES)
def test_cookie_requirements(
    require: list[str], tree: dict[str, str], expected: str, tmp_path: Path
) -> None:
    out = _run("asvsbcookies.cookie-attributes", {"require": require}, tree, tmp_path)
    assert out.result == expected, (out.reason, [f.text() for f in out.findings])


APOLLO = "import { ApolloServer } from '@apollo/server';\n"
YOGA = "import { createYoga } from 'graphql-yoga';\n"

GRAPHQL_CASES = [
    ({"s.js": APOLLO + "new ApolloServer({ typeDefs, resolvers });\n"}, EVIDENCE),
    (
        {"s.js": APOLLO + "new ApolloServer({ typeDefs, resolvers, introspection: true });\n"},
        FINDING,
    ),
    ({"s.js": APOLLO + "new ApolloServer({ typeDefs, introspection: false });\n"}, EVIDENCE),
    (
        {
            "s.js": APOLLO
            + "new ApolloServer({ typeDefs, introspection: process.env.NODE_ENV !== 'production' });\n"
        },
        EVIDENCE,
    ),
    ({"s.ts": YOGA + "createYoga({ schema });\n"}, FINDING),
    ({"s.ts": YOGA + "createYoga({ schema, plugins: [useDisableIntrospection()] });\n"}, EVIDENCE),
    ({"a.py": "import strawberry\nschema = strawberry.Schema(query=Q)\n"}, FINDING),
    ({"a.py": "import ariadne\napp = ariadne.GraphQL(schema, introspection=False)\n"}, EVIDENCE),
    (
        {
            "a.py": "from flask_graphql import GraphQLView\nv = GraphQLView.as_view('g', schema=s, graphiql=True)\n"
        },
        FINDING,
    ),
    ({"a.py": "import requests\n"}, UNAVAILABLE),
]


@pytest.mark.parametrize(("tree", "expected"), GRAPHQL_CASES)
def test_graphql_introspection(tree: dict[str, str], expected: str, tmp_path: Path) -> None:
    out = _run("asvsbgraphql.server-hardening", {"check": "introspection"}, tree, tmp_path)
    assert out.result == expected, (out.reason, [f.text() for f in out.findings])
