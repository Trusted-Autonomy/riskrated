"""Rules about anti-automation controls (OWASP ASVS chapter 2.4).

The question is narrow: a project that serves HTTP has some rate limiting or throttling in its
code. Where the limit is applied, how strict it is and whether it covers the right endpoints are
not judged. A limit set at a gateway or reverse proxy is outside the code and is not seen.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from ..monitorkit import Finding, NotApplicable, Rule, Scan
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_a import js_modules, py_imports, py_walk

_LANGS = ("python", "javascript", "typescript")
_WEB_PY = frozenset(
    {
        "flask", "fastapi", "django", "starlette", "aiohttp", "tornado", "bottle", "pyramid",
        "falcon", "sanic", "quart", "litestar", "cherrypy",
    }
)  # fmt: skip
_WEB_JS = frozenset(
    {
        "express", "koa", "fastify", "@nestjs/core", "@nestjs/common", "@hapi/hapi", "hapi",
        "hono", "restify", "next", "@koa/router", "koa-router", "polka", "h3",
    }
)  # fmt: skip
_LIMIT_PY = frozenset(
    {
        "flask_limiter", "slowapi", "django_ratelimit", "ratelimit", "limits", "fastapi_limiter",
        "rest_framework.throttling", "aiolimiter", "starlette_limiter",
        "throttle", "quart_rate_limiter", "sanic_limiter", "pyrate_limiter", "ratelimiter",
    }
)  # fmt: skip
_LIMIT_NAME_PY = re.compile(
    r"(?i)^(?:ratelimit\w*|rate_limit\w*|throttl\w*|limiter\w*|default_throttle_\w+|\w*ratelimit\w*)$"
)
_LIMIT_JS = frozenset(
    {
        "express-rate-limit", "rate-limiter-flexible", "@nestjs/throttler",
        "@fastify/rate-limit", "fastify-rate-limit", "koa-ratelimit", "koa2-ratelimit",
        "express-slow-down", "limiter", "hono-rate-limiter", "@upstash/ratelimit",
        "hapi-rate-limit", "koa-ratelimit-lru", "@koa/ratelimit",
    }
)  # fmt: skip
_LIMIT_NAME_JS = re.compile(
    r"\b(?:rateLimit|rateLimiter|RateLimiter|slowDown|Throttle\w*|throttler)\b"
)


def _limited(scan: Scan) -> Iterable[Finding]:
    web: list[tuple[str, str]] = []
    limited = False
    for f in scan.files:
        if f.tree is not None:
            imports = py_imports(f.tree)
            modules = {v.lstrip(".") for v in imports.values()}
            roots = {m.split(".", 1)[0] for m in modules}
            for root in sorted(roots & _WEB_PY):
                web.append((f.path, root))
            if modules & _LIMIT_PY or roots & _LIMIT_PY:
                limited = True
                continue
            for node, _ in py_walk(f.tree):
                name = ""
                if isinstance(node, ast.Name):
                    name = node.id
                elif isinstance(node, ast.Attribute):
                    name = node.attr
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    name = node.value if node.value.isidentifier() else ""
                elif isinstance(node, ast.keyword) and node.arg:
                    name = node.arg
                if name and _LIMIT_NAME_PY.match(name):
                    limited = True
                    break
        elif f.lexed is not None:
            modules = {m.removeprefix("node:") for m in js_modules(f.lexed)}
            for mod in sorted(modules & _WEB_JS):
                web.append((f.path, mod))
            if modules & _LIMIT_JS or _LIMIT_NAME_JS.search(f.lexed.code):
                limited = True
    if not web:
        raise NotApplicable(
            "no web framework import was found in the Python or JavaScript source read"
        )
    if limited:
        return
    path, framework = web[0]
    yield Finding(
        path,
        1,
        f"serves HTTP with {framework} and no rate-limiting or throttling library or setting is "
        "referenced anywhere in the source read",
    )


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsaabuse.rate-limit-present",
        title="A project that serves HTTP references a rate-limiting or throttling control",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_limited,
        blind_spots=(
            "Reports a finding only when a web framework is imported and no known limiter "
            "package, throttle setting or limiter-named object appears anywhere. It does not "
            "check that a limit is applied to the endpoints that need it, how strict it is, "
            "or limits set at a gateway, proxy or cloud service outside the code."
        ),
        remedy="Add rate limiting to the login and other costly endpoints, in code or at the edge.",
    ),
)
