"""Rules about access checks in web request handlers, read from source.

Languages: Python (syntax tree; Flask, FastAPI, Starlette and Sanic style `@app.get("/p")` routes)
and JavaScript/TypeScript (lexed; Express, Fastify and Koa-router style `app.get("/p", handler)`
calls). The rules recognise names: an auth decorator, a middleware called `requireAuth`, a variable
called `owner`. They do not follow code across files or into helper functions, and class-based
views (Django, DRF) are not routes to them. A project with no such routes gets `unavailable`, never
`evidence`.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_d import (
    JsRoute,
    js_index,
    js_routes,
    parts,
    py_callee,
    py_chain,
    py_imports,
    py_is_web,
    py_key_words,
    py_outer_functions,
    py_routes,
)

LANGS = ("python", "javascript", "typescript")

_BLIND = (
    "It matches names, not behaviour: a check made in a helper, a class-based view, a gateway or a "
    "framework setting, an access rule written under another name, and code in other languages "
    "are not seen."
)

_Func = ast.FunctionDef | ast.AsyncFunctionDef


def _readable(scan: Scan) -> list[SourceFile]:
    files = [f for f in scan.files if f.tree is not None or f.lexed is not None]
    if not files:
        raise NotApplicable("no Python or JavaScript/TypeScript source to read")
    return files


# --------------------------------------------------------------------------- 1. routes guarded

_AUTH_PY = re.compile(  # matched against normalised words (lower case, no underscores)
    r"auth(?!or(?!iz|is))|loginrequired|requireslogin|requirelogin|requireuser|loggedin|currentuser|"
    r"permission|jwt|guard|protect|^acl$|policy|principal|bearer|apikey|entitle|sudo|security|"
    r"^roles?$|^hasroles?$|requireroles?|roles?(required|accepted|check)|checkroles?|^isadmin$|"
    r"adminrequired|adminonly|staffrequired|isstaff|superuser|verifytoken|validatetoken|checktoken|"
    r"verifyuser|ensureuser"
)
_AUTH_JS = re.compile(  # matched against code text
    r"auth(?!or(?!iz|is))|loginRequired|requiresLogin|requireLogin|requireUser|loggedIn|currentUser|"
    r"permission|jwt|guard|protect|\bacl\b|policy|principal|bearer|apikey|entitle|passport|\bsudo\b|"
    r"\broles?\b|hasRole|requireRole\w*|\bisAdmin\b|adminOnly|isStaff|superuser|verifyToken|"
    r"validateToken|checkToken|ensureUser",
    re.I,
)
_DEP_GUARD = re.compile(  # a name inside Depends(...) / Security(...) / dependencies=[...]
    r"capabilit|scope|permission|principal|require|verify|authoriz|guard|^acl$|policy|owner|tenant|"
    r"currentuser|entitle|rbac|roles?"
)
_DEP_CALLS = frozenset({"Depends", "Security"})
_PUBLIC_SEGMENTS = frozenset(
    {
        "login",
        "logout",
        "signin",
        "signout",
        "register",
        "signup",
        "health",
        "healthz",
        "healthcheck",
        "ping",
        "status",
        "static",
        "public",
        "docs",
        "openapi",
        "redoc",
        "metrics",
        "favicon",
        "robots",
        "webhook",
        "webhooks",
        "callback",
        "oauth",
        "oauth2",
        "sso",
        "forgot",
        "reset",
        "verify",
        "confirm",
        "activate",
        "index",
        "home",
        "version",
        "about",
        "contact",
        "swagger",
        "sitemap",
        "assets",
        "wellknown",
        "ready",
        "readyz",
        "live",
        "livez",
        "csrf",
        "captcha",
        "token",
        "root",
    }
)
_GLOBAL_HOOK_PY = {
    "before_request",
    "before_app_request",
    "middleware",
    "add_middleware",
    "before_request_func",
}
_JS_USE = re.compile(r"(?:^|\.)(?:use|addHook|register|hook)\Z")


def _public(path: str, name: str = "") -> bool:
    segments = {x for x in re.split(r"[^a-z0-9]+", path.lower()) if x}
    if not segments:
        return True
    return bool(segments & _PUBLIC_SEGMENTS or set(parts(name)) & _PUBLIC_SEGMENTS)


def _fn_words(fn: _Func) -> set[str]:
    """Normalised words in a function's body, decorators and parameters, not its own name."""
    words: set[str] = set()
    for part in (*fn.body, *fn.decorator_list, fn.args):
        words |= py_key_words(part)
    return words


def _is_guard_word(word: str) -> bool:
    return bool(_AUTH_PY.search(word) or _DEP_GUARD.search(word))


def _dep_words(nodes: Iterable[ast.AST]) -> set[str]:
    """Normalised names inside every `Depends(...)` / `Security(...)` under `nodes`: a route
    decorator's `dependencies=[...]`, a parameter default or an `Annotated[T, Depends(...)]`."""
    out: set[str] = set()
    for node in nodes:
        for n in ast.walk(node):
            if isinstance(n, ast.Call) and py_callee(n) in _DEP_CALLS:
                out |= py_key_words(n)
    return out


def _guard_deps(call: ast.Call) -> bool:
    """A constructor or `include_router` call whose `dependencies=` names an access check."""
    deps = [k.value for k in call.keywords if k.arg == "dependencies"]
    return any(_is_guard_word(w) for d in deps for w in (*py_key_words(d), *_dep_words([d])))


def _py_guarded_globally(tree: ast.Module) -> bool:
    """A before-request hook, middleware or app-wide dependency that names an access check."""
    for n in ast.walk(tree):
        if isinstance(n, _Func):
            hooked = any(_hook_name(d) in _GLOBAL_HOOK_PY for d in n.decorator_list)
            if hooked and any(_AUTH_PY.search(w) for w in py_key_words(n)):
                return True
        elif isinstance(n, ast.Call):
            name = py_callee(n)
            if name in ("add_middleware", "FastAPI", "Blueprint", "register_blueprint"):
                dep = [
                    k
                    for k in n.keywords
                    if k.arg in ("dependencies", "middleware", "before_request")
                ]
                if any(_is_guard_word(w) for k in dep for w in py_key_words(k.value)) or (
                    name == "add_middleware" and any(_AUTH_PY.search(w) for w in py_key_words(n))
                ):
                    return True
            if name in ("before_request", "before_app_request") and any(
                _AUTH_PY.search(w) for w in py_key_words(n)
            ):
                return True
    return False


def _guarded_routers(tree: ast.Module) -> set[str]:
    """Names of routers guarded for every route: `r = APIRouter(dependencies=[Depends(...)])` and
    `app.include_router(r, dependencies=[Depends(...)])` in the same file."""
    out: set[str] = set()
    for n in ast.walk(tree):
        if (
            isinstance(n, (ast.Assign, ast.AnnAssign))
            and isinstance(n.value, ast.Call)
            and py_callee(n.value) in ("APIRouter", "Router")
            and _guard_deps(n.value)
        ):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            out |= {t.id for t in targets if isinstance(t, ast.Name)}
        elif isinstance(n, ast.Call) and py_callee(n) == "include_router" and _guard_deps(n):
            if n.args and isinstance(n.args[0], ast.Name):
                out.add(n.args[0].id)
    return out


def _included_with_guard(f: SourceFile) -> set[str]:
    """Module names this file includes with `include_router(x.router, dependencies=[guard])`:
    `x` for `x.router`, or the module a `from a.x import router [as alias]` names."""
    if f.tree is None:
        return set()
    imports = py_imports(f.tree)
    out: set[str] = set()
    for n in ast.walk(f.tree):
        if not (isinstance(n, ast.Call) and py_callee(n) == "include_router" and n.args):
            continue
        if not _guard_deps(n):
            continue
        chain = py_chain(n.args[0])
        if not chain:
            continue
        origin = imports.get(chain[0], chain[0]).split(".")
        if len(chain) > 1:
            out.add(origin[-1])  # `users.router` with `from app import users`
        elif len(origin) > 1:
            out.add(origin[-2])  # `from app.users import router as users_router`
    return out


def _module_name(path: str) -> str:
    stem = path.rsplit("/", 1)[-1].removesuffix(".py")
    return path.rsplit("/", 2)[-2] if stem == "__init__" and "/" in path else stem


def _hook_name(dec: ast.expr) -> str:
    node = dec.func if isinstance(dec, ast.Call) else dec
    return (
        node.attr
        if isinstance(node, ast.Attribute)
        else node.id
        if isinstance(node, ast.Name)
        else ""
    )


_NO_CHECK = "no access check found: if public by design, record that in the register"


def _py_guarded(
    f: SourceFile, included: frozenset[str] = frozenset()
) -> Iterator[tuple[bool, Finding | None]]:
    assert f.tree is not None
    if not py_is_web(f.tree):
        return
    routes = py_routes(f.tree)
    if not routes:
        return
    glob = _py_guarded_globally(f.tree) or _module_name(f.path) in included
    routers = _guarded_routers(f.tree)
    for r in routes:
        if _public(r.path, r.func.name):
            yield True, None
            continue
        words = _fn_words(r.func)
        owner = r.decorator.func.value if isinstance(r.decorator.func, ast.Attribute) else None
        router_guarded = isinstance(owner, ast.Name) and owner.id in routers
        deps = _dep_words([*r.func.decorator_list, r.func.args])
        if (
            glob
            or router_guarded
            or any(_AUTH_PY.search(w) for w in words)
            or any(_is_guard_word(w) for w in deps)
        ):
            yield True, None
        else:
            yield (
                True,
                Finding(
                    f.path,
                    r.func.lineno,
                    f"{r.method} {r.path}: {r.func.name}() has no sign of an access check (no auth "
                    "decorator, dependency, permission or role check, no router-wide dependency, "
                    f"and no before-request hook or middleware naming one); {_NO_CHECK}",
                ),
            )


def _js_use_calls(f: SourceFile) -> list[int]:
    assert f.lexed is not None
    idx = js_index(f.lexed)
    offsets: list[int] = []
    for call in idx.calls:
        if _JS_USE.search(call.name) and call.close > 0:
            text = f.lexed.code[call.open : call.close]
            if _AUTH_JS.search(text):
                offsets.append(call.start)
    return offsets


def _route_text(f: SourceFile, r: JsRoute) -> str:
    assert f.lexed is not None
    return f.lexed.code[r.call.open : r.call.close]


def _js_guarded(f: SourceFile) -> Iterator[tuple[bool, Finding | None]]:
    assert f.lexed is not None
    idx = js_index(f.lexed)
    routes = js_routes(idx)
    if not routes:
        return
    uses = _js_use_calls(f)
    for r in routes:
        if _public(r.path):
            yield True, None
            continue
        if any(u < r.call.start for u in uses) or _AUTH_JS.search(_route_text(f, r)):
            yield True, None
        else:
            yield (
                True,
                Finding(
                    f.path,
                    r.line,
                    f"{r.method} {r.path}: no sign of an access check (no auth middleware in the "
                    f"route call, and no earlier use() or hook naming one); {_NO_CHECK}",
                ),
            )


def _routes_guarded(scan: Scan) -> Iterable[Finding]:
    seen = False
    files = _readable(scan)
    included = frozenset().union(*(_included_with_guard(f) for f in files))
    for f in files:
        gen = _py_guarded(f, included) if f.tree is not None else _js_guarded(f)
        for is_route, finding in gen:
            if is_route:
                seen = True
            if finding is not None:
                yield finding
    if not seen:
        raise NotApplicable(
            "no web routes (Flask, FastAPI, Express and similar) were found in the readable source"
        )


# --------------------------------------------------------------------------- 2. object lookups

_ID_PARAM = re.compile(r"(?:^|_)(?:id|pk|uuid|guid|slug)\Z|^id\Z|[a-z]Id\Z|Uuid\Z|Pk\Z")
_PY_LOOKUPS = frozenset(
    {
        "get",
        "get_or_404",
        "get_object_or_404",
        "filter_by",
        "filter",
        "first_or_404",
        "find_by_id",
        "find_one",
        "find",
        "one",
        "one_or_none",
        "scalar",
        "scalar_one",
        "scalar_one_or_none",
        "first",
        "delete",
        "retrieve",
        "load",
        "fetch",
        "fetchone",
        "execute",
        "select",
        "getitem",
        "get_by_id",
    }
)
_OWNER = re.compile(
    r"owner|ownedby|currentuser|requestuser|userid|tenant|organi[sz]ation|orgid|accountid|authoriz|"
    r"permission|policy|canview|canedit|candelete|canaccess|canread|canwrite|hasaccess|hasperm|"
    r"isowner|acl|forbidden|unauthori[sz]ed|ability|belongsto|createdby|ownerid|workspace|memberof|"
    r"checkaccess|assertaccess|verifyaccess|ensureaccess|scoped|visibleto|forcurrent|principal",
    re.I,
)


def _route_param_names(path: str) -> list[str]:
    return re.findall(r"[<{](?:\w+:)?(\w+)[>}]", path)


def _py_lookups(f: SourceFile) -> Iterator[tuple[bool, Finding | None]]:
    assert f.tree is not None
    if not py_is_web(f.tree):
        return
    for r in py_routes(f.tree):
        ids = [p for p in _route_param_names(r.path) if _ID_PARAM.search(p)]
        if not ids:
            continue
        used: ast.Call | None = None
        for n in ast.walk(r.func):
            if not isinstance(n, ast.Call) or py_callee(n) not in _PY_LOOKUPS:
                continue
            args = [*n.args, *(k.value for k in n.keywords)]
            names = {m.id for a in args for m in ast.walk(a) if isinstance(m, ast.Name)}
            if names & set(ids):
                used = n
                break
        if used is None:
            continue
        yield True, None
        words = _fn_words(r.func)
        for n in ast.walk(r.func):
            if (
                isinstance(n, ast.Attribute)
                and n.attr == "user"
                and isinstance(n.value, ast.Name)
                and n.value.id in ("request", "g", "req")
            ):
                words.add("requestuser")
        if any(_OWNER.search(w) for w in words):
            continue
        yield (
            True,
            Finding(
                f.path,
                used.lineno,
                f"{r.func.name}() loads an object by the id in the URL ({py_callee(used)}()) with "
                f"no "
                "sign of an owner, tenant or permission check in the function",
            ),
        )


_JS_ID_PARAM = re.compile(r":(\w*(?:[iI]d|[uU]uid|[sS]lug|[pP]k))\b")
_JS_LOOKUP = re.compile(
    r"(?:^|\.)(?:findById|findByPk|findOne|findUnique|findFirst|findOneBy|findBy\w*|getById|get|fetch\w*|load\w*|"
    r"select|query|retrieve|read\w*|delete\w*|remove\w*|destroy|update\w*|findByIdAndUpdate|findByIdAndDelete|"
    r"findOneAndUpdate|findOneAndDelete|find)\Z"
)
_JS_OWNER = re.compile(
    r"owner|ownedBy|req\s*\.\s*user|request\s*\.\s*user|userId|tenant|organi[sz]ation|orgId|accountId|authoriz|"
    r"permission|policy|\bcan\w*\s*\(|hasAccess|hasPerm|isOwner|acl\b|forbidden|403|ability|belongsTo|createdBy|"
    r"workspace|checkAccess|assertAccess|principal|context\s*\.\s*user|currentUser",
    re.I,
)


def _js_lookups(f: SourceFile) -> Iterator[tuple[bool, Finding | None]]:
    assert f.lexed is not None
    idx = js_index(f.lexed)
    code = f.lexed.code
    for r in js_routes(idx):
        if not r.inline:
            continue
        params = [m.group(1) for m in _JS_ID_PARAM.finditer(r.path)]
        if not params:
            continue
        body = code[r.call.open : r.call.close]
        used = None
        for call in idx.calls:
            if not (r.call.open < call.start < r.call.close) or not _JS_LOOKUP.search(call.name):
                continue
            args = code[call.open + 1 : call.close] if call.close > 0 else ""
            if any(
                re.search(rf"\.\s*params\s*\.\s*{re.escape(p)}\b|\b{re.escape(p)}\b", args)
                for p in params
            ):
                used = call
                break
        if used is None:
            continue
        yield True, None
        if _JS_OWNER.search(body):
            continue
        yield (
            True,
            Finding(
                f.path,
                f.lexed.line_of(used.start),
                f"{r.method} {r.path}: the handler loads an object by the id in the URL "
                f"({used.name}()) with no sign of an owner, tenant or permission check",
            ),
        )


def _lookups(scan: Scan) -> Iterable[Finding]:
    seen = False
    for f in _readable(scan):
        gen = _py_lookups(f) if f.tree is not None else _js_lookups(f)
        for is_site, finding in gen:
            if is_site:
                seen = True
            if finding is not None:
                yield finding
    if not seen:
        raise NotApplicable(
            "no route that loads an object by an id taken from the URL was found in the readable "
            "source"
        )


# --------------------------------------------------------------------------- 3. mass assignment

_REQ_ATTRS = frozenset(
    {"json", "form", "data", "args", "values", "POST", "GET", "get_json", "body", "to_dict"}
)
_PY_ALLOW = re.compile(  # normalised words
    r"^(allowed\w*|allowlist|whitelist|permit\w*|pick|only|exclude|fields|schema\w*|validate\w*|"
    r"validated\w*|\w*serializer\w*|modelvalidate|parseobj|load|loads|cleaneddata)$"
)
_JS_ALLOW = re.compile(
    r"\bpick\b|\bomit\b|\ballowed\w*|\bpermit\w*|\bwhitelist\b|\ballowlist\b|\bschema\b|\bvalidate\w*|\bjoi\b|\bzod\b|"
    r"\bz\s*\.|\bparse\s*\(|\bonly\b|\bfields\b|\bselect\b|\bsafeParse\b|\bplainToInstance\b|\bsanitize\w*",
    re.I,
)
_JS_WRITE_CALL = re.compile(
    r"(?:^|\.)(?:create|update|updateOne|updateMany|findByIdAndUpdate|findOneAndUpdate|insert|insertOne|insertMany|"
    r"upsert|bulkCreate|set|assign|build|merge|save|replaceOne)\Z"
)
_JS_BARE_BODY = re.compile(r"(?:\.\.\.\s*)?\breq\s*\.\s*body\b(?!\s*[.\[])")


def _req_root(node: ast.AST) -> bool:
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute) and n.attr in _REQ_ATTRS:
            b = n.value
            while isinstance(b, ast.Attribute):
                if b.attr in ("request", "req"):
                    return True
                b = b.value
            if isinstance(b, ast.Name) and b.id in ("request", "req"):
                return True
    return False


def _iter_base(node: ast.expr) -> ast.expr:
    """`data.items()` -> `data`; any other expression is returned as it is."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return node.func.value
    return node


def _py_mass(f: SourceFile) -> Iterator[tuple[bool, Finding | None]]:
    assert f.tree is not None
    if not py_is_web(f.tree):
        return
    for fn in py_outer_functions(f.tree):
        if not any(_req_root(n) for n in ast.walk(fn) if isinstance(n, (ast.Call, ast.Attribute))):
            continue
        yield True, None
        tainted: set[str] = set()
        for _ in range(2):
            for n in ast.walk(fn):
                if isinstance(n, ast.Assign) and (
                    _req_root(n.value)
                    or {m.id for m in ast.walk(n.value) if isinstance(m, ast.Name)} & tainted
                ):
                    for t in n.targets:
                        if isinstance(t, ast.Name):
                            tainted.add(t.id)

        def taints(expr: ast.AST, tainted: set[str] = tainted) -> bool:
            if _req_root(expr) or (isinstance(expr, ast.Name) and expr.id in tainted):
                return True
            return (
                isinstance(expr, ast.Call)
                and py_callee(expr) in ("dict", "to_dict", "copy")
                and any(taints(a) for a in expr.args)
            )

        hit: int | None = None
        for n in ast.walk(fn):
            if isinstance(n, ast.Call):
                if any(k.arg is None and taints(k.value) for k in n.keywords):
                    hit = n.lineno
                elif py_callee(n) == "update" and isinstance(n.func, ast.Attribute):
                    recv = n.func.value
                    if (
                        isinstance(recv, ast.Attribute)
                        and recv.attr == "__dict__"
                        and any(taints(a) for a in n.args)
                    ):
                        hit = n.lineno
            elif isinstance(n, ast.For) and taints(_iter_base(n.iter)):
                if any(isinstance(m, ast.Call) and py_callee(m) == "setattr" for m in ast.walk(n)):
                    hit = n.lineno
            if hit is not None:
                break
        if hit is None:
            continue
        if any(_PY_ALLOW.search(w) for w in _fn_words(fn)):
            continue
        yield (
            True,
            Finding(
                f.path,
                hit,
                f"{fn.name}() copies request data into an object or query without naming which "
                f"fields "
                "are allowed (a ** expansion or setattr loop over the request body)",
            ),
        )


def _js_mass(f: SourceFile) -> Iterator[tuple[bool, Finding | None]]:
    assert f.lexed is not None
    code = f.lexed.code
    if not re.search(r"\breq\s*\.\s*body\b", code):
        return
    idx = js_index(f.lexed)
    done: set[tuple[int, int]] = set()
    for call in idx.calls:
        if not _JS_WRITE_CALL.search(call.name) or call.close < 0:
            continue
        args = code[call.open + 1 : call.close]
        if not re.search(r"\breq\s*\.\s*body\b", args):
            continue
        yield True, None
        if not _JS_BARE_BODY.search(args):
            continue
        outer = idx.outermost(call.start)
        lo, hi = (outer.start, outer.end) if outer else (0, len(code))
        if (lo, hi) in done or _JS_ALLOW.search(code[lo:hi]):
            continue
        done.add((lo, hi))
        yield (
            True,
            Finding(
                f.path,
                f.lexed.line_of(call.start),
                f"{call.name}() is given the whole request body with no allow list of fields, "
                f"pick, "
                "schema or validation in the function",
            ),
        )
    for m in re.finditer(r"\bnew\s+[A-Z][\w$]*\s*\(\s*req\s*\.\s*body\s*\)", code):
        outer = idx.outermost(m.start())
        lo, hi = (outer.start, outer.end) if outer else (0, len(code))
        yield True, None
        if (lo, hi) in done or _JS_ALLOW.search(code[lo:hi]):
            continue
        done.add((lo, hi))
        yield (
            True,
            Finding(
                f.path,
                f.lexed.line_of(m.start()),
                "a model is built from the whole request body with no allow list of fields, pick, "
                "schema or validation in the function",
            ),
        )


def _mass(scan: Scan) -> Iterable[Finding]:
    seen = False
    for f in _readable(scan):
        gen = _py_mass(f) if f.tree is not None else _js_mass(f)
        for is_site, finding in gen:
            if is_site:
                seen = True
            if finding is not None:
                yield finding
    if not seen:
        raise NotApplicable("no handler that reads a request body was found in the readable source")


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsdauthz.routes-guarded",
        title="Every non-public web route shows an access check",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_routes_guarded,
        blind_spots=(
            "Finds routes written as @app.get('/p') (Python) or app.get('/p', handler) "
            "(JavaScript/TypeScript) and looks in each for a word such as auth, login_required, "
            "permission, role, jwt, guard or protect in its decorators, parameters, body or "
            "middleware list, or in an earlier use() or before-request hook. A FastAPI "
            "dependency (`Depends(...)`, `Security(...)`, `dependencies=[...]`, a router's "
            "`dependencies=`, `include_router(..., dependencies=[...])`) counts when its name "
            "says capability, scope, permission, principal, require, verify, authorize, guard, "
            "acl, policy, owner, tenant or the like; `get_db` does not. An `include_router` in "
            "another file is matched to the router's module by name. Routes whose path or "
            "function name says login, register, health, static, docs and similar are treated as "
            "public. It does not judge whether the named check is the right one, whether it "
            "decides on the server alone, or what a role may do. " + _BLIND
        ),
        remedy=(
            "Add an authentication and authorisation check to the route, or move it behind a "
            "router-wide guard."
        ),
    ),
    Rule(
        id="asvsdauthz.object-lookup-owner-checked",
        title="Handlers that load an object by a URL id show an owner, tenant or permission check",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_lookups,
        blind_spots=(
            "Finds routes with an id-like path parameter (id, pk, uuid, slug, name_id) used in a "
            "lookup call (get, filter_by, findById, findOne and similar), then looks in the "
            "handler "
            "for an owner, current user, user id, tenant, organisation, permission, policy or "
            "can_* "
            "word. A lookup that is public by design is flagged; a check made in a helper, a "
            "scoped query manager or a middleware is not seen; JavaScript handlers written as a "
            "named function elsewhere are skipped. " + _BLIND
        ),
        remedy=(
            "Scope the lookup to the caller (filter by owner or tenant) or check permission on "
            "the loaded object."
        ),
    ),
    Rule(
        id="asvsdauthz.no-mass-assignment",
        title="Request bodies are not copied wholesale into objects or queries",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_mass,
        blind_spots=(
            "Finds Python ** expansion or setattr loops over request data, and JavaScript create, "
            "update, assign or new Model calls given the whole req.body, unless the function names "
            "an allow list, pick, schema or validation step. It does not check that a named step "
            "really drops protected fields, nor what responses return. " + _BLIND
        ),
        remedy=(
            "Name the writable fields (an allow list, a schema or a pick) and ignore the rest of "
            "the request body."
        ),
    ),
)
