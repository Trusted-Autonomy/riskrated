"""Route table of a FastAPI/Starlette-style web app, read from decorators (no import).

A route is `<router>.<method>("<path>")` on a function, where `<router>` is a variable assigned
`APIRouter(prefix=...)` / `FastAPI(...)`. Prefixes accumulate along `include_router(child,
prefix=...)` edges, so `app.include_router(users.router, prefix="/v1")` with
`router = APIRouter(prefix="/users")` and `@router.get("/{id}")` yields `GET /v1/users/{id}`.

What is not read: routes added programmatically (`add_api_route`), mounted sub-applications,
dynamic prefixes, class-based views, `root_path`.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass

from riskrated.mapping.model import Symbol
from riskrated.mapping.pyindex import (
    HTTP_METHODS,
    FileInfo,
    ProjectIndex,
    _Ctx,
    chain_of,
    const_pieces,
    pieces_to_segments,
)

_ROUTER_CONSTRUCTORS = frozenset({"APIRouter", "FastAPI", "Starlette", "Blueprint"})


@dataclass(frozen=True, slots=True)
class Route:
    method: str  # upper-case; "*" for api_route without literal methods
    segments: tuple[str | None, ...]
    template: str
    handler: Symbol
    mounted: bool
    line: int


@dataclass(slots=True)
class _Router:
    file: str
    name: str
    own_prefix: tuple[str | None, ...]
    is_app: bool


def _prefix_segments(
    index: ProjectIndex, info: FileInfo, ctx: _Ctx, node: ast.AST | None
) -> tuple[str | None, ...] | None:
    """Segments of a route path or router prefix; `{param}` segments become None."""
    if node is None:
        return ()
    pieces = const_pieces(index, info, ctx, node)
    if pieces is None:
        return None
    if all(kind == "lit" and not value for kind, value in pieces):
        return ()
    segs = pieces_to_segments(_force_slash(pieces))
    if segs is None:
        return None
    return tuple(None if s is not None and "{" in s else s for s in segs)


def _force_slash(pieces: list[tuple[str, str | None]]) -> list[tuple[str, str | None]]:
    if pieces and pieces[0][0] == "lit" and not (pieces[0][1] or "").startswith("/"):
        return [("lit", "/" + (pieces[0][1] or "")), *pieces[1:]]
    return pieces


def segments_to_template(segments: tuple[str | None, ...]) -> str:
    return "/" + "/".join("{}" if s is None else s for s in segments)


def build_routes(index: ProjectIndex, files: list[str]) -> list[Route]:
    routers: dict[tuple[str, str], _Router] = {}
    edges: list[tuple[tuple[str, str], tuple[str, str], tuple[str | None, ...]]] = []
    raw_routes: list[tuple[tuple[str, str], str, tuple[str | None, ...], Symbol, int]] = []

    for path in sorted(files):
        info = index.files.get(path)
        if info is None:
            continue
        ctx = _Ctx(path)
        # router/app variables
        for name, value in sorted(info.module_assigns.items()):
            if isinstance(value, ast.Call):
                chain = chain_of(value.func)
                if chain and chain[-1] in _ROUTER_CONSTRUCTORS:
                    kw = {k.arg: k.value for k in value.keywords if k.arg}
                    prefix = _prefix_segments(index, info, ctx, kw.get("prefix"))
                    routers[(path, name)] = _Router(
                        path, name, prefix if prefix is not None else (), chain[-1] != "APIRouter"
                    )
        # decorated handlers and include_router calls
        for qual, d in sorted(info.defs.items()):
            if d.kind != "function" or not isinstance(
                d.node, ast.FunctionDef | ast.AsyncFunctionDef
            ):
                continue
            for dec in d.node.decorator_list:
                if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                    continue
                recv = chain_of(dec.func.value)
                if recv is None or len(recv) != 1:
                    continue
                attr = dec.func.attr
                methods: list[str]
                if attr in HTTP_METHODS:
                    methods = [attr.upper()]
                elif attr in ("api_route", "route"):
                    kw_methods = next((k.value for k in dec.keywords if k.arg == "methods"), None)
                    methods = (
                        [
                            str(e.value).upper()
                            for e in kw_methods.elts
                            if isinstance(e, ast.Constant) and isinstance(e.value, str)
                        ]
                        if isinstance(kw_methods, ast.List | ast.Tuple | ast.Set)
                        else ["*"]
                    ) or ["*"]
                else:
                    continue
                path_node = (
                    dec.args[0]
                    if dec.args
                    else next((k.value for k in dec.keywords if k.arg == "path"), None)
                )
                if path_node is None:
                    continue
                seg = _prefix_segments(index, info, ctx, path_node)
                if seg is None:
                    continue
                for method in methods:
                    raw_routes.append(((path, recv[0]), method, seg, (path, qual), dec.lineno))
        for node in ast.walk(info.tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "include_router"
                and node.args
            ):
                parent_chain = chain_of(node.func.value)
                child_chain = chain_of(node.args[0])
                if parent_chain is None or child_chain is None:
                    continue
                parent = _router_node(index, ctx, parent_chain)
                child = _router_node(index, ctx, child_chain)
                if parent is None or child is None:
                    continue
                kw = {k.arg: k.value for k in node.keywords if k.arg}
                prefix = _prefix_segments(index, info, ctx, kw.get("prefix"))
                edges.append((parent, child, prefix if prefix is not None else ()))

    # expand prefixes from apps down; routers never reached keep only their own prefix
    reached: dict[tuple[str, str], set[tuple[str | None, ...]]] = {}

    def expand(
        node: tuple[str, str], acc: tuple[str | None, ...], seen: tuple[tuple[str, str], ...]
    ) -> None:
        reached.setdefault(node, set()).add(acc)
        for parent, child, inc in edges:
            if parent == node and child not in seen:
                child_router = routers.get(child)
                own = child_router.own_prefix if child_router else ()
                expand(child, acc + inc + own, (*seen, child))

    for key, router in sorted(routers.items()):
        if router.is_app:
            expand(key, router.own_prefix, (key,))

    routes: set[Route] = set()
    for rnode, method, seg, handler, line in raw_routes:
        owner = routers.get(rnode)
        if owner is None:
            continue
        prefixes = reached.get(rnode)
        mounted = bool(prefixes)
        for prefix in sorted(
            prefixes or {owner.own_prefix}, key=lambda p: tuple(s or "\x00" for s in p)
        ):
            full = prefix + seg
            routes.add(Route(method, full, segments_to_template(full), handler, mounted, line))
    return sorted(routes, key=lambda r: (r.template, r.method, r.handler, r.line))


def _router_node(index: ProjectIndex, ctx: _Ctx, chain: list[str]) -> tuple[str, str] | None:
    target = index.resolve_chain(ctx, chain)
    if target is not None and target.kind == "symbol":
        return (target.path, target.qual)
    return None


def match_request(
    routes: list[Route], method: str | None, segments: tuple[str | None, ...]
) -> list[Route]:
    """Routes a request (method may be unknown) can reach, best-specificity matches only.

    A wildcard segment of the request matches a route segment only when that route segment is a
    path parameter; a literal request segment matches an equal literal or a path parameter.
    """
    best: list[Route] = []
    best_score = -1
    for route in routes:
        if method is not None and route.method not in (method, "*"):
            continue
        if len(route.segments) != len(segments):
            continue
        score = 0
        ok = True
        for want, have in zip(route.segments, segments, strict=True):
            if want is None:  # route parameter
                continue
            if have is None or have != want:
                ok = False
                break
            score += 1
        if not ok:
            continue
        if score > best_score:
            best, best_score = [route], score
        elif score == best_score:
            best.append(route)
    return best
