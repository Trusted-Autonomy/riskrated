"""WebSocket transport and origin handling.

Kind: source. Languages: Python (syntax tree), JavaScript and TypeScript (lexed).

* `wss-only`: no source builds a plain `ws://` address for a host that is not the local machine.
* `origin-checked`: where the project runs a WebSocket server, something checks the `Origin` of the
  handshake, and no server allows every origin.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_b import const_str, js_imports, py_imports, tail

# ---------------------------------------------------------------- wss-only

_LOOPBACK = {"localhost", "127.0.0.1", "[::1]", "0.0.0.0", "::1"}  # noqa: S104
_WS_URL = re.compile(r"^\s*ws://(\[[^\]]*\]|[^/:?#\s]*)", re.I)


def _verdict(value: str) -> str | None:
    """'plain': a ws:// address of a real host; 'bare': a prefix or built host; else None."""
    m = _WS_URL.match(value)
    if not m:
        return None
    host = m.group(1).lower()
    if not host or host[0] in "{$%" or "{" in host or "$" in host:
        return "bare"
    return None if host in _LOOPBACK else "plain"


def _py_strings(tree: ast.Module) -> Iterator[tuple[str, int]]:
    docs = {
        id(n.value)
        for n in ast.walk(tree)
        if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)
    }
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs:
            yield n.value, n.lineno


def _js_strings(f: SourceFile) -> Iterator[tuple[str, int]]:
    assert f.lexed is not None
    for s in f.lexed.strings:
        if s.kind != "regex":
            yield s.value, s.line


def _wss_only(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            strings = list(_py_strings(f.tree))
        elif f.lexed is not None:
            strings = list(_js_strings(f))
        else:
            continue
        secure = any("wss" in v.lower() for v, _ in strings)
        for value, line in strings:
            kind = _verdict(value)
            if kind == "plain" or (kind == "bare" and not secure):
                yield Finding(f.path, line, "an unencrypted ws:// address is built here")


# ---------------------------------------------------------------- origin-checked

_PY_SERVER_MODULES = {
    "websockets",
    "socketio",
    "flask_socketio",
    "flask_sock",
    "simple_websocket",
    "tornado.websocket",
    "channels",
    "autobahn",
    "wsproto",
    "starlette.websockets",
    "fastapi.WebSocket",
    "fastapi.websockets",
}
_PY_DEFAULT_SAFE = {"socketio", "flask_socketio", "tornado.websocket"}
_PY_CHECK = re.compile(r"originvalidator|check_origin|validate_origin|allowed_origins|\borigins\b")
_JS_SERVER_MODULES = {
    "ws",
    "socket.io",
    "@nestjs/websockets",
    "uWebSockets.js",
    "websocket",
    "engine.io",
    "@fastify/websocket",
    "fastify-websocket",
    "sockjs",
    "@hono/node-ws",
}
_JS_DEFAULT_SAFE = {"socket.io"}
_JS_CHECK = re.compile(
    r"\bverifyClient\b|\ballowRequest\b|\bcheckOrigin\b|\bvalidateOrigin\b|\ballowedOrigins\b"
)
_JS_WILD = re.compile(r"\borigin\s*:\s*([\"'`])\s*\1")


class _Ws:
    def __init__(self, f: SourceFile) -> None:
        self.file = f
        self.server = False
        self.needs_check = False
        self.strong = False  # a validator, allow-list or hook that clearly checks the origin
        self.weak = False  # the Origin header is read
        self.wild: list[int] = []
        if f.tree is not None:
            self._python(f.tree)
        elif f.lexed is not None:
            self._js(f)

    def _python(self, tree: ast.Module) -> None:
        mods = py_imports(tree)
        used = mods & _PY_SERVER_MODULES
        idents: list[str] = [m.lower() for m in mods]
        routed = False
        for n in ast.walk(tree):
            if isinstance(n, ast.Name):
                idents.append(n.id.lower())
                routed = routed or n.id == "WebSocketResponse"
            elif isinstance(n, ast.Attribute):
                idents.append(n.attr.lower())
                routed = routed or n.attr == "WebSocketResponse"
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                idents.append(n.name.lower())
                if not isinstance(n, ast.ClassDef):
                    routed = routed or any(
                        tail(d.func if isinstance(d, ast.Call) else d) == "websocket"
                        for d in n.decorator_list
                    )
            elif isinstance(n, ast.keyword) and n.arg:
                idents.append(n.arg.lower())
                if n.arg == "cors_allowed_origins" and _wild_value(n.value):
                    self.wild.append(n.value.lineno)
            elif isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)):
                text = n.value.decode("latin-1") if isinstance(n.value, bytes) else n.value
                if text.lower() == "origin":
                    self.weak = True
        self.server = bool(used) or routed
        self.needs_check = self.server and not (used and used <= _PY_DEFAULT_SAFE)
        self.strong = bool(_PY_CHECK.search(" ".join(idents)))

    def _js(self, f: SourceFile) -> None:
        assert f.lexed is not None
        code = f.lexed.code
        mods = js_imports(f)
        used = mods & _JS_SERVER_MODULES
        self.server = bool(used) or bool(
            re.search(r"\bWebSocketServer\b|\bnew\s+WebSocket\.Server\b", code)
        )
        self.needs_check = self.server and not (used and used <= _JS_DEFAULT_SAFE)
        self.strong = bool(_JS_CHECK.search(code))
        self.weak = bool(re.search(r"headers\s*\.\s*origin\b", code)) or any(
            x.value.lower() == "origin" for x in f.lexed.strings
        )
        if self.server:
            for m in _JS_WILD.finditer(code):
                if "*" in f.text[m.start(1) : m.end()]:
                    self.wild.append(f.lexed.line_of(m.start()))


def _wild_value(node: ast.expr) -> bool:
    if const_str(node) == "*":
        return True
    return isinstance(node, (ast.List, ast.Tuple, ast.Set)) and any(
        const_str(e) == "*" for e in node.elts
    )


def _origin_checked(scan: Scan) -> Iterable[Finding]:
    infos = [_Ws(f) for f in scan.files]
    servers = [i for i in infos if i.server]
    if not servers:
        raise NotApplicable("no source file runs a WebSocket server")
    emitted = False
    for i in servers:
        for line in i.wild:
            emitted = True
            yield Finding(i.file.path, line, "the WebSocket server allows every origin")
    if emitted:
        return
    needing = [i for i in servers if i.needs_check]
    if needing and not any(i.strong for i in infos) and not any(i.weak for i in needing):
        yield Finding(
            needing[0].file.path,
            1,
            "a WebSocket server is run and no source checks the handshake's Origin",
        )


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsbwebsocket.wss-only",
        title="No source builds an unencrypted ws:// address for a remote host",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_wss_only,
        blind_spots=(
            "Finds string literals that start with ws:// and name a host other than the local "
            "machine, and a bare ws:// prefix in a file that never mentions wss. Addresses read "
            "from configuration or built from parts are not seen, and neither is a server that "
            "listens without TLS or a proxy that terminates it."
        ),
        remedy="Use wss:// for every address that leaves the machine.",
    ),
    Rule(
        id="asvsbwebsocket.origin-checked",
        title="WebSocket servers check the Origin of the handshake",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        detect=_origin_checked,
        blind_spots=(
            "Looks for an origin validator, allow-list option, verifyClient or allowRequest hook, "
            "or a read of the Origin header, anywhere in the project, and for an allow-all "
            "option. It does not show that the check is applied to every endpoint or compares "
            "against the right list. Libraries whose default is a same-origin check (Socket.IO, "
            "Tornado) are not reported when left at the default."
        ),
        remedy="Reject a handshake whose Origin is not in a list of allowed origins.",
    ),
)
