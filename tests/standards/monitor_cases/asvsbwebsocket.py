"""Cases for the `asvsbwebsocket.*` rules."""
# ruff: noqa: E501  (one-line fixtures are the readable form of these cases)

from __future__ import annotations

from . import Case

GO = {"main.go": 'package main\n\nvar u = "ws://chat.example.test/ws"\n'}

WSS = Case(
    violating=(
        (
            {"client.js": "const sock = new WebSocket('ws://chat.example.test/live');\n"},
            "unencrypted ws://",
        ),
        (
            {"client.ts": "export const URL = `ws://api.example.test:8080/feed`;\n"},
            "unencrypted ws://",
        ),
        (
            {
                "c.py": "import websockets\n\nasync def go():\n    async with websockets.connect('ws://10.1.2.3/x') as s:\n        pass\n"
            },
            "unencrypted ws://",
        ),
        ({"client.js": "const u = 'ws://' + location.host + '/live';\n"}, "unencrypted ws://"),
        ({"c.py": "def u(host):\n    return f'ws://{host}/live'\n"}, "unencrypted ws://"),
    ),
    clean=(
        {"client.js": "const sock = new WebSocket('wss://chat.example.test/live');\n"},
        {
            "client.js": "const sock = new WebSocket('ws://localhost:3000/dev');\nconst b = 'ws://127.0.0.1:9/x';\n"
        },
        {
            "client.js": "const p = location.protocol === 'https:' ? 'wss://' : 'ws://';\n"
            "const sock = new WebSocket(p + location.host + '/live');\n"
        },
        {
            "c.py": 'def f():\n    """Connect to ws://chat.example.test/x for the demo."""\n    return 1\n'
        },
        {"c.py": "URL = 'wss://api.example.test/feed'\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "client.js": "// new WebSocket('ws://chat.example.test/live')\n/* ws://x.example.test */\n"
            },
            "evidence",
        ),
        (
            {
                "c.py": "# URL = 'ws://chat.example.test/live'\nURL = 'wss://chat.example.test/live'\n"
            },
            "evidence",
        ),
    ),
)

ORIGIN = Case(
    violating=(
        (
            {
                "server.js": "const { WebSocketServer } = require('ws');\n"
                "const wss = new WebSocketServer({ port: 8080 });\n"
                "wss.on('connection', (s) => s.send('hi'));\n"
            },
            "no source checks the handshake's Origin",
        ),
        (
            {
                "app.py": "from fastapi import FastAPI, WebSocket\napp = FastAPI()\n\n"
                "@app.websocket('/ws')\nasync def ws(sock: WebSocket):\n    await sock.accept()\n"
            },
            "no source checks the handshake's Origin",
        ),
        (
            {
                "serve.py": "import asyncio\nimport websockets\n\n"
                "async def h(ws):\n    await ws.send('x')\n\n"
                "async def main():\n    async with websockets.serve(h, '0.0.0.0', 8765):\n        await asyncio.Future()\n"
            },
            "no source checks the handshake's Origin",
        ),
        (
            {
                "server.ts": "import { Server } from 'socket.io';\n"
                "const io = new Server(3000, { cors: { origin: '*' } });\n"
            },
            "allows every origin",
        ),
        (
            {
                "app.py": "from flask import Flask\nfrom flask_socketio import SocketIO\n"
                "app = Flask(__name__)\nsio = SocketIO(app, cors_allowed_origins='*')\n"
            },
            "allows every origin",
        ),
    ),
    clean=(
        {
            "server.js": "const { WebSocketServer } = require('ws');\n"
            "const wss = new WebSocketServer({\n  port: 8080,\n"
            "  verifyClient: (info) => ALLOWED.has(info.origin),\n});\n"
        },
        {
            "app.py": "from fastapi import FastAPI, WebSocket\napp = FastAPI()\n\n"
            "@app.websocket('/ws')\nasync def ws(sock: WebSocket):\n"
            "    if sock.headers.get('origin') not in ALLOWED:\n        await sock.close()\n        return\n"
            "    await sock.accept()\n"
        },
        {
            "serve.py": "import websockets\n\n"
            "async def main(h):\n    return await websockets.serve(h, 'localhost', 8765, origins=['https://app.example.test'])\n"
        },
        {"server.js": "import { Server } from 'socket.io';\nconst io = new Server(3000);\n"},
        {
            "server.ts": "import { Server } from 'socket.io';\n"
            "const io = new Server(3000, { cors: { origin: ['https://app.example.test'] } });\n"
        },
        {
            "routing.py": "from channels.routing import ProtocolTypeRouter\n"
            "from channels.security.websocket import AllowedHostsOriginValidator\n"
            "application = ProtocolTypeRouter({'websocket': AllowedHostsOriginValidator(inner)})\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "server.js": "const { WebSocketServer } = require('ws');\n"
                "// verifyClient: (info) => ALLOWED.has(info.origin)\n"
                "const note = 'check the Origin header';\n"
                "const wss = new WebSocketServer({ port: 8080 });\n"
            },
            "finding",
        ),
        (
            {
                "server.ts": "import { Server } from 'socket.io';\n// cors: { origin: '*' }\nconst io = new Server(3000);\n"
            },
            "evidence",
        ),
    ),
)

CASES = {
    "asvsbwebsocket.wss-only": WSS,
    "asvsbwebsocket.origin-checked": ORIGIN,
}
