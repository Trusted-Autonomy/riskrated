"""Cases for `asvsbheaders.response-header` (run for nosniff) and `asvsbheaders.cors-origin-policy`."""
# ruff: noqa: E501  (one-line fixtures are the readable form of these cases)

from __future__ import annotations

from . import Case

FLASK = "from flask import Flask\n\napp = Flask(__name__)\n\n"
EXPRESS = "import express from 'express';\nconst app = express();\n"

HEADER = Case(
    violating=(
        ({"app.py": FLASK + "@app.route('/')\ndef index():\n    return 'hi'\n"}, "no Python or"),
        (
            {
                "app.py": FLASK
                + "@app.after_request\n"
                + "def add(resp):\n"
                + "    resp.headers['X-Content-Type-Options'] = 'sniff'\n"
                + "    return resp\n"
            },
            "the header is set, but not as",
        ),
        (
            {
                "server.js": EXPRESS
                + "app.use((req, res, next) => {\n"
                + "  res.setHeader('Referrer-Policy', 'no-referrer');\n"
                + "  next();\n"
                + "});\n"
            },
            "no Python or",
        ),
        (
            {
                "server.ts": EXPRESS
                + "import helmet from 'helmet';\n"
                + "app.use(helmet({ xContentTypeOptions: false }));\n"
            },
            "the header is set, but not as",
        ),
        (
            {
                "settings.py": (
                    "MIDDLEWARE = ['django.middleware.security.SecurityMiddleware']\n"
                    "SECURE_CONTENT_TYPE_NOSNIFF = False\n"
                    "from django.http import HttpResponse\n"
                )
            },
            "the header is set, but not as",
        ),
    ),
    clean=(
        {
            "app.py": FLASK
            + "@app.after_request\n"
            + "def add(resp):\n"
            + "    resp.headers['X-Content-Type-Options'] = 'nosniff'\n"
            + "    return resp\n"
        },
        {
            "server.js": EXPRESS
            + "app.use((q, res, n) => { res.set('x-content-type-options', 'nosniff'); n(); });\n"
        },
        {"server.js": EXPRESS + "import helmet from 'helmet';\napp.use(helmet());\n"},
        {
            "settings.py": (
                "MIDDLEWARE = ['django.middleware.security.SecurityMiddleware']\n"
                "from django.http import HttpResponse\n"
            )
        },
        {  # a value built at run time is accepted as set
            "app.py": FLASK
            + "def add(resp, v):\n    resp.headers['X-Content-Type-Options'] = v\n    return resp\n"
        },
    ),
    unsupported={
        "main.go": 'package main\n\nfunc main() { w.Header().Set("X-Content-Type-Options", "nosniff") }\n'
    },
    masked=(
        (
            {
                "app.py": FLASK
                + "# resp.headers['X-Content-Type-Options'] = 'nosniff'\n"
                + 'NOTE = "X-Content-Type-Options: nosniff"\n'
            },
            "finding",
        ),
        (
            {
                "server.js": EXPRESS
                + "// res.setHeader('X-Content-Type-Options', 'nosniff');\n"
                + "const note = \"res.setHeader('X-Content-Type-Options', 'nosniff')\";\n"
            },
            "finding",
        ),
    ),
    args={"header": "nosniff"},
)

CORS = Case(
    violating=(
        (
            {
                "app.py": FLASK
                + "def f(resp):\n    resp.headers['Access-Control-Allow-Origin'] = '*'\n"
            },
            "wildcard",
        ),
        (
            {
                "app.py": FLASK
                + "from flask import request\n"
                + "def f(resp):\n"
                + "    resp.headers['Access-Control-Allow-Origin'] = request.headers['Origin']\n"
            },
            "copied into Access-Control-Allow-Origin",
        ),
        (
            {
                "server.js": EXPRESS
                + "app.use((q, res, n) => { res.setHeader('Access-Control-Allow-Origin', '*'); n(); });\n"
            },
            "wildcard",
        ),
        (
            {"server.js": EXPRESS + "import cors from 'cors';\napp.use(cors({ origin: true }));\n"},
            "reflects every request origin",
        ),
        (
            {
                "main.py": (
                    "from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\n"
                    "app = FastAPI()\n"
                    "app.add_middleware(CORSMiddleware, allow_origins=['*'])\n"
                )
            },
            "allows every origin",
        ),
        (
            {"server.ts": EXPRESS + "import cors from 'cors';\napp.use(cors());\n"},
            "no options",
        ),
    ),
    clean=(
        {
            "app.py": FLASK
            + "ALLOWED = {'https://app.example.test'}\n"
            + "from flask import request\n"
            + "def f(resp):\n"
            + "    origin = request.headers.get('Origin')\n"
            + "    if origin in ALLOWED:\n"
            + "        resp.headers['Access-Control-Allow-Origin'] = origin\n"
        },
        {
            "app.py": FLASK
            + "def f(resp):\n    resp.headers['Access-Control-Allow-Origin'] = 'https://app.example.test'\n"
        },
        {
            "server.js": EXPRESS
            + "import cors from 'cors';\n"
            + "app.use(cors({ origin: ['https://app.example.test'] }));\n"
        },
        {
            "server.js": EXPRESS
            + "const allowed = ['https://a.example.test'];\n"
            + "app.use((req, res, next) => {\n"
            + "  const origin = req.headers.origin;\n"
            + "  if (allowed.includes(origin)) res.setHeader('Access-Control-Allow-Origin', origin);\n"
            + "  next();\n"
            + "});\n"
        },
    ),
    unsupported={
        "main.go": 'package main\n\nfunc h() { w.Header().Set("Access-Control-Allow-Origin", "*") }\n'
    },
    masked=(
        (
            {
                "app.py": FLASK
                + "# resp.headers['Access-Control-Allow-Origin'] = '*'\n"
                + 'NOTE = "Access-Control-Allow-Origin: *"\n'
            },
            "evidence",
        ),
        (
            {
                "server.js": EXPRESS
                + "// res.setHeader('Access-Control-Allow-Origin', '*');\n"
                + "/* app.use(cors({ origin: true })); */\n"
            },
            "evidence",
        ),
    ),
)

CASES = {
    "asvsbheaders.response-header": HEADER,
    "asvsbheaders.cors-origin-policy": CORS,
}
