"""Cases for `asvsaabuse.rate-limit-present`."""

from __future__ import annotations

from . import Case

GO = {"main.go": "package main\n\nfunc main() {}\n"}

LIMIT = Case(
    violating=(
        (
            {"app/main.py": "from flask import Flask\n\napp = Flask(__name__)\n"},
            "no rate-limiting",
        ),
        (
            {
                "app/main.py": (
                    "from fastapi import FastAPI\n"
                    "\n"
                    "app = FastAPI()\n"
                    "\n"
                    "\n"
                    "@app.post('/login')\n"
                    "def login():\n"
                    "    return {}\n"
                )
            },
            "fastapi",
        ),
        (
            {
                "src/server.js": (
                    "const express = require('express');\n"
                    "const app = express();\n"
                    "app.post('/login', (req, res) => res.end());\n"
                )
            },
            "express",
        ),
        (
            {"src/server.ts": "import Koa from 'koa';\nexport const app = new Koa();\n"},
            "koa",
        ),
    ),
    clean=(
        {
            "app/main.py": (
                "from flask import Flask\n"
                "from flask_limiter import Limiter\n"
                "\n"
                "app = Flask(__name__)\n"
            )
        },
        {
            "app/main.py": (
                "from fastapi import FastAPI\nfrom slowapi import Limiter\n\napp = FastAPI()\n"
            )
        },
        {
            "app/settings.py": (
                "from django.conf import settings\n"
                "\n"
                "REST_FRAMEWORK = {'DEFAULT_THROTTLE_CLASSES': ['x.Anon']}\n"
            )
        },
        {
            "src/server.js": (
                "const express = require('express');\n"
                "const rateLimit = require('express-rate-limit');\n"
                "const app = express();\n"
                "app.use(rateLimit({ max: 5 }));\n"
            )
        },
        {
            "app/main.py": "from flask import Flask\nfrom flask_limiter import Limiter\n",
            "tests/test_main.py": "def t():\n    pass\n",
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/server.js": (
                    "const express = require('express');\n"
                    "// add express-rate-limit someday: rateLimit()\n"
                    'const note = "rateLimit(express-rate-limit)";\n'
                    "const app = express();\n"
                )
            },
            "finding",
        ),
        (
            {
                "app/main.py": (
                    "from flask import Flask\n"
                    "\n"
                    "# TODO: add flask_limiter, a Limiter and throttling\n"
                    "app = Flask(__name__)\n"
                )
            },
            "finding",
        ),
    ),
)

CASES = {"asvsaabuse.rate-limit-present": LIMIT}
