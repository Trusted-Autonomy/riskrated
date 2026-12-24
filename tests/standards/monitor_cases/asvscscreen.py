"""Cases for the `asvscscreen.*` rules."""

from __future__ import annotations

from . import Case

GO = {"main.go": "package main\n\nfunc main() {}\n"}
GATE_PY = (
    "import bcrypt\n\n\ndef hash_password(password):\n"
    "    return bcrypt.hashpw(password, bcrypt.gensalt())\n"
)
GATE_JS = "const bcrypt = require('bcrypt');\nexports.hashPassword = (p) => bcrypt.hash(p, 12);\n"

COMMON = Case(
    violating=(
        ({"app/auth.py": GATE_PY}, "no common-password list"),
        ({"src/auth.js": GATE_JS}, "no common-password list"),
        (
            {
                "app/auth.py": GATE_PY
                + "\n\ndef register(request):\n    if len(request.form['password']) < 8:\n"
                "        raise ValueError\n"
            },
            "no common-password list",
        ),
    ),
    clean=(
        {"app/auth.py": GATE_PY + "from zxcvbn import zxcvbn\n"},
        {
            "site/settings.py": (
                "AUTH_PASSWORD_VALIDATORS = [\n"
                "    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},\n"
                "]\n"
                "def check_password_hash(p):\n    return p\n"
            )
        },
        {"src/auth.js": GATE_JS + "const bannedPasswords = new Set(['password']);\n"},
        {"src/auth.js": GATE_JS + "const list = require('./common-passwords.txt');\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/auth.py": GATE_PY + "# TODO zxcvbn and common passwords check\n"
                "S = 'check the common passwords list'\n"
            },
            "finding",
        ),
        (
            {
                "src/auth.js": GATE_JS
                + "// bannedPasswords check goes here\nconst s = 'no commonly used passwords';\n"
            },
            "finding",
        ),
    ),
)

BREACHED = Case(
    violating=(
        ({"app/auth.py": GATE_PY}, "no breached-password lookup"),
        ({"src/auth.js": GATE_JS}, "no breached-password lookup"),
        (
            {
                "app/auth.py": GATE_PY
                + "from zxcvbn import zxcvbn\n"  # a strength library is not a breach lookup
            },
            "no breached-password lookup",
        ),
    ),
    clean=(
        {
            "app/auth.py": GATE_PY
            + "import requests\n"
            + "URL = 'https://api.pwnedpasswords.com/range/'\n"
        },
        {"src/auth.js": GATE_JS + "async function isBreachedPassword(p) { return false; }\n"},
        {
            "app/auth.py": GATE_PY
            + "from pwned_passwords_django.validators import PwnedPasswordsValidator\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/auth.py": GATE_PY
                + "# use pwned passwords later\nS = 'check haveibeenpwned for breaches'\n"
            },
            "finding",
        ),
        (
            {"src/auth.js": GATE_JS + "// hibp lookup\nconst s = 'breached password check';\n"},
            "finding",
        ),
    ),
)

THROTTLING = Case(
    violating=(
        (
            {
                "app/views.py": (
                    "@app.post('/login')\n"
                    "def login(request):\n"
                    "    return check(request.form['username'])\n"
                )
            },
            "handles logins but no rate limiter",
        ),
        (
            {
                "src/routes.js": (
                    "app.post('/login', async (req, res) => {\n"
                    "  res.json(await authenticate(req.body));\n"
                    "});\n"
                )
            },
            "handles logins but no rate limiter",
        ),
        (
            {
                "src/auth.ts": (
                    "export async function signIn(req: Request, res: Response) {\n"
                    "  return res.json({});\n}\n"
                )
            },
            "signIn handles logins",
        ),
    ),
    clean=(
        {
            "app/views.py": (
                "from slowapi import Limiter\n"
                "limiter = Limiter(key_func=lambda r: r.client.host)\n"
                "@app.post('/login')\n"
                "def login(request):\n    return 1\n"
            )
        },
        {
            "src/routes.js": (
                "const rateLimit = require('express-rate-limit');\n"
                "app.post('/login', async (req, res) => { res.json({}); });\n"
            )
        },
        {
            "app/views.py": (
                "MAX_FAILED_ATTEMPTS = 5\ndef login(request):\n    return request.user\n"
            )
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/views.py": (
                    "# add rate_limit here\n"
                    "NOTE = 'rate limiting and lockout are missing'\n"
                    "@app.post('/login')\n"
                    "def login(request):\n    return 1\n"
                )
            },
            "finding",
        ),
        (
            {
                "src/routes.js": (
                    "// const limiter = rateLimit()\n"
                    "const n = 'throttle logins';\n"
                    "app.post('/login', (req, res) => { res.json({}); });\n"
                )
            },
            "finding",
        ),
    ),
)

CASES = {
    "asvscscreen.common-passwords": COMMON,
    "asvscscreen.breached-passwords": BREACHED,
    "asvscscreen.login-throttling": THROTTLING,
}
