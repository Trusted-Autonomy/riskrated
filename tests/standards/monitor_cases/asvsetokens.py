"""Cases for the `asvsetokens.*` rules (token storage, JWT audience, nonce, user lookup)."""

# ruff: noqa: E501  (fixture text is one line per file on purpose)

from __future__ import annotations

from . import Case

GO_ONLY = {"cmd/main.go": "package main\n\nvar t = jwt.Parse(bearer, keyfunc)\n"}
PY_ONLY = {"app/store.py": 'STORE = {"access_token": "x"}\n'}

CASES: dict[str, Case] = {
    "asvsetokens.no-tokens-in-browser-storage": Case(
        violating=(
            (
                {"src/auth.js": 'localStorage.setItem("access_token", token);\n'},
                "access_token",
            ),
            (
                {"src/auth.ts": "sessionStorage.setItem('refreshToken', refresh);\n"},
                "refreshToken",
            ),
            (
                {"src/auth.js": 'window.localStorage["id_token"] = idToken;\n'},
                "id_token",
            ),
            (
                {"src/auth.js": 'document.cookie = "access_token=" + token + "; path=/";\n'},
                "cookie",
            ),
            ({"src/auth.js": "localStorage.jwt = token;\n"}, "jwt"),
        ),
        clean=(
            {"src/prefs.js": 'localStorage.setItem("theme", "dark");\n'},
            {"src/form.ts": "sessionStorage.setItem('csrfToken', csrf);\n"},
            {"src/api.js": "const r = await fetch('/api/me', { credentials: 'include' });\n"},
            {"src/ui.js": 'document.cookie = "locale=en; path=/";\n'},
        ),
        unsupported=PY_ONLY,
        masked=(
            (
                {
                    "src/auth.js": (
                        '// localStorage.setItem("access_token", token);\n'
                        "const note = \"localStorage.setItem('access_token', t)\";\n"
                        "const ok = 1;\n"
                    )
                },
                "evidence",
            ),
        ),
    ),
    "asvsetokens.jwt-verification-names-audience": Case(
        violating=(
            (
                {
                    "app/auth.py": (
                        "import jwt\n"
                        "def check(header):\n"
                        '    token = header.removeprefix("Bearer ")\n'
                        '    return jwt.decode(token, KEY, algorithms=["RS256"])\n'
                    )
                },
                "without naming the audience",
            ),
            (
                {
                    "app/auth.py": (
                        "import jwt\n"
                        "def check(header):\n"
                        '    token = header.removeprefix("Bearer ")\n'
                        '    return jwt.decode(token, KEY, algorithms=["RS256"], audience="a",'
                        ' options={"verify_aud": False})\n'
                    )
                },
                "switched off",
            ),
            (
                {
                    "src/auth.js": (
                        "const jwt = require('jsonwebtoken');\n"
                        "const header = req.headers.authorization;\n"
                        "const claims = jwt.verify(token, key, { algorithms: ['RS256'] });\n"
                    )
                },
                "without naming the audience",
            ),
            (
                {
                    "src/auth.ts": (
                        "// the bearer token\n"
                        "const bearer = req.headers.authorization;\n"
                        "const r = await jwtVerify(token, JWKS);\n"
                    )
                },
                "without naming the audience",
            ),
        ),
        clean=(
            {
                "app/auth.py": (
                    "import jwt\n"
                    'bearer = "Bearer"\n'
                    'claims = jwt.decode(token, KEY, algorithms=["RS256"], audience="api://orders")\n'
                )
            },
            {
                "src/auth.js": (
                    "const jwt = require('jsonwebtoken');\n"
                    "const header = req.headers.authorization;\n"
                    "jwt.verify(token, key, { algorithms: ['RS256'], audience: 'orders' });\n"
                )
            },
            {
                "app/auth.py": (
                    "import jwt\n"
                    'bearer = "Bearer"\n'
                    'unverified = jwt.decode(token, options={"verify_signature": False})\n'
                    "claims = jwt.decode(token, KEY, **OPTIONS)\n"
                )
            },
            {
                "src/auth.ts": (
                    "const bearer = req.headers.authorization;\n"
                    "const opts = { audience: 'orders' };\n"
                    "jwt.verify(token, key, opts);\n"
                )
            },
        ),
        unsupported=GO_ONLY,
        masked=(
            (
                {
                    "app/auth.py": (
                        "import jwt\n"
                        'bearer = "Bearer"\n'
                        "# claims = jwt.decode(token, KEY)\n"
                        'claims = jwt.decode(token, KEY, algorithms=["RS256"], audience="orders")\n'
                    ),
                    "src/auth.js": (
                        "// jwt.verify(token, key)\n"
                        "const header = req.headers.authorization;\n"
                        "const note = 'jwt.verify(token, key)';\n"
                        "jwt.verify(token, key, { audience: 'orders' });\n"
                    ),
                },
                "evidence",
            ),
        ),
        args={"context": "access-token"},
    ),
    "asvsetokens.id-token-nonce-referenced": Case(
        violating=(
            (
                {
                    "app/oidc.py": (
                        "import jwt\n"
                        "def verify_id_token(t):\n"
                        '    return jwt.decode(t, KEY, algorithms=["RS256"], audience=CLIENT_ID)\n'
                    )
                },
                "mentions a nonce",
            ),
            (
                {
                    "src/oidc.js": (
                        "const claims = await jwtVerify(idToken, jwks, { audience: clientId });\n"
                    )
                },
                "mentions a nonce",
            ),
            (
                {
                    "src/oidc.ts": (
                        "const scope = 'openid profile';\n"
                        "const c = await jwtVerify(raw, jwks, { audience: clientId });\n"
                    )
                },
                "mentions a nonce",
            ),
        ),
        clean=(
            {
                "app/oidc.py": (
                    "import jwt\n"
                    "def verify_id_token(t, expected):\n"
                    '    claims = jwt.decode(t, KEY, algorithms=["RS256"], audience=CLIENT_ID)\n'
                    '    return claims["nonce"] == expected\n'
                )
            },
            {
                "src/oidc.js": (
                    "const claims = await jwtVerify(idToken, jwks, { audience: clientId });\n"
                    "if (claims.payload.nonce !== nonce) throw new Error('bad');\n"
                )
            },
            {
                "app/oidc.py": (
                    "import jwt\n"
                    "def verify_id_token(t):\n"
                    '    return jwt.decode(t, KEY, algorithms=["RS256"], audience=CLIENT_ID)\n'
                ),
                "app/session.py": 'def start(session):\n    session["nonce"] = new_nonce()\n',
            },
        ),
        unsupported=GO_ONLY,
        masked=(
            (
                {
                    "app/oidc.py": (
                        "import jwt\n"
                        "def verify_id_token(t):\n"
                        '    return jwt.decode(t, KEY, algorithms=["RS256"], audience=CLIENT_ID)\n'
                        "# TODO check the nonce\n"
                    ),
                    "src/notes.js": "// nonce handling is in the other service\nconst x = 1;\n",
                },
                "finding",
            ),
        ),
    ),
    "asvsetokens.user-lookup-not-by-mutable-claim": Case(
        violating=(
            (
                {"app/users.py": 'user = User.objects.get(email=claims["email"])\n'},
                "email claim",
            ),
            (
                {
                    "app/users.py": (
                        'email = claims.get("email")\nuser = db.users.find_one({"email": email})\n'
                    )
                },
                "email claim",
            ),
            (
                {
                    "src/users.js": (
                        "const user = await prisma.user.findUnique({ where: { email: claims.email } });\n"
                    )
                },
                "email claim",
            ),
            (
                {
                    "src/users.ts": (
                        "const user = await db.users.findOne({ username: idToken.preferred_username });\n"
                    )
                },
                "preferred_username claim",
            ),
        ),
        clean=(
            {"app/users.py": 'user = User.objects.get(sub=claims["sub"], iss=claims["iss"])\n'},
            {
                "app/users.py": (
                    'user, _ = User.objects.get_or_create(sub=claims["sub"], '
                    'defaults={"email": claims["email"]})\n'
                )
            },
            {
                "src/users.js": (
                    "const user = await prisma.user.findUnique({ where: { sub: claims.sub } });\n"
                )
            },
            {
                "src/users.ts": (
                    "const claims = decode(idToken);\n"
                    "await prisma.user.create({ data: { email: claims.email, sub: claims.sub } });\n"
                )
            },
        ),
        unsupported=GO_ONLY,
        masked=(
            (
                {
                    "app/users.py": (
                        '# user = User.objects.get(email=claims["email"])\n'
                        "NOTE = \"User.objects.get(email=claims['email'])\"\n"
                        'user = User.objects.get(sub=claims["sub"])\n'
                    ),
                    "src/users.js": (
                        "// prisma.user.findUnique({ where: { email: claims.email } })\n"
                        "const u = await prisma.user.findUnique({ where: { sub: claims.sub } });\n"
                    ),
                },
                "evidence",
            ),
        ),
    ),
}
