"""Cases for the `asvsfclient.*` rules (ASVS V14.2.1, V14.3.1, V14.3.2, V14.3.3)."""

# ruff: noqa: E501  (fixtures keep each source file on one readable line)

from __future__ import annotations

from . import Case

GO = {"main.go": 'package main\n\nvar u = "/a?token=x"\n'}
FLASK = "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.get('/a')\ndef a():\n    return 'ok'\n"
EXPRESS = "import express from 'express';\nconst app = express();\napp.get('/a', (q, r) => r.send('ok'));\n"

URL = Case(
    violating=(
        ({"app/c.py": 'def link(t):\n    return "https://x.example/api?token=" + t\n'}, "token"),
        (
            {
                "app/c.py": "import requests\n\n\ndef login(u, p):\n    return requests.get(u, params={'password': p})\n"
            },
            "password",
        ),
        (
            {
                "app/c.py": "from urllib.parse import urlencode\n\nq = urlencode({'api_key': key, 'page': 1})\n"
            },
            "api_key",
        ),
        ({"app/c.py": "def f(t):\n    return f'/reset?user=1&session={t}'\n"}, "session"),
        (
            {"lib/c.js": "export const get = (t) => fetch('/a?access_token=' + t);\n"},
            "access_token",
        ),
        (
            {
                "lib/c.ts": "export const u = (url: URL, t: string) => url.searchParams.set('token', t);\n"
            },
            "token",
        ),
        (
            {"lib/c.js": "export const q = (p) => new URLSearchParams({ password: p });\n"},
            "URLSearchParams",
        ),
    ),
    clean=(
        {"app/c.py": 'def link(q):\n    return "https://x.example/search?q=" + q + "&page=2"\n'},
        {
            "app/c.py": "import requests\n\n\ndef login(u, p):\n    return requests.post(u, json={'password': p}, params={'page': 1})\n"
        },
        {
            "lib/c.js": "export const get = (t) => fetch('/a', { headers: { Authorization: 'Bearer ' + t } });\n"
        },
        {"lib/c.ts": "export const u = (url: URL) => url.searchParams.set('page', '1');\n"},
        {"app/c.py": 'LABEL = "token"\nFORM = {"password": "x"}\n'},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/c.py": '"""Never build /a?token=... links."""\n# url = "/a?password=" + p\nX = 1\n'
            },
            "evidence",
        ),
        (
            {
                "lib/c.js": "// fetch('/a?token=' + t)\n/* new URLSearchParams({ password: p }) */\nexport const x = 1;\n"
            },
            "evidence",
        ),
    ),
)

STORAGE = Case(
    violating=(
        (
            {"web/a.js": "export const save = (pw) => localStorage.setItem('password', pw);\n"},
            "password",
        ),
        (
            {
                "web/a.ts": "export const save = (ssn: string) => sessionStorage.setItem('user', ssn);\n"
            },
            "ssn",
        ),
        (
            {
                "web/a.js": "export const save = (r) => window.localStorage.setItem('k', r.secret);\n"
            },
            "secret",
        ),
        ({"web/a.js": "export const save = (k) => { localStorage.apiKey = k; };\n"}, "api key"),
        (
            {
                "web/a.ts": "export const save = (c: string) => { localStorage['card_number'] = c; };\n"
            },
            "card number",
        ),
    ),
    clean=(
        {"web/a.js": "export const save = () => localStorage.setItem('theme', 'dark');\n"},
        {
            "web/a.ts": "export const keep = (token: string) => localStorage.setItem('session_token', token);\n"
        },
        {"web/a.js": "export const save = (n) => sessionStorage.setItem('page', String(n));\n"},
        {
            "web/a.ts": "const cache = new Map<string, string>();\nexport const put = (password: string) => cache.set('t', password);\n"
        },
    ),
    unsupported={"app/a.py": "localStorage = {}\n", "main.go": "package main\n"},
    masked=(
        (
            {
                "web/a.js": "// localStorage.setItem('password', pw)\n/* sessionStorage.setItem('secret', t) */\nexport const n = 'password';\n"
            },
            "evidence",
        ),
        (
            {
                "web/a.ts": "// localStorage.apiKey = k\nexport const note = \"never call localStorage.setItem('ssn', j)\";\n"
            },
            "evidence",
        ),
    ),
)

LOGOUT = Case(
    violating=(
        (
            {
                "web/a.js": "export function logout() {\n  fetch('/logout', { method: 'POST' });\n  location.href = '/';\n}\n"
            },
            "logout handler",
        ),
        (
            {
                "app/v.py": "def logout(request):\n    request.session.clear()\n    return redirect('/')\n"
            },
            "logout handler",
        ),
        (
            {"web/a.ts": "export const signOut = async () => {\n  await api.post('/out');\n};\n"},
            "logout handler",
        ),
        (
            {
                "web/a.js": "class Auth {\n  logout() {\n    this.user = null;\n  }\n}\nexport default Auth;\n"
            },
            "logout handler",
        ),
    ),
    clean=(
        {"web/a.js": "export function logout() {\n  localStorage.clear();\n}\n"},
        {
            "app/v.py": "def logout(request):\n    resp = redirect('/')\n    resp['Clear-Site-Data'] = '\"storage\"'\n    return resp\n"
        },
        {"web/a.ts": "export const signOut = () => {\n  sessionStorage.removeItem('t');\n};\n"},
        {
            "web/a.js": "export function logoutUser() { return 1; }\n",
            "web/b.js": "export const wipe = () => caches.delete('app');\n",
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "web/a.js": "export function logout() {\n  // localStorage.clear();\n  location.href = '/';\n}\n"
            },
            "finding",
        ),
        (
            {
                "app/v.py": "def logout(request):\n    # resp['Clear-Site-Data'] = 'storage'\n    return redirect('/')\n"
            },
            "finding",
        ),
    ),
)

NOSTORE = Case(
    violating=(
        ({"app/w.py": FLASK}, "no-store"),
        ({"web/s.js": EXPRESS}, "no-store"),
        (
            {
                "app/w.py": "from django.http import HttpResponse\n\n\ndef home(request):\n    return HttpResponse('ok')\n"
            },
            "no-store",
        ),
        (
            {
                "web/s.ts": "import fastify from 'fastify';\nconst app = fastify();\napp.get('/', async () => ({ ok: 1 }));\n"
            },
            "no-store",
        ),
    ),
    clean=(
        {
            "app/w.py": FLASK
            + "\n\n@app.after_request\ndef h(r):\n    r.headers['Cache-Control'] = 'no-store'\n    return r\n"
        },
        {
            "app/w.py": (
                "from django.http import HttpResponse\nfrom django.views.decorators.cache import never_cache\n\n\n"
                "@never_cache\ndef home(request):\n    return HttpResponse('ok')\n"
            )
        },
        {
            "web/s.js": EXPRESS
            + "app.use((q, r, n) => { r.set('Cache-Control', 'no-store'); n(); });\n"
        },
        {
            "web/s.ts": "import express from 'express';\nimport nocache from 'nocache';\nconst app = express();\napp.use(nocache());\n"
        },
    ),
    unsupported=GO,
    masked=(
        ({"app/w.py": FLASK + "# r.headers['Cache-Control'] = 'no-store'\n"}, "finding"),
        (
            {"web/s.js": EXPRESS + "// res.set('Cache-Control', 'no-store')\n/* nocache() */\n"},
            "finding",
        ),
    ),
)

CASES = {
    "asvsfclient.no-secrets-in-url-query": URL,
    "asvsfclient.no-sensitive-values-in-browser-storage": STORAGE,
    "asvsfclient.logout-clears-client-data": LOGOUT,
    "asvsfclient.sensitive-responses-no-store": NOSTORE,
}
