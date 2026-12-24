"""Cases for `asvsbcookies.cookie-attributes` (run with Secure, HttpOnly, SameSite, either prefix)."""
# ruff: noqa: E501  (one-line fixtures are the readable form of these cases)

from __future__ import annotations

from . import Case

GOOD_PY = (
    "from flask import make_response\n\n\n"
    "def login():\n"
    "    resp = make_response('ok')\n"
    "    resp.set_cookie('__Host-sid', 'v', secure=True, httponly=True, samesite='Lax')\n"
    "    return resp\n"
)
GOOD_JS = (
    "export function login(res, id) {\n"
    "  res.cookie('__Secure-sid', id, { secure: true, httpOnly: true, sameSite: 'strict' });\n"
    "}\n"
)

CASE = Case(
    violating=(
        (
            {
                "app.py": (
                    "def login(resp):\n"
                    "    resp.set_cookie('__Host-sid', 'v', httponly=True, samesite='Lax')\n"
                )
            },
            "no Secure attribute",
        ),
        (
            {
                "web/server.js": (
                    "function login(res, id) {\n"
                    "  res.cookie('sessionId', id, { secure: true, httpOnly: true, sameSite: 'lax' });\n"
                    "}\n"
                )
            },
            "does not start with __Host- or __Secure-",
        ),
        (
            {
                "web/server.ts": (
                    "export function pref(res: any) {\n"
                    "  res.cookie('__Host-session', 'x', { secure: true, httpOnly: false, "
                    "sameSite: 'lax' });\n"
                    "}\n"
                )
            },
            "no HttpOnly attribute",
        ),
        (
            {
                "settings.py": (
                    "INSTALLED_APPS = ['django.contrib.sessions']\n"
                    "SESSION_COOKIE_SECURE = False\n"
                    "SESSION_COOKIE_NAME = '__Host-sid'\n"
                )
            },
            "SESSION_COOKIE_SECURE is not true",
        ),
        (
            {
                "main.py": (
                    "from starlette.middleware.sessions import SessionMiddleware\n"
                    "app.add_middleware(SessionMiddleware, secret_key='k')\n"
                )
            },
            "no Secure attribute",
        ),
        (
            {
                "server.js": (
                    "import session from 'express-session';\n"
                    "app.use(session({ secret: 's', name: '__Host-sid', cookie: { httpOnly: true } }));\n"
                )
            },
            "no Secure attribute",
        ),
        (
            {"ui.js": "document.cookie = 'prefs=dark; path=/; SameSite=Lax';\n"},
            "no Secure attribute",
        ),
        (
            {"app.py": "def f(r):\n    r.set_cookie('x', '1', secure=True, httponly=True)\n"},
            "no SameSite attribute",
        ),
    ),
    clean=(
        {"app.py": GOOD_PY},
        {"web/server.js": GOOD_JS},
        {
            "settings.py": (
                "INSTALLED_APPS = ['django.contrib.sessions']\n"
                "SESSION_COOKIE_SECURE = True\n"
                "SESSION_COOKIE_NAME = '__Host-sid'\n"
            )
        },
        {
            # options built elsewhere cannot be read, so they are not judged
            "app.py": "def f(r, opts):\n    r.set_cookie('__Host-a', 'v', **opts)\n",
            "web.js": "export const f = (res, o) => res.cookie('__Host-a', 'v', o);\n",
        },
        {
            # a script-readable cookie may lack HttpOnly: only session-like names need it
            "app.py": (
                "def f(r):\n    r.set_cookie('__Host-theme', 'dark', secure=True, httponly=False, "
                "samesite='Lax')\n"
            )
        },
        {
            "app.py": GOOD_PY,
            "tests/test_cookie.py": "def test(r):\n    r.set_cookie('sid', 'v')\n",  # tests are not source
        },
    ),
    unsupported={
        "main.go": (
            'package main\n\nfunc h(w http.ResponseWriter) {\n    http.SetCookie(w, &http.Cookie{Name: "sid"})\n}\n'
        )
    },
    masked=(
        (
            {
                "app.py": (
                    '"""Docs: resp.set_cookie("sid", "v") without Secure."""\n'
                    "# resp.set_cookie('sid', 'v')\n"
                    "NOTE = \"res.cookie('sid', v)\"\n"
                    "def ok():\n    return NOTE\n"
                )
            },
            "evidence",
        ),
        (
            {
                "web.js": (
                    "// res.cookie('sid', id);\n"
                    "/* document.cookie = 'a=b'; */\n"
                    "const help = \"res.cookie('sid', id)\";\n"
                    "export default help;\n"
                )
            },
            "evidence",
        ),
    ),
    args={"require": ["secure", "httponly", "samesite", "prefix-any"]},
)

CASES = {"asvsbcookies.cookie-attributes": CASE}
