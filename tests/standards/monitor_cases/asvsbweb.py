"""Cases for the `asvsbweb.*` rules."""
# ruff: noqa: E501  (one-line fixtures are the readable form of these cases)

from __future__ import annotations

from . import Case

FLASK = "from flask import Flask, request, redirect, url_for\n\napp = Flask(__name__)\n\n"
EXPRESS = "import express from 'express';\nconst app = express();\n"
GO = {"main.go": "package main\n\nfunc main() {}\n"}

HTML_SINKS = Case(
    violating=(
        ({"ui.js": "function show(el, msg) {\n  el.innerHTML = msg;\n}\n"}, "innerHTML is given"),
        (
            {"ui.js": "function add(el, h) { el.insertAdjacentHTML('beforeend', h); }\n"},
            "insertAdjacentHTML",
        ),
        ({"ui.js": "function w(x) { document.write('<p>' + x + '</p>'); }\n"}, "document.write"),
        (
            {
                "View.tsx": "export const V = (p: {b: string}) => <div dangerouslySetInnerHTML={{ __html: p.b }} />;\n"
            },
            "dangerouslySetInnerHTML",
        ),
        (
            {"ui.js": "const $ = require('jquery');\nfunction f(d) { $('#out').html(d.body); }\n"},
            "jQuery .html()",
        ),
        ({"ui.ts": "const n = document.body;\nn.outerHTML = `<b>${name}</b>`;\n"}, "outerHTML"),
    ),
    clean=(
        {"ui.js": "function a(el) { el.innerHTML = '<b>fixed</b>'; }\n"},
        {"ui.js": "function a(el, m) { el.textContent = m; el.innerHTML = ''; }\n"},
        {
            "ui.js": "import DOMPurify from 'dompurify';\nfunction a(el, m) { el.innerHTML = DOMPurify.sanitize(m); }\n"
        },
        {
            "View.tsx": "import DOMPurify from 'dompurify';\n"
            "export const V = (p: {b: string}) => <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(p.b) }} />;\n"
        },
        {
            "ui.js": "function a(el) { document.write('<p>static</p>'); el.insertAdjacentHTML('beforeend', '<i></i>'); }\n"
        },
        {
            "ui.js": "function a(el, rows) { el.innerHTML = rows.map(r => `<li>${esc(r.name)}</li>`).join(''); }\n"
        },
        {"ui.js": "const html = el.html();\nel.innerHTML === other;\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "ui.js": '// el.innerHTML = msg;\nconst s = "el.innerHTML = msg";\n/* document.write(x) */\n'
            },
            "evidence",
        ),
    ),
)

OPEN_REDIRECT = Case(
    violating=(
        (
            {
                "app.py": FLASK
                + "@app.route('/go')\ndef go():\n    return redirect(request.args.get('next'))\n"
            },
            "no host check",
        ),
        (
            {
                "app.py": FLASK
                + "@app.route('/login', methods=['POST'])\n"
                + "def login():\n"
                + "    target = request.form['return_to']\n"
                + "    return redirect(target)\n"
            },
            "no host check",
        ),
        (
            {
                "views.py": "from django.http import HttpResponseRedirect\n\n"
                "def go(request):\n    return HttpResponseRedirect(request.GET['url'])\n"
            },
            "no host check",
        ),
        (
            {
                "main.py": "from fastapi import FastAPI\nfrom fastapi.responses import RedirectResponse\n"
                "app = FastAPI()\n\n@app.get('/out')\nasync def out(next: str):\n    return RedirectResponse(next)\n"
            },
            "no host check",
        ),
        (
            {
                "server.js": EXPRESS
                + "app.get('/go', (req, res) => res.redirect(req.query.next));\n"
            },
            "no host check",
        ),
        (
            {
                "server.js": EXPRESS
                + "app.get('/go', (req, res) => {\n"
                + "  const { returnTo } = req.query;\n"
                + "  res.redirect(302, returnTo);\n"
                + "});\n"
            },
            "no host check",
        ),
        (
            {
                "page.js": "const t = new URLSearchParams(location.search).get('u');\nwindow.location = t;\n"
            },
            "no host check",
        ),
    ),
    clean=(
        {"app.py": FLASK + "@app.route('/go')\ndef go():\n    return redirect(url_for('index'))\n"},
        {
            "app.py": FLASK
            + "from urllib.parse import urlparse\n"
            + "ALLOWED = {'app.example.test'}\n"
            + "@app.route('/go')\n"
            + "def go():\n"
            + "    target = request.args.get('next', '/')\n"
            + "    if urlparse(target).netloc not in ALLOWED | {''}:\n"
            + "        target = '/'\n"
            + "    return redirect(target)\n"
        },
        {
            "views.py": "from django.http import HttpResponseRedirect\n"
            "from django.utils.http import url_has_allowed_host_and_scheme\n\n"
            "def go(request):\n"
            "    nxt = request.GET.get('next', '/')\n"
            "    if not url_has_allowed_host_and_scheme(nxt, allowed_hosts={'app.example.test'}):\n"
            "        nxt = '/'\n"
            "    return HttpResponseRedirect(nxt)\n"
        },
        {"app.py": FLASK + "def go():\n    return redirect('/home')\n"},
        {
            "app.py": FLASK
            + "from urllib.parse import urlparse\n"
            + "@app.route('/go')\n"
            + "def go():\n"
            + "    nxt = request.args.get('next', '/')\n"
            + "    if urlparse(nxt).netloc:\n"
            + "        nxt = '/'\n"
            + "    return redirect(nxt)\n"
        },
        {"server.js": EXPRESS + "app.get('/go', (req, res) => res.redirect('/home'));\n"},
        {
            "page.js": "const here = `${window.location.pathname}${window.location.search}`;\nwindow.location.assign(here);\n"
        },
        {
            "server.js": EXPRESS
            + "const allowedHosts = new Set(['app.example.test']);\n"
            + "app.get('/go', (req, res) => {\n"
            + "  const u = new URL(req.query.next, 'https://app.example.test');\n"
            + "  if (allowedHosts.has(u.host)) res.redirect(u.href); else res.redirect('/');\n"
            + "});\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app.py": FLASK
                + "# return redirect(request.args.get('next'))\n"
                + "NOTE = \"redirect(request.args['next'])\"\n"
            },
            "evidence",
        ),
        ({"server.js": EXPRESS + "// res.redirect(req.query.next);\n"}, "evidence"),
    ),
)

MESSAGE_ORIGIN = Case(
    violating=(
        (
            {"w.js": "window.addEventListener('message', (e) => {\n  render(e.data);\n});\n"},
            "never reads the sender's origin",
        ),
        (
            {
                "w.js": "function onMsg(event) { run(event.data.cmd); }\nwindow.addEventListener('message', onMsg);\n"
            },
            "never reads the sender's origin",
        ),
        ({"w.ts": "window.onmessage = function (e) { use(e.data); };\n"}, "never reads"),
        (
            {"w.js": "addEventListener('message', async e => { await save(e.data); });\n"},
            "never reads",
        ),
    ),
    clean=(
        {
            "w.js": "window.addEventListener('message', (e) => {\n"
            "  if (e.origin !== 'https://app.example.test') return;\n  render(e.data);\n});\n"
        },
        {
            "w.js": "function onMsg(event) {\n  if (!TRUSTED.has(event.origin)) return;\n  run(event.data);\n}\n"
            "window.addEventListener('message', onMsg);\n"
        },
        {"w.js": "window.onmessage = ({ origin, data }) => { if (origin === HOME) use(data); };\n"},
        {
            "w.js": "const worker = new Worker('w.js');\nworker.addEventListener('message', (e) => use(e.data));\n"
        },
        {"w.js": "ws.onmessage = (m) => handle(m.data);\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "w.js": "// window.addEventListener('message', (e) => use(e.data));\nconst s = \"window.onmessage = f\";\n"
            },
            "evidence",
        ),
    ),
)

JSONP = Case(
    violating=(
        (
            {
                "app.py": FLASK
                + "@app.route('/d')\ndef d():\n    cb = request.args.get('callback')\n    return cb\n"
            },
            "'callback'",
        ),
        (
            {
                "views.py": "from django.http import HttpResponse\n\ndef d(request):\n    return HttpResponse(request.GET['jsonp'])\n"
            },
            "'jsonp'",
        ),
        (
            {"server.js": EXPRESS + "app.get('/d', (req, res) => res.jsonp({ a: 1 }));\n"},
            ".jsonp()",
        ),
        (
            {
                "server.js": EXPRESS
                + "app.get('/d', (req, res) => { const cb = req.query.callback; res.send(cb); });\n"
            },
            "'callback'",
        ),
        ({"app.py": FLASK + "from flask_jsonpify import jsonify\n"}, "flask_jsonpify"),
    ),
    clean=(
        {"app.py": FLASK + "@app.route('/d')\ndef d():\n    return {'a': 1}\n"},
        {"app.py": FLASK + "def d():\n    return request.args.get('page')\n"},
        {"server.js": EXPRESS + "app.get('/d', (req, res) => res.json({ a: 1 }));\n"},
        {"server.js": EXPRESS + "app.get('/d', (req, res) => res.send(req.query.page));\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app.py": FLASK
                + "# cb = request.args.get('callback')\nN = \"request.args['callback']\"\n"
            },
            "evidence",
        ),
        (
            {"server.js": EXPRESS + "// res.jsonp({})\nconst s = 'req.query.callback';\n"},
            "evidence",
        ),
    ),
)

SAFE_METHOD = Case(
    violating=(
        (
            {
                "app.py": FLASK
                + "@app.route('/users/<int:uid>/delete')\ndef gone(uid):\n    return 'ok'\n"
            },
            "(delete)",
        ),
        (
            {"app.py": FLASK + "@app.get('/purge-cache')\ndef p():\n    return 'ok'\n"},
            "(purge)",
        ),
        (
            {
                "main.py": "from fastapi import FastAPI\napp = FastAPI()\n\n@app.get('/x')\ndef remove_item():\n    return 1\n"
            },
            "(remove)",
        ),
        (
            {
                "server.js": EXPRESS
                + "app.get('/accounts/:id/deactivate', (req, res) => res.send('ok'));\n"
            },
            "(deactivate)",
        ),
        ({"server.ts": EXPRESS + "app.get('/delete/:id', h);\n"}, "(delete)"),
    ),
    clean=(
        {
            "app.py": FLASK
            + "@app.route('/users/<int:uid>/delete', methods=['POST'])\ndef gone(uid):\n    return 'ok'\n"
        },
        {
            "app.py": FLASK
            + "@app.route('/users/<int:uid>/delete', methods=['GET', 'POST'])\ndef gone(uid):\n    return 'ok'\n"
        },
        {"app.py": FLASK + "@app.get('/users')\ndef users():\n    return 'ok'\n"},
        {"app.py": FLASK + "@app.delete('/users/<int:uid>')\ndef rm(uid):\n    return 'ok'\n"},
        {
            "server.js": EXPRESS
            + "app.delete('/accounts/:id', h);\napp.get('/accounts/:id', g);\napp.post('/delete/:id', h);\n"
        },
        {"server.js": EXPRESS + "app.get('/transfer/status', h);\n"},
    ),
    unsupported=GO,
    masked=(
        ({"app.py": FLASK + "# @app.get('/delete')\nN = \"@app.get('/delete')\"\n"}, "evidence"),
        (
            {
                "server.js": EXPRESS
                + "// app.get('/delete/:id', h);\nconst s = \"app.get('/purge', h)\";\n"
            },
            "evidence",
        ),
    ),
)

CSRF = Case(
    violating=(
        (
            {
                "views.py": "from django.views.decorators.csrf import csrf_exempt\nfrom django.http import HttpResponse\n\n"
                "@csrf_exempt\ndef pay(request):\n    return HttpResponse('ok')\n"
            },
            "exempt from CSRF",
        ),
        ({"app.py": FLASK + "WTF_CSRF_ENABLED = False\n"}, "switches CSRF protection off"),
        (
            {
                "settings.py": "MIDDLEWARE = [\n    'django.middleware.security.SecurityMiddleware',\n"
                "    'django.contrib.sessions.middleware.SessionMiddleware',\n]\nfrom django.http import HttpResponse\n"
            },
            "no CsrfViewMiddleware",
        ),
        (
            {
                "app.py": FLASK
                + "from flask_wtf.csrf import CSRFProtect\ncsrf = CSRFProtect(app)\ncsrf.exempt(pay)\n"
            },
            "exempted from CSRF",
        ),
        ({"server.js": EXPRESS + "app.use(lusca({ csrf: false }));\n"}, "switched off"),
        (
            {
                "server.js": EXPRESS
                + "const csurf = require('csurf');\napp.use(csurf({ ignoreMethods: ['GET', 'POST'] }));\n"
            },
            "ignoreMethods",
        ),
    ),
    clean=(
        {
            "settings.py": "MIDDLEWARE = [\n    'django.middleware.security.SecurityMiddleware',\n"
            "    'django.middleware.csrf.CsrfViewMiddleware',\n]\nfrom django.http import HttpResponse\n"
        },
        {"app.py": FLASK + "WTF_CSRF_ENABLED = True\n"},
        {"app.py": FLASK + "@app.post('/pay')\ndef pay():\n    return 'ok'\n"},
        {"server.js": EXPRESS + "app.use(csurf({ ignoreMethods: ['GET', 'HEAD', 'OPTIONS'] }));\n"},
        {"server.js": EXPRESS + "app.use(lusca({ csrf: true }));\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {"app.py": FLASK + "# WTF_CSRF_ENABLED = False\n" + 'N = "@csrf_exempt"\n'},
            "evidence",
        ),
        (
            {
                "server.js": EXPRESS
                + "// app.use(lusca({ csrf: false }));\nconst s = 'skipCSRFCheck';\n"
            },
            "evidence",
        ),
    ),
)

CASES = {
    "asvsbweb.html-sinks": HTML_SINKS,
    "asvsbweb.open-redirect": OPEN_REDIRECT,
    "asvsbweb.message-origin": MESSAGE_ORIGIN,
    "asvsbweb.jsonp-offered": JSONP,
    "asvsbweb.state-change-on-safe-method": SAFE_METHOD,
    "asvsbweb.csrf-not-disabled": CSRF,
}
