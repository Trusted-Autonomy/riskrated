"""Cases for the `asvsgweb.*` rules."""

from __future__ import annotations

from . import Case

GO = {"main.go": "package main\n\nfunc f(a, b int) bool { return a == b }\n"}


def js(*lines: str, path: str = "lib/mod.js") -> dict[str, str]:
    return {path: "\n".join(lines) + "\n"}


def py(*lines: str, path: str = "app/mod.py") -> dict[str, str]:
    return {path: "\n".join(lines) + "\n"}


EQUALITY = Case(
    violating=(
        (js("function f(a, b) {", "  return a == b;", "}"), "loose comparison =="),
        (js("if (token != stored) { deny(); }"), "loose comparison !="),
        (js("const ok = (req.body.id == user.id);", path="lib/a.ts"), "loose comparison =="),
        (js("while (x == 0) { x = next(); }"), "loose comparison"),
    ),
    clean=(
        js("function f(a, b) {", "  return a === b && a !== null;", "}"),
        js("if (x == null) { init(); }", "if (y != undefined) { use(y); }"),
        js("if (typeof v == 'string') { ok(v); }"),
        js("const f = (a) => a >= 1 && a <= 3;", "const g = { a: 1 };"),
        js('const label = <input value="x" />;', path="lib/c.tsx"),
    ),
    unsupported={**GO, "app.py": "x = 1 == 1\n"},
    masked=(
        (
            js("// if (a == b) {}", "const s = 'a == b';", "/* x != y */", "const r = /a==b/;"),
            "evidence",
        ),
    ),
)

POLLUTION = Case(
    violating=(
        (
            js(
                "app.post('/set', (req, res) => {", "  store[req.body.key] = req.body.value;", "});"
            ),
            "named by request data",
        ),
        (
            js(
                "function h(req) {",
                "  const k = req.query.field;",
                "  settings[k] = req.query.value;",
                "}",
            ),
            "named by request data",
        ),
        (
            js("const _ = require('lodash');", "function h(req) { _.merge(config, req.body); }"),
            "deep-merged",
        ),
        (
            js(
                "function deepMerge(target, src) {",
                "  for (const key in src) {",
                "    target[key] = typeof src[key] === 'object' ? deepMerge({}, src[key]) : src[key];",  # noqa: E501
                "  }",
                "  return target;",
                "}",
            ),
            "writes computed keys",
        ),
        (js("o.__proto__ = evil;"), "__proto__"),
        (
            js("const setPath = (obj, path, v) => {", "  obj[path] = v;", "};", path="lib/p.ts"),
            "writes computed keys",
        ),
    ),
    clean=(
        js("function f(req) { store.set(req.body.key, req.body.value); }"),
        js("const m = new Map();", "app.post('/x', (req) => { m.set(req.body.k, req.body.v); });"),
        js(
            "function deepMerge(target, src) {",
            "  for (const key of Object.keys(src)) {",
            "    if (key === '__proto__' || key === 'constructor') continue;",
            "    target[key] = src[key];",
            "  }",
            "  return target;",
            "}",
        ),
        js("function pick(req) { return { name: req.body.name }; }"),
        js("const items = [];", "items[0] = req.body.x;", "const a = list[i];"),
    ),
    unsupported={**GO, "app.py": "d = {}\nd[request.args['k']] = 1\n"},
    masked=(
        (
            js(
                "// store[req.body.key] = 1",
                "const s = '_.merge(a, req.body)';",
                "/* o.__proto__ = x */",
            ),
            "evidence",
        ),
        (
            js(
                "function merge(t, s) {",
                "  // guard against __proto__ and constructor keys",
                "  for (const k in s) { t[k] = s[k]; }",
                "  return t;",
                "}",
            ),
            "finding",
        ),
    ),
)

MERGED = Case(
    violating=(
        (py("def f():", "    return request.values.get('q')"), "request.values"),
        (py("def f():", "    return request.REQUEST['q']"), "request.REQUEST"),
        (
            py(
                "from pyramid.view import view_config",
                "def f(request):",
                "    return request.params['q']",
            ),
            "request.params",
        ),
        (js("const q = req.param('q');"), "req.param()"),
        (
            js("const all = Object.assign({}, req.query, req.body);"),
            "several request sources",
        ),
        (js("const q = req.body.q || req.query.q;"), "same field"),
        (js("const all = { ...req.query, ...req.body };"), "several request sources"),
    ),
    clean=(
        py("def f():", "    return request.args.get('q')"),
        py("def f(request):", "    return request.params['q']"),
        py("def f():", "    return request.form['q']"),
        js("const q = req.query.q;", "const b = req.body.name;"),
        js("const all = Object.assign({}, req.body, defaults);"),
        js("const q = req.body.q || req.body.alt;"),
    ),
    unsupported={**GO, "x.rb": "params[:q]\n"},
    masked=(
        (py("# request.values.get('q')", "NOTE = 'request.REQUEST'"), "evidence"),
        (js("// req.param('q')", "const s = 'req.body.q || req.query.q';"), "evidence"),
    ),
)

CASES = {
    "asvsgweb.strict-equality": EQUALITY,
    "asvsgweb.no-prototype-pollution-sinks": POLLUTION,
    "asvsgweb.no-merged-parameter-sources": MERGED,
}
