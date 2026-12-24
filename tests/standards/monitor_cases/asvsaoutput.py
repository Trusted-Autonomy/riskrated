"""Cases for the `asvsaoutput.*` rules (values written into HTML, scripts and JSON)."""

from __future__ import annotations

from . import Case

GO = {"main.go": "package main\n\nfunc main() {}\n"}

BYPASS = Case(
    violating=(
        (
            {"app/web.py": "import jinja2\n\nenv = jinja2.Environment(loader=None)\n"},
            "autoescape off",
        ),
        (
            {
                "app/web.py": (
                    "from django.utils.safestring import mark_safe\n"
                    "\n"
                    "\n"
                    "def f(bio):\n"
                    "    return mark_safe(bio)\n"
                )
            },
            "mark_safe(bio)",
        ),
        (
            {"app/web.py": "def page(name):\n    return '<h1>Hello ' + name + '</h1>'\n"},
            "HTML text is built",
        ),
        (
            {
                "app/settings.py": (
                    "TEMPLATES = [{'BACKEND': 'x', 'OPTIONS': {'autoescape': False}}]\n"
                )
            },
            "autoescape is set to False",
        ),
        (
            {
                "src/ui.js": (
                    "export const show = (el, name) => {\n"
                    "  el.innerHTML = '<b>' + name + '</b>';\n"
                    "};\n"
                )
            },
            "innerHTML",
        ),
        (
            {
                "src/ui.tsx": (
                    "export const A = ({ body }: { body: string }) =>\n"
                    "  <div dangerouslySetInnerHTML={{ __html: body }} />;\n"
                )
            },
            "dangerouslySetInnerHTML",
        ),
        (
            {"src/srv.js": "exports.h = (req, res) => res.send('<h1>' + req.query.t + '</h1>');\n"},
            "HTML text is built",
        ),
    ),
    clean=(
        {"app/web.py": "import jinja2\n\nenv = jinja2.Environment(autoescape=True)\n"},
        {
            "app/web.py": (
                "from markupsafe import Markup, escape\n"
                "\n"
                "\n"
                "def f(x):\n"
                "    return Markup('<b>%s</b>' % escape(x))\n"
            )
        },
        {"app/web.py": "from markupsafe import Markup\n\nBR = Markup('<br>')\n"},
        {
            "app/web.py": (
                "import html\n"
                "\n"
                "\n"
                "def page(name):\n"
                "    return '<h1>' + html.escape(name) + '</h1>'\n"
            )
        },
        {
            "src/ui.js": (
                "export const show = (el, t) => {\n"
                "  el.textContent = t;\n"
                "  el.innerHTML = '<b>static</b>';\n"
                "  el.innerHTML = DOMPurify.sanitize(t);\n"
                "};\n"
            )
        },
        {
            "app/web.py": "def label(n):\n    return 'n=' + n\n",
            "tests/test_web.py": "def t(n):\n    return '<p>' + n + '</p>'\n",
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/ui.js": (
                    "// el.innerHTML = '<b>' + name + '</b>'\n"
                    'const s = "el.innerHTML = name; document.write(x)";\n'
                    "export default s;\n"
                )
            },
            "evidence",
        ),
        (
            {
                "app/web.py": (
                    "def f():\n    # mark_safe(bio); '<p>' + x\n    return \"mark_safe(bio)\"\n"
                )
            },
            "evidence",
        ),
    ),
)

SANITIZED = Case(
    violating=(
        (
            {"app/web.py": "from markupsafe import Markup\n\n\ndef f(x):\n    return Markup(x)\n"},
            "no sanitizer",
        ),
        (
            {
                "app/web.py": (
                    "from django.utils.safestring import mark_safe\n"
                    "from django.utils.html import escape\n"
                    "\n"
                    "\n"
                    "def f(x):\n"
                    "    return mark_safe(escape(x))\n"
                )
            },
            "no sanitizer",
        ),
        (
            {"src/ui.js": "export const f = (el, h) => { el.innerHTML = h; };\n"},
            "innerHTML",
        ),
        (
            {
                "src/ui.ts": (
                    "export const f = (el: Element, h: string) =>\n"
                    "  el.insertAdjacentHTML('beforeend', h);\n"
                )
            },
            "insertAdjacentHTML",
        ),
    ),
    clean=(
        {
            "app/web.py": (
                "from markupsafe import Markup\n"
                "import bleach\n"
                "\n"
                "\n"
                "def f(x):\n"
                "    return Markup(bleach.clean(x))\n"
            )
        },
        {"src/ui.js": "export const f = (el, h) => { el.innerHTML = DOMPurify.sanitize(h); };\n"},
        {
            "src/ui.js": (
                "export const f = (el, h) => {\n"
                "  const safe = sanitizeHtml(h);\n"
                "  el.innerHTML = safe;\n"
                "};\n"
            )
        },
        {"app/web.py": "from markupsafe import Markup\n\nB = Markup('<b>fixed</b>')\n"},
        {"src/ui.js": "export const f = (el) => { el.textContent = 'x'; };\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/ui.js": (
                    "// el.innerHTML = h\nconst s = 'el.innerHTML = h';\nexport default s;\n"
                )
            },
            "evidence",
        ),
        (
            {"app/web.py": "def f():\n    # Markup(x)\n    return 'Markup(x)'\n"},
            "evidence",
        ),
    ),
)

JSON = Case(
    violating=(
        (
            {"app/j.py": "def f(n):\n    return '{\"name\": \"' + n + '\"}'\n"},
            "JSON or an inline script",
        ),
        (
            {"app/j.py": "def f(n):\n    return f'{{\"id\": {n}}}'\n"},
            "JSON or an inline script",
        ),
        (
            {"app/j.py": "def page(data):\n    return '<script>var d = %s;</script>' % data\n"},
            "JSON or an inline script",
        ),
        (
            {"src/j.js": "export const f = (n) => '{\"name\": \"' + n + '\"}';\n"},
            "JSON or an inline script",
        ),
        (
            {"src/j.ts": "export const f = (n: string) => `<script>var n = ${n};</script>`;\n"},
            "JSON or an inline script",
        ),
    ),
    clean=(
        {"app/j.py": "import json\n\n\ndef f(n):\n    return json.dumps({'name': n})\n"},
        {
            "app/j.py": (
                "import json\n"
                "\n"
                "\n"
                "def page(d):\n"
                "    return f'<script>var d = {json.dumps(d)};</script>'\n"
            )
        },
        {"app/j.py": "def f(n):\n    return f'hello {n}'\n"},
        {"src/j.js": ('export const p = (n) => `{"name": "<under ${n}>"}`;\n')},
        {
            "src/j.js": (
                "export const prompt = (n) => `Write a short summary of the story for the "
                "reader, keep it plain and brief, and answer with "
                '{"summary": "...", "count": ${n}}`;\n'
            )
        },
        {"app/j.py": "def f(n):\n    raise ValueError(f'expected {{\"a\": 1}}, got {n}')\n"},
        {
            "src/j.js": (
                "export const f = (n) => JSON.stringify({ name: n });\n"
                "export const g = (d) => `<script>var d = ${JSON.stringify(d)};</script>`;\n"
            )
        },
        {
            "app/j.py": "X = '{\"a\": 1}'\n",
            "tests/test_j.py": "def t(n):\n    return '{\"a\": ' + n + '}'\n",
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/j.js": (
                    "// '{\"a\": ' + x + '}'\nconst s = \"'<script>' + x\";\nexport default s;\n"
                )
            },
            "evidence",
        ),
        (
            {"app/j.py": "def f():\n    # '{\"a\": ' + x\n    return \"'<script>' + x\"\n"},
            "evidence",
        ),
    ),
)

MARKDOWN = Case(
    violating=(
        (
            {"app/md.py": "import markdown\n\n\ndef f(t):\n    return markdown.markdown(t)\n"},
            "markdown.markdown()",
        ),
        (
            {"app/md.py": "import markdown2\n\n\ndef f(t):\n    return markdown2.markdown(t)\n"},
            "markdown2.markdown()",
        ),
        (
            {"app/md.py": "from markdown_it import MarkdownIt\n\nmd = MarkdownIt(html=True)\n"},
            "MarkdownIt",
        ),
        (
            {
                "src/md.js": (
                    "import { marked } from 'marked';\nexport const f = (t) => marked.parse(t);\n"
                )
            },
            "marked.parse()",
        ),
        (
            {
                "src/md.js": (
                    "const showdown = require('showdown');\n"
                    "const c = new showdown.Converter();\n"
                    "exports.c = c;\n"
                )
            },
            "showdown.Converter()",
        ),
    ),
    clean=(
        {"src/md.js": "export const f = (markdown) => markdown.trim().split('\\n');\n"},
        {
            "app/md.py": (
                "import markdown\n"
                "import bleach\n"
                "\n"
                "\n"
                "def f(t):\n"
                "    return bleach.clean(markdown.markdown(t))\n"
            )
        },
        {
            "app/md.py": (
                "import markdown2\n"
                "\n"
                "\n"
                "def f(t):\n"
                "    return markdown2.markdown(t, safe_mode='escape')\n"
            )
        },
        {"app/md.py": "from markdown_it import MarkdownIt\n\nmd = MarkdownIt('commonmark')\n"},
        {
            "src/md.js": (
                "import { marked } from 'marked';\n"
                "import DOMPurify from 'dompurify';\n"
                "export const f = (t) => DOMPurify.sanitize(marked.parse(t));\n"
            )
        },
        {"app/md.py": "def render(t):\n    return t.strip()\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {"src/md.js": '// marked.parse(t)\nconst s = "marked.parse(t)";\nexport default s;\n'},
            "evidence",
        ),
        (
            {
                "app/md.py": (
                    "def f():\n    # markdown.markdown(t)\n    return 'markdown.markdown(t)'\n"
                )
            },
            "evidence",
        ),
    ),
)

CASES = {
    "asvsaoutput.html-escaping-bypassed": BYPASS,
    "asvsaoutput.raw-html-sanitized": SANITIZED,
    "asvsaoutput.json-or-script-built": JSON,
    "asvsaoutput.markdown-html-unsanitized": MARKDOWN,
}
