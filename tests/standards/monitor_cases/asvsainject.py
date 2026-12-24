"""Cases for the `asvsainject.*` rules (text built for an interpreter)."""

from __future__ import annotations

from . import Case

GO = {"main.go": "package main\n\nfunc main() {}\n"}

SQL = Case(
    violating=(
        (
            {
                "app/db.py": (
                    "import sqlite3\n"
                    "\n"
                    "\n"
                    "def get(cur, n):\n"
                    '    cur.execute("SELECT * FROM t WHERE n = \'" + n + "\'")\n'
                )
            },
            "SQL text is built",
        ),
        (
            {
                "app/db.py": (
                    "import psycopg2\n"
                    "\n"
                    "\n"
                    "def drop(cur, t):\n"
                    "    q = f'DROP TABLE {t}'\n"
                    "    cur.execute(q)\n"
                )
            },
            "execute()",
        ),
        (
            {
                "app/db.py": (
                    "import pymysql\n"
                    "\n"
                    "\n"
                    "def find(c, n):\n"
                    "    c.execute('SELECT * FROM t WHERE n = %s' % n)\n"
                )
            },
            "SQL text is built",
        ),
        (
            {
                "src/db.js": (
                    "const { Pool } = require('pg');\n"
                    "async function f(pool, id) {\n"
                    "  return pool.query(`SELECT * FROM t WHERE id = ${id}`);\n"
                    "}\n"
                )
            },
            "query()",
        ),
        (
            {
                "src/db.ts": (
                    "import knex from 'knex';\n"
                    "export const f = (db: any, n: string) =>\n"
                    "  db.raw('SELECT * FROM t WHERE n = ' + n);\n"
                )
            },
            "raw()",
        ),
    ),
    clean=(
        {
            "app/db.py": (
                "import sqlite3\n"
                "\n"
                "\n"
                "def get(cur, n):\n"
                "    cur.execute('SELECT * FROM t WHERE n = ?', (n,))\n"
            )
        },
        {
            "app/db.py": (
                "import sqlite3\n\n\ndef many(cur, ids):\n"
                "    marks = ','.join('?' * len(ids))\n"
                "    cur.execute(f'SELECT * FROM t WHERE id IN ({marks})', ids)\n"
                "    cur.execute(f'SELECT * FROM t LIMIT {int(5)}')\n"
            )
        },
        {
            "src/db.js": (
                "const mysql = require('mysql2');\n"
                "function f(c, id) {\n"
                "  return c.query('SELECT * FROM t WHERE id = ?', [id]);\n"
                "}\n"
            )
        },
        {
            "app/db.py": "import sqlite3\n\nSQL = 'SELECT 1'\n",
            "tests/test_db.py": (
                "import sqlite3\n\n\ndef test(cur, n):\n    cur.execute(f'SELECT {n}')\n"
            ),
        },
        {
            "app/db.py": (
                "import sqlite3\n\nCOLS = ('id', 'name')\n\n\ndef f(cur):\n"
                "    cur.execute('SELECT ' + ', '.join(COLS) + ' FROM t')\n"
            )
        },
        {
            "app/db.py": (
                "import sqlite3\nfrom app.names import TABLE_NAME\n\n\ndef f(cur):\n"
                "    cur.execute('SELECT * FROM ' + TABLE_NAME)\n"
            )
        },
        {
            "app/log.py": "def f(name):\n    return f'SELECT {name} from the menu'\n"
        },  # no database import
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/db.js": (
                    "const pg = require('pg');\n"
                    "// db.query(`SELECT * FROM t WHERE id = ${id}`)\n"
                    "const note = \"db.query('SELECT * FROM t WHERE a=' + id)\";\n"
                    "export { note };\n"
                )
            },
            "evidence",
        ),
        (
            {
                "app/db.py": (
                    "import sqlite3\n\n\ndef f(cur):\n"
                    "    # cur.execute('SELECT * FROM t WHERE n=' + n)\n"
                    "    note = \"cur.execute(f'SELECT {n} FROM t')\"\n"
                    "    return note\n"
                )
            },
            "evidence",
        ),
    ),
)

SHELL = Case(
    violating=(
        ({"app/run.py": "import os\n\n\ndef f(d):\n    os.system('ls ' + d)\n"}, "os.system()"),
        (
            {
                "app/run.py": (
                    "import subprocess\n"
                    "\n"
                    "\n"
                    "def f(d):\n"
                    "    subprocess.run(f'tar xf {d}', shell=True)\n"
                )
            },
            "shell=True",
        ),
        (
            {
                "app/run.py": (
                    "import subprocess\n"
                    "\n"
                    "\n"
                    "def f(d):\n"
                    "    subprocess.check_output(['sh', '-c', 'cat ' + d])\n"
                )
            },
            "hands a shell",
        ),
        (
            {
                "src/run.js": (
                    "const { exec } = require('child_process');\n"
                    "exports.f = (d) => exec('ls ' + d, () => {});\n"
                )
            },
            "exec()",
        ),
        (
            {
                "src/run.ts": (
                    "import { spawn } from 'node:child_process';\n"
                    "export const f = (c: string) => spawn(c, [], { shell: true });\n"
                )
            },
            "shell option",
        ),
    ),
    clean=(
        {
            "app/run.py": (
                "import subprocess\n\n\ndef f(d):\n    subprocess.run(['ls', d], check=True)\n"
            )
        },
        {"app/run.py": "import os\n\nos.system('make all')\n"},
        {
            "app/run.py": (
                "import subprocess\n\nsubprocess.run('make all && make test', shell=True)\n"
            )
        },
        {
            "src/run.js": (
                "const { execFile, exec } = require('child_process');\n"
                "execFile('ls', [d]);\n"
                "exec('git status');\n"
            )
        },
        {
            "app/run.py": "import subprocess\n\n\ndef f():\n    subprocess.run(['ls'])\n",
            "tests/test_run.py": "import os\n\n\ndef t(d):\n    os.system('ls ' + d)\n",
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/run.js": (
                    "const cp = require('child_process');\n"
                    "// cp.exec('ls ' + dir)\n"
                    "const hint = \"exec('rm ' + name, cb)\";\n"
                    "module.exports = hint;\n"
                )
            },
            "evidence",
        ),
        (
            {
                "app/run.py": (
                    "import os\n\n\ndef f():\n"
                    "    # os.system('ls ' + d)\n"
                    "    return \"os.system('ls ' + d)\"\n"
                )
            },
            "evidence",
        ),
    ),
)

LDAP = Case(
    violating=(
        (
            {
                "app/auth.py": (
                    "import ldap\n"
                    "\n"
                    "\n"
                    "def find(c, u):\n"
                    "    return c.search_s('dc=x', 2, '(uid=%s)' % u)\n"
                )
            },
            "search_s()",
        ),
        (
            {
                "app/auth.py": (
                    "import ldap3\n"
                    "\n"
                    "\n"
                    "def find(c, u):\n"
                    "    c.search('dc=x', f'(&(uid={u})(objectClass=person))')\n"
                )
            },
            "search()",
        ),
        (
            {
                "app/auth.py": (
                    "import ldap\n"
                    "\n"
                    "\n"
                    "def login(c, u, p):\n"
                    "    c.simple_bind_s('uid=' + u + ',dc=x', p)\n"
                )
            },
            "simple_bind_s()",
        ),
        (
            {
                "src/auth.js": (
                    "const ldap = require('ldapjs');\n"
                    "exports.f = (c, u, cb) =>\n"
                    "  c.search('dc=x', { filter: '(uid=' + u + ')' }, cb);\n"
                )
            },
            "search()",
        ),
    ),
    clean=(
        {
            "app/auth.py": (
                "import ldap\n"
                "import ldap.filter\n"
                "\n"
                "\n"
                "def find(c, u):\n"
                "    flt = '(uid=%s)' % ldap.filter.escape_filter_chars(u)\n"
                "    return c.search_s('dc=x', 2, flt)\n"
            )
        },
        {
            "app/auth.py": (
                "import ldap3\n"
                "from ldap3.utils.conv import escape_filter_chars\n"
                "\n"
                "\n"
                "def find(c, u):\n"
                "    c.search('dc=x', f'(uid={escape_filter_chars(u)})')\n"
            )
        },
        {
            "app/auth.py": (
                "import ldap\n"
                "\n"
                "\n"
                "def all_(c):\n"
                "    return c.search_s('dc=x', 2, '(objectClass=*)')\n"
            )
        },
        {
            "src/auth.js": (
                "const ldap = require('ldapjs');\n"
                "exports.f = (c, u, cb) =>\n"
                "  c.search('dc=x', { filter: `(uid=${ldapEscape(u)})` }, cb);\n"
            )
        },
        {
            "app/other.py": "def search(db, term):\n    return db.search('x=%s' % term)\n"
        },  # no ldap import
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/auth.js": (
                    "const ldap = require('ldapjs');\n"
                    "// c.search('dc=x', { filter: '(uid=' + u + ')' })\n"
                    "const s = \"c.search(base, '(uid=' + u + ')')\";\n"
                    "module.exports = s;\n"
                )
            },
            "evidence",
        ),
        (
            {
                "app/auth.py": (
                    "import ldap\n"
                    "\n"
                    "\n"
                    "def f(c):\n"
                    "    # c.search_s('dc=x', 2, '(uid=%s)' % u)\n"
                    "    return \"c.search_s(b, 2, '(uid=%s)' % u)\"\n"
                )
            },
            "evidence",
        ),
    ),
)

XPATH = Case(
    violating=(
        (
            {
                "app/x.py": (
                    "from lxml import etree\n"
                    "\n"
                    "\n"
                    "def f(t, n):\n"
                    '    return t.xpath("//user[@name=\'" + n + "\']")\n'
                )
            },
            "xpath()",
        ),
        (
            {
                "app/x.py": (
                    "from lxml import etree\n"
                    "\n"
                    "\n"
                    "def f(t, n):\n"
                    '    return t.xpath(f"//user[@id={n}]")\n'
                )
            },
            "XPath expression is built",
        ),
        (
            {
                "app/x.py": (
                    "import xml.etree.ElementTree as ET\n"
                    "\n"
                    "\n"
                    "def f(root, n):\n"
                    "    return root.findall('.//user[@name=\"%s\"]' % n)\n"
                )
            },
            "findall()",
        ),
        (
            {
                "src/x.js": (
                    "const xpath = require('xpath');\n"
                    'exports.f = (doc, n) => xpath.select("//user[@name=\'" + n + "\']", doc);\n'
                )
            },
            "xpath.select()",
        ),
    ),
    clean=(
        {
            "app/x.py": (
                "from lxml import etree\n"
                "\n"
                "\n"
                "def f(t, n):\n"
                "    return t.xpath('//user[@name=$n]', n=n)\n"
            )
        },
        {"app/x.py": "from lxml import etree\n\n\ndef f(t):\n    return t.xpath('//user')\n"},
        {
            "app/x.py": (
                "import xml.etree.ElementTree as ET\n"
                "\n"
                "\n"
                "def f(root, tag):\n"
                "    return root.find(tag + 'x')\n"
            )
        },
        {
            "src/x.js": (
                "const xpath = require('xpath');\n"
                "exports.f = (doc) => xpath.select('//user', doc);\n"
            )
        },
        {"app/s.py": "def f(s, n):\n    return s.find('a' + n)\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/x.js": (
                    "const xpath = require('xpath');\n"
                    '// xpath.select("//u[@n=\'" + n + "\']", doc)\n'
                    "const s = \"xpath.select('//u[@n=' + n + ']', d)\";\n"
                    "module.exports = s;\n"
                )
            },
            "evidence",
        ),
        (
            {
                "app/x.py": (
                    "from lxml import etree\n"
                    "\n"
                    "\n"
                    "def f(t):\n"
                    "    # t.xpath('//a[@n=' + n + ']')\n"
                    "    return t.xpath('//a')\n"
                )
            },
            "evidence",
        ),
    ),
)

REGEX = Case(
    violating=(
        (
            {"app/r.py": "import re\n\n\ndef f(x):\n    return re.compile(f'^{x}$')\n"},
            "regular expression is built",
        ),
        (
            {"app/r.py": "import re\n\n\ndef f(x, s):\n    return re.search('a' + x, s)\n"},
            "regular expression is built",
        ),
        (
            {"src/r.js": "export const f = (q) => new RegExp('^' + q);\n"},
            "regular expression is built",
        ),
        (
            {"src/r.ts": "export const f = (q: string) => new RegExp(`${q}$`, 'i');\n"},
            "regular expression is built",
        ),
    ),
    clean=(
        {"app/r.py": "import re\n\n\ndef f(x):\n    return re.compile(f'^{re.escape(x)}$')\n"},
        {"app/r.py": "import re\n\nPAT = re.compile(r'^[a-z]+$')\n"},
        {
            "app/r.py": (
                "import re\n\n\ndef f(ns):\n"
                "    return re.compile('|'.join(re.escape(n) for n in ns))\n"
            )
        },
        {
            "app/r.py": (
                "import re\n\n\ndef f(ns):\n    rx = ''\n    for n in ns:\n"
                "        rx += re.escape(n)\n    return re.compile(rx)\n"
            )
        },
        {"app/r.py": "import re\n\n\ndef f(pattern):\n    return re.compile(pattern)\n"},
        {
            "src/r.js": (
                "export const f = (n) =>\n"
                "  new RegExp('^' + n.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&'));\n"
            )
        },
        {
            "src/r.js": (
                "const esc = (s) => s.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&');\n"
                "export const f = (q) => new RegExp('^' + escapeRegExp(q));\n"
            )
        },
        {
            "app/r.py": "import re\n\nPAT = re.compile('a')\n",
            "tests/test_r.py": "import re\n\n\ndef t(x):\n    return re.compile(f'^{x}$')\n",
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/r.js": (
                    "// new RegExp('^' + q)\n"
                    "const s = \"new RegExp('^' + q)\";\n"
                    "export default s;\n"
                )
            },
            "evidence",
        ),
        (
            {
                "app/r.py": (
                    "import re\n"
                    "\n"
                    "\n"
                    "def f():\n"
                    "    # re.compile(f'^{x}')\n"
                    "    return \"re.compile('a' + x)\"\n"
                )
            },
            "evidence",
        ),
    ),
)

LATEX = Case(
    violating=(
        (
            {
                "app/t.py": (
                    "import subprocess\n\nsubprocess.run(['pdflatex', '-shell-escape', 'a.tex'])\n"
                )
            },
            "shell escape",
        ),
        (
            {"app/t.py": "import os\n\nos.system('xelatex --shell-escape doc.tex')\n"},
            "shell escape",
        ),
        (
            {
                "src/t.js": (
                    "const { execFile } = require('child_process');\n"
                    "execFile('lualatex', ['--enable-write18', 'a.tex']);\n"
                )
            },
            "shell escape",
        ),
        (
            {"src/t.ts": "export const cmd = 'latexmk -pdf -shell-escape main.tex';\n"},
            "shell escape",
        ),
    ),
    clean=(
        {
            "app/t.py": (
                "import subprocess\n\nsubprocess.run(['pdflatex', '-no-shell-escape', 'a.tex'])\n"
            )
        },
        {
            "app/t.py": (
                "import subprocess\n"
                "\n"
                "subprocess.run(['pdflatex', '-interaction=nonstopmode', 'a.tex'])\n"
            )
        },
        {
            "src/t.js": (
                "const { execFile } = require('child_process');\n"
                "execFile('pdflatex', ['-halt-on-error', 'a.tex']);\n"
            )
        },
        {"app/t.py": "x = 'the shell-escape option is off'\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/t.js": (
                    "// run pdflatex -shell-escape a.tex\n"
                    "const m = /-shell-escape/;\n"
                    "export default m;\n"
                )
            },
            "evidence",
        ),
        (
            {
                "app/t.py": (
                    '"""Never pass -shell-escape to the engine."""\n'
                    "\n"
                    "\n"
                    "def f():\n"
                    "    # latex --shell-escape\n"
                    "    return 1\n"
                )
            },
            "evidence",
        ),
    ),
)

TEMPLATE = Case(
    violating=(
        (
            {
                "app/t.py": (
                    "from jinja2 import Template\n"
                    "\n"
                    "\n"
                    "def f(x):\n"
                    "    return Template('Hello ' + x).render()\n"
                )
            },
            "template source",
        ),
        (
            {
                "app/t.py": (
                    "from flask import render_template_string, request\n"
                    "\n"
                    "\n"
                    "def f():\n"
                    "    return render_template_string(request.args['t'])\n"
                )
            },
            "render_template_string()",
        ),
        (
            {
                "app/t.py": (
                    "import jinja2\n"
                    "\n"
                    "env = jinja2.Environment(autoescape=True)\n"
                    "\n"
                    "\n"
                    "def f(x):\n"
                    "    return env.from_string(f'<p>{x}</p>').render()\n"
                )
            },
            "from_string()",
        ),
        (
            {
                "src/t.js": (
                    "const ejs = require('ejs');\n"
                    "exports.f = (req) => ejs.render('<p>' + req.body.t + '</p>');\n"
                )
            },
            "ejs.render()",
        ),
        (
            {
                "src/t.ts": (
                    "import Handlebars from 'handlebars';\n"
                    "export const f = (req: any) => Handlebars.compile(req.query.t);\n"
                )
            },
            "Handlebars.compile()",
        ),
    ),
    clean=(
        {
            "app/t.py": (
                "from jinja2 import Template\n"
                "\n"
                "\n"
                "def f(x):\n"
                "    return Template('Hello {{ x }}').render(x=x)\n"
            )
        },
        {
            "app/t.py": (
                "from flask import render_template\n"
                "\n"
                "\n"
                "def f(x):\n"
                "    return render_template('a.html', x=x)\n"
            )
        },
        {
            "src/t.js": (
                "const ejs = require('ejs');\n"
                "exports.f = (x) => ejs.render('<p><%= x %></p>', { x });\n"
            )
        },
        {"app/t.py": "def f(env, name):\n    return env.get_template(name)\n"},
        {
            "app/t.py": "import jinja2\n\nT = jinja2.Template('hi')\n",
            "tests/test_t.py": (
                "from jinja2 import Template\n\n\ndef t(x):\n    return Template('a' + x)\n"
            ),
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/t.js": (
                    "const ejs = require('ejs');\n"
                    "// ejs.render('<p>' + req.body.t)\n"
                    "const s = \"ejs.render('x' + req.query.a)\";\n"
                    "module.exports = s;\n"
                )
            },
            "evidence",
        ),
        (
            {
                "app/t.py": (
                    "from jinja2 import Template\n"
                    "\n"
                    "\n"
                    "def f():\n"
                    "    # Template('a' + x)\n"
                    "    return \"Template('a' + x)\"\n"
                )
            },
            "evidence",
        ),
    ),
)

MAIL = Case(
    violating=(
        (
            {
                "app/m.py": (
                    "import smtplib\n"
                    "\n"
                    "\n"
                    "def f(to, body):\n"
                    "    return f'To: {to}\\r\\n\\r\\n{body}'\n"
                )
            },
            "mail header",
        ),
        (
            {
                "app/m.py": (
                    "import smtplib\n"
                    "\n"
                    "\n"
                    "def f(subject):\n"
                    "    return 'Subject: ' + subject + '\\r\\n'\n"
                )
            },
            "mail header",
        ),
        (
            {
                "app/m.py": (
                    "from email.message import EmailMessage\n"
                    "\n"
                    "\n"
                    "def f(a):\n"
                    "    return 'RCPT TO:<%s>' % a\n"
                )
            },
            "SMTP command",
        ),
        (
            {
                "src/m.js": (
                    "const nodemailer = require('nodemailer');\n"
                    "exports.f = (to) => 'To: ' + to + '\\r\\n';\n"
                )
            },
            "mail header",
        ),
    ),
    clean=(
        {
            "app/m.py": (
                "import smtplib\n"
                "from email.message import EmailMessage\n"
                "\n"
                "\n"
                "def f(to):\n"
                "    m = EmailMessage()\n"
                "    m['To'] = to\n"
                "    return m\n"
            )
        },
        {"app/m.py": "import smtplib\n\n\ndef f(name):\n    return f'Hello {name}, welcome'\n"},
        {
            "app/m.py": (
                "import smtplib\n"
                "from email.utils import formataddr\n"
                "\n"
                "\n"
                "def f(n, a):\n"
                "    return 'To: ' + formataddr((n, a))\n"
            )
        },
        {
            "src/m.js": (
                "const nodemailer = require('nodemailer');\n"
                "exports.f = (to) => ({ to, subject: 'Hi' });\n"
            )
        },
        {"app/n.py": "def f(to):\n    return f'To: {to}'\n"},  # no mail library imported
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/m.js": (
                    "const nodemailer = require('nodemailer');\n"
                    "// 'To: ' + to\n"
                    "const s = \"'To: ' + to\";\n"
                    "module.exports = s;\n"
                )
            },
            "evidence",
        ),
        (
            {
                "app/m.py": (
                    "import smtplib\n"
                    "\n"
                    "\n"
                    "def f():\n"
                    "    # 'To: ' + to\n"
                    "    return \"'Subject: ' + s\"\n"
                )
            },
            "evidence",
        ),
    ),
)

CASES = {
    "asvsainject.sql-built-by-string": SQL,
    "asvsainject.shell-command-built": SHELL,
    "asvsainject.ldap-filter-built": LDAP,
    "asvsainject.xpath-built-by-string": XPATH,
    "asvsainject.regex-built-unescaped": REGEX,
    "asvsainject.latex-shell-escape": LATEX,
    "asvsainject.template-from-string": TEMPLATE,
    "asvsainject.mail-header-built": MAIL,
}
