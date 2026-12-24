"""Rules about untrusted text reaching an interpreter: SQL, shell, LDAP, XPath, regex, LaTeX,
template engines and mail headers (OWASP ASVS chapter 1, "Encoding and Sanitization").

Languages: Python (syntax tree) and JavaScript/TypeScript (lexed, so comments and string contents
never count). Every rule here looks for the same thing: text for an interpreter that is *built at
run time* (an f-string, `+`, `%`, `.format`, a template literal, or a name assigned from one) at a
call that hands it to that interpreter. A constant string is fine; so is a value passed as a bound
parameter. Nothing is tracked back to a request: a value built from trusted data is reported too,
and a value that arrives already built (a function parameter, a call result) is not seen.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from ..monitorkit import Finding, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_a import (
    Env,
    JsInfo,
    PyExpr,
    js_args,
    js_calls,
    js_imported_qual,
    js_imports,
    js_modules,
    py_arg,
    py_constant_string,
    py_expr,
    py_imported_qual,
    py_imports,
    py_kwarg,
    py_last,
    py_walk,
)

_LANGS = ("python", "javascript", "typescript")
_ESCAPE_PY = re.compile(r"(?i)escape")
_ESCAPE_JS = re.compile(r"(?:[\w$]+\s*\.\s*)*[\w$]*[Ee]scape[\w$]*\s*\(")
# the inline idiom `s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")` (string and regex bodies are blanked)
_ESCAPE_JS_REGEX = re.compile(
    _ESCAPE_JS.pattern + r"|[\w$.\])]+\s*\.\s*replace\s*\(\s*/\s*/\w*\s*,\s*(['\"])\s*\1\s*\)"
)


def _py_files(scan: Scan) -> Iterable[SourceFile]:
    return (f for f in scan.files if f.tree is not None)


def _js_files(scan: Scan) -> Iterable[SourceFile]:
    return (f for f in scan.files if f.lexed is not None)


def _escapes(call: ast.Call) -> bool:
    return bool(_ESCAPE_PY.search(py_last(call.func)))


def _escapes_inside(call: ast.Call) -> bool:
    """An escape function anywhere in the call: `"|".join(re.escape(n) for n in names)`."""
    return "escape(" in ast.unparse(call)


def _roots(imports: dict[str, str]) -> set[str]:
    return {v.lstrip(".").split(".", 1)[0] for v in imports.values()}


def _unparse(node: ast.AST) -> str:
    text = ast.unparse(node)
    return text if len(text) <= 40 else text[:37] + "..."


def _shown(dynamic: Iterable[object]) -> str:
    items = [_unparse(d) if isinstance(d, ast.AST) else str(d) for d in dynamic]
    shown = ", ".join(items[:2])
    return shown if len(items) <= 2 else shown + ", ..."


# ------------------------------------------------------------------------------ SQL

_SQL_WORDS = re.compile(
    r"(?i)\b(select|insert\s+into|update|delete\s+from|create|drop|alter|truncate|merge|"
    r"replace\s+into|from|where|values|join|pragma|order\s+by|group\s+by)\b"
)
_DB_PY = frozenset(
    {
        "sqlite3", "psycopg2", "psycopg", "pymysql", "MySQLdb", "mysql", "pyodbc", "cx_Oracle",
        "oracledb", "asyncpg", "aiosqlite", "aiomysql", "sqlalchemy", "django", "peewee",
        "pandas", "sqlmodel", "databases", "records", "pymssql", "duckdb", "tortoise", "pg8000",
        "apsw", "sqlite_utils", "flask_sqlalchemy", "mysql_connector",
    }
)  # fmt: skip
_SQL_ATTRS_PY = frozenset(
    {
        "execute", "executemany", "executescript", "raw", "fetch", "fetchrow", "fetchval",
        "read_sql", "read_sql_query", "exec_driver_sql", "query",
    }
)  # fmt: skip
_DB_JS = frozenset(
    {
        "pg", "mysql", "mysql2", "sqlite3", "better-sqlite3", "sequelize", "knex", "typeorm",
        "@prisma/client", "mssql", "oracledb", "pg-promise", "postgres", "mysql2/promise",
        "@neondatabase/serverless", "@vercel/postgres", "kysely", "slonik",
    }
)  # fmt: skip
_SQL_ATTRS_JS = frozenset(
    {
        "query", "execute", "raw", "prepare", "queryRawUnsafe", "executeRawUnsafe",
        "$queryRawUnsafe", "$executeRawUnsafe", "unsafe", "whereRaw", "havingRaw", "orderByRaw",
        "groupByRaw", "joinRaw", "fromRaw", "selectRaw",
    }
)  # fmt: skip


def _sql_py(f: SourceFile) -> Iterable[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    if not (_roots(imports) & _DB_PY):
        return
    for node, env in py_walk(f.tree):
        if not isinstance(node, ast.Call):
            continue
        name = py_last(node.func)
        qual = py_imported_qual(node.func, imports)
        if name in _SQL_ATTRS_PY and isinstance(node.func, ast.Attribute):
            pass
        elif name in ("read_sql", "read_sql_query"):
            pass
        elif name == "text" and qual.startswith("sqlalchemy"):
            pass
        elif name == "RawSQL":
            pass
        else:
            continue
        arg = py_arg(node, 0, "sql") or py_kwarg(node, "query") or py_kwarg(node, "statement")
        if arg is None:
            continue
        expr = py_expr(arg, env)
        if expr.composed and _SQL_WORDS.search(expr.literal):
            yield Finding(
                f.path,
                node.lineno,
                f"SQL text is built by string formatting ({_shown(expr.dynamic)}) and passed to "
                f"{name}(): bind the values as parameters",
            )


def _sql_js(f: SourceFile) -> Iterable[Finding]:
    assert f.lexed is not None
    if not (js_modules(f.lexed) & _DB_JS):
        return
    info = JsInfo(f.lexed)
    for call in js_calls(f.lexed):
        if call.callee.rsplit(".", 1)[-1] not in _SQL_ATTRS_JS:
            continue
        found, _ = info.call_composed(call)
        for expr in found:
            if _SQL_WORDS.search(expr.literal):
                yield Finding(
                    f.path,
                    call.line,
                    f"SQL text is built by string formatting ({_shown(expr.dynamic)}) and passed "
                    f"to {call.callee.rsplit('.', 1)[-1]}(): bind the values as parameters",
                )
                break


def _sql(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            yield from _sql_py(f)
        elif f.lexed is not None:
            yield from _sql_js(f)


# ------------------------------------------------------------------------------ shell

_SHELL_CALLS_PY = frozenset(
    {
        "os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
        "commands.getoutput", "commands.getstatusoutput", "asyncio.create_subprocess_shell",
    }
)  # fmt: skip
_SUBPROCESS_PY = frozenset(
    {
        "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
        "subprocess.Popen",
    }
)  # fmt: skip
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "pwsh"})
_SHELL_FLAGS = frozenset({"-c", "/c", "-Command", "-command", "/C"})
_SHELL_JS = frozenset(
    {
        "child_process.exec", "child_process.execSync", "shelljs.exec", "execa.command",
        "execa.commandSync", "execa.execaCommand", "execa.execaCommandSync",
    }
)  # fmt: skip
_SPAWN_JS = frozenset(
    {
        "child_process.spawn", "child_process.spawnSync", "child_process.execFile",
        "child_process.execFileSync", "execa.execa", "execa.execaSync",
    }
)  # fmt: skip
_SHELL_OPTION = re.compile(r"\bshell\s*:\s*(?!false\b)")


def _constant_list(node: ast.expr) -> bool:
    return isinstance(node, (ast.List, ast.Tuple)) and all(
        isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts
    )


def _shell_py(f: SourceFile) -> Iterable[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    for node, env in py_walk(f.tree):
        if not isinstance(node, ast.Call):
            continue
        qual = py_imported_qual(node.func, imports)
        arg = py_arg(node, 0, "args") or py_kwarg(node, "cmd") or py_kwarg(node, "command")
        if arg is None:
            continue
        if qual in _SHELL_CALLS_PY:
            if not _is_constant_command(arg, env):
                yield Finding(
                    f.path,
                    node.lineno,
                    f"{qual}() runs a shell command that is not a constant string "
                    f"({_shown(py_expr(arg, env).dynamic) or _unparse(arg)})",
                )
        elif qual in _SUBPROCESS_PY:
            shell = py_kwarg(node, "shell")
            if shell is not None and not (
                isinstance(shell, ast.Constant) and shell.value in (False, None, 0)
            ):
                if not _is_constant_command(arg, env):
                    yield Finding(
                        f.path,
                        node.lineno,
                        f"{qual}(shell=True) runs a command that is not a constant string "
                        f"({_shown(py_expr(arg, env).dynamic) or _unparse(arg)})",
                    )
            else:
                body = _sh_c_body(arg)
                if body is not None:
                    expr = py_expr(body, env)
                    if expr.dynamic or not expr.known:
                        yield Finding(
                            f.path,
                            node.lineno,
                            f"{qual}() hands a shell a command string that is not a constant "
                            f"({_unparse(body)})",
                        )


def _sh_c_body(arg: ast.expr) -> ast.expr | None:
    """The command of `["sh", "-c", command]`, else None."""
    if not (isinstance(arg, (ast.List, ast.Tuple)) and len(arg.elts) >= 3):
        return None
    first, flag, body = arg.elts[0], arg.elts[1], arg.elts[2]
    if (
        isinstance(first, ast.Constant)
        and isinstance(first.value, str)
        and first.value.rsplit("/", 1)[-1] in _SHELLS
        and isinstance(flag, ast.Constant)
        and flag.value in _SHELL_FLAGS
    ):
        return body
    return None


def _is_constant_command(node: ast.expr, env: Env) -> bool:
    return _constant_list(node) or py_constant_string(node, env)


def _shell_js(f: SourceFile) -> Iterable[Finding]:
    assert f.lexed is not None
    modules = js_modules(f.lexed)
    if not any(m.removeprefix("node:") in ("child_process", "shelljs", "execa") for m in modules):
        return
    imports = {k: v.removeprefix("node:") for k, v in js_imports(f.lexed).items()}
    info = JsInfo(f.lexed)
    for call in js_calls(f.lexed):
        if call.chained or call.is_new:
            continue
        qual = js_imported_qual(call.callee, imports)
        spans = js_args(f.lexed.code, call.open)
        if not spans:
            continue
        if qual in _SHELL_JS:
            kind = "runs a shell command"
        elif qual in _SPAWN_JS and _SHELL_OPTION.search(f.lexed.code[call.open : spans[-1][1]]):
            kind = "runs a command through a shell (shell option)"
        else:
            continue
        first = info.expr(*spans[0])
        if first.known and not first.dynamic:
            continue
        shown = _shown(first.dynamic) if first.dynamic else info.text(*spans[0])[:40]
        yield Finding(
            f.path,
            call.line,
            f"{call.callee}() {kind} that is not a constant string ({shown})",
        )


def _shell(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            yield from _shell_py(f)
        elif f.lexed is not None:
            yield from _shell_js(f)


# ------------------------------------------------------------------------------ LDAP

_LDAP_PY_ROOTS = frozenset({"ldap", "ldap3", "bonsai", "ldap_filter"})
_LDAP_PY_ATTRS = frozenset(
    {
        "search", "search_s", "search_st", "search_ext", "search_ext_s", "simple_bind_s",
        "simple_bind", "bind_s", "modify_s", "add_s", "delete_s", "compare_s",
    }
)  # fmt: skip
_LDAP_JS_ATTRS = frozenset({"search", "bind", "add", "modify", "del", "compare", "authenticate"})


def _ldap_py(f: SourceFile) -> Iterable[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    if not (_roots(imports) & _LDAP_PY_ROOTS):
        return
    for node, env in py_walk(f.tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in _LDAP_PY_ATTRS
        ):
            continue
        args = [*node.args, *(k.value for k in node.keywords)]
        for arg in args:
            expr = py_expr(arg, env, _escapes)
            if expr.composed:
                yield Finding(
                    f.path,
                    node.lineno,
                    f"LDAP {node.func.attr}() gets a filter or name built by string formatting "
                    f"({_shown(expr.dynamic)}) with no escaping function applied",
                )
                break


def _ldap_js(f: SourceFile) -> Iterable[Finding]:
    assert f.lexed is not None
    if not any(
        m.startswith("ldap") or m.startswith("activedirectory") for m in js_modules(f.lexed)
    ):
        return
    info = JsInfo(f.lexed)
    for call in js_calls(f.lexed):
        name = call.callee.rsplit(".", 1)[-1]
        if name not in _LDAP_JS_ATTRS or "." not in call.callee and not call.chained:
            continue
        found, _ = info.call_composed(call, _ESCAPE_JS)
        if found:
            yield Finding(
                f.path,
                call.line,
                f"LDAP {name}() gets a filter or name built by string formatting "
                f"({_shown(found[0].dynamic)}) with no escaping function applied",
            )


def _ldap(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            yield from _ldap_py(f)
        elif f.lexed is not None:
            yield from _ldap_js(f)


# ------------------------------------------------------------------------------ XPath

_XPATH_SHAPE = re.compile(r"\[|//|^\s*\.?/")
_XML_PY_ROOTS = frozenset({"xml", "lxml"})
_XPATH_JS = frozenset({"xpath.select", "xpath.select1", "xpath.evaluate", "xpath.parse"})


def _xpath_py(f: SourceFile) -> Iterable[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    xml_file = bool(_roots(imports) & _XML_PY_ROOTS)
    for node, env in py_walk(f.tree):
        if not isinstance(node, ast.Call):
            continue
        name = py_last(node.func)
        attr = isinstance(node.func, ast.Attribute)
        if name == "xpath" and attr:
            pass
        elif name == "XPath":
            pass
        elif name in ("find", "findall", "iterfind", "findtext") and attr and xml_file:
            pass
        else:
            continue
        arg = py_arg(node, 0, "path")
        if arg is None:
            continue
        expr = py_expr(arg, env)
        if not expr.composed:
            continue
        if name in ("find", "findall", "iterfind", "findtext") and not _XPATH_SHAPE.search(
            expr.literal
        ):
            continue
        yield Finding(
            f.path,
            node.lineno,
            f"XPath expression is built by string formatting ({_shown(expr.dynamic)}) for "
            f"{name}(): use a variable or a precompiled expression",
        )


def _xpath_js(f: SourceFile) -> Iterable[Finding]:
    assert f.lexed is not None
    imports = js_imports(f.lexed)
    info = JsInfo(f.lexed)
    for call in js_calls(f.lexed):
        qual = js_imported_qual(call.callee, imports)
        if qual not in _XPATH_JS and call.callee not in ("document.evaluate", "xmlDoc.evaluate"):
            continue
        found, _ = info.call_composed(call)
        if found:
            yield Finding(
                f.path,
                call.line,
                f"XPath expression is built by string formatting ({_shown(found[0].dynamic)}) "
                f"for {call.callee}(): use a variable or a precompiled expression",
            )


def _xpath(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            yield from _xpath_py(f)
        elif f.lexed is not None:
            yield from _xpath_js(f)


# ------------------------------------------------------------------------------ regex

_RE_FUNCS = frozenset(
    {"compile", "match", "search", "fullmatch", "sub", "subn", "split", "findall", "finditer"}
)


def _regex_py(f: SourceFile) -> Iterable[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    for node, env in py_walk(f.tree):
        if not isinstance(node, ast.Call):
            continue
        qual = py_imported_qual(node.func, imports)
        module, _, func = qual.rpartition(".")
        if module not in ("re", "regex") or func not in _RE_FUNCS:
            continue
        arg = py_arg(node, 0, "pattern")
        if arg is None:
            continue
        expr = py_expr(arg, env, _escapes_inside)
        if expr.composed:
            yield Finding(
                f.path,
                node.lineno,
                f"regular expression is built from a value ({_shown(expr.dynamic)}) that is not "
                f"passed through {module}.escape()",
            )


def _regex_js(f: SourceFile) -> Iterable[Finding]:
    assert f.lexed is not None
    info = JsInfo(f.lexed)
    for call in js_calls(f.lexed):
        if call.callee != "RegExp" or call.chained:
            continue
        spans = js_args(f.lexed.code, call.open)
        if not spans:
            continue
        expr = info.expr(*spans[0], _ESCAPE_JS_REGEX)
        if expr.composed:
            yield Finding(
                f.path,
                call.line,
                f"regular expression is built from a value ({_shown(expr.dynamic)}) that is not "
                "escaped",
            )


def _regex(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            yield from _regex_py(f)
        elif f.lexed is not None:
            yield from _regex_js(f)


# ------------------------------------------------------------------------------ LaTeX

_LATEX_FLAG = re.compile(r"^\s*-{1,2}(?:shell-escape|enable-write18)\s*$")
_LATEX_COMMAND = re.compile(
    r"(?i)\s*(?:\S*/)?(?:pdf|xe|lua|up|p)?(?:la)?tex(?:mk)?\b[^\n]*"
    r"\s-{1,2}(?:shell-escape|enable-write18)\b"
)


def _latex_text(value: str) -> bool:
    return bool(_LATEX_FLAG.match(value) or _LATEX_COMMAND.match(value))


def _latex(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            skip = {
                id(n.value)
                for n in ast.walk(f.tree)
                if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)
            }
            for node in ast.walk(f.tree):
                if (
                    isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and id(node) not in skip
                    and _latex_text(node.value)
                ):
                    yield Finding(
                        f.path,
                        node.lineno,
                        "a LaTeX processor is started with shell escape enabled "
                        "(--shell-escape or --enable-write18)",
                    )
        elif f.lexed is not None:
            for lit in f.lexed.strings:
                if lit.kind != "regex" and _latex_text(lit.value):
                    yield Finding(
                        f.path,
                        lit.line,
                        "a LaTeX processor is started with shell escape enabled "
                        "(--shell-escape or --enable-write18)",
                    )


# ------------------------------------------------------------------------------ template engines

_TEMPLATE_PY = frozenset(
    {
        "jinja2.Template", "jinja2.environment.Template", "flask.render_template_string",
        "quart.render_template_string", "mako.template.Template", "django.template.Template",
        "tornado.template.Template", "mako.Template",
    }
)  # fmt: skip
_TEMPLATE_PY_ROOTS = frozenset({"jinja2", "mako", "django", "tornado"})
_TEMPLATE_JS = frozenset(
    {
        "ejs.render", "ejs.compile", "handlebars.compile", "pug.render", "pug.compile",
        "nunjucks.renderString", "lodash.template", "underscore.template", "dot.template",
        "doT.template",
    }
)  # fmt: skip
_REQUEST_JS = re.compile(r"\breq(?:uest)?\s*\.\s*(?:body|query|params|headers|cookies)\b")


def _from_request_py(node: ast.expr) -> bool:
    return any(
        isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "request"
        for n in ast.walk(node)
    )


def _template_py(f: SourceFile) -> Iterable[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    jinja_like = bool(_roots(imports) & _TEMPLATE_PY_ROOTS)
    for node, env in py_walk(f.tree):
        if not isinstance(node, ast.Call):
            continue
        qual = py_imported_qual(node.func, imports)
        name = py_last(node.func)
        if not (qual in _TEMPLATE_PY or (name == "from_string" and jinja_like)):
            continue
        arg = py_arg(node, 0, "source") or py_kwarg(node, "template_string")
        if arg is None:
            continue
        expr: PyExpr = py_expr(arg, env)
        if expr.composed or _from_request_py(arg):
            what = _shown(expr.dynamic) if expr.dynamic else _unparse(arg)
            yield Finding(
                f.path,
                node.lineno,
                f"template source is assembled from a value ({what}) and compiled by "
                f"{name}(): pass data to a fixed template instead",
            )


def _template_js(f: SourceFile) -> Iterable[Finding]:
    assert f.lexed is not None
    imports = js_imports(f.lexed)
    info = JsInfo(f.lexed)
    for call in js_calls(f.lexed):
        qual = js_imported_qual(call.callee, imports)
        if qual not in _TEMPLATE_JS or call.chained:
            continue
        spans = js_args(f.lexed.code, call.open)
        if not spans:
            continue
        expr = info.expr(*spans[0])
        text = info.text(*spans[0])
        if expr.composed or _REQUEST_JS.search(text):
            what = _shown(expr.dynamic) if expr.dynamic else text[:40]
            yield Finding(
                f.path,
                call.line,
                f"template source is assembled from a value ({what}) and compiled by "
                f"{call.callee}(): pass data to a fixed template instead",
            )


def _template(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            yield from _template_py(f)
        elif f.lexed is not None:
            yield from _template_js(f)


# ------------------------------------------------------------------------------ mail headers

_MAIL_HEADER = re.compile(
    r"(?im)(?:^|[\r\n])[ \t]*(?:to|from|cc|bcc|subject|reply-to|sender|mail[ ]from|rcpt[ ]to)"
    r"[ \t]*:"
)
_MAIL_PY_ROOTS = frozenset({"smtplib", "aiosmtplib", "email", "imaplib", "yagmail", "poplib"})
_MAIL_JS = frozenset({"nodemailer", "smtp-connection", "emailjs", "smtp-server"})
_MAIL_SAFE_PY = re.compile(r"(?i)formataddr|make_header|^header$|crlf|newline")
_MAIL_SAFE_JS = re.compile(
    r"(?:[\w$]+\s*\.\s*)*(?:formataddr|encodeHeader|stripCrlf|stripNewlines)\w*\s*\("
)


def _mail_safe_py(call: ast.Call) -> bool:
    return bool(_MAIL_SAFE_PY.search(py_last(call.func)))


def _mail_py(f: SourceFile) -> Iterable[Finding]:
    assert f.tree is not None
    imports = py_imports(f.tree)
    if not (_roots(imports) & _MAIL_PY_ROOTS):
        return
    covered: set[int] = set()
    for node, env in py_walk(f.tree):
        if id(node) in covered or not isinstance(node, (ast.JoinedStr, ast.BinOp, ast.Call)):
            continue
        if isinstance(node, ast.Call) and py_last(node.func) not in ("format", "format_map"):
            continue
        expr = py_expr(node, env, _mail_safe_py)
        if not expr.known:
            continue
        covered.update(id(n) for n in ast.walk(node))
        if expr.composed and _MAIL_HEADER.search(expr.literal):
            yield Finding(
                f.path,
                node.lineno,
                f"a mail header or SMTP command is built as text from a value "
                f"({_shown(expr.dynamic)}): a line break in it would add headers",
            )


def _mail_js(f: SourceFile) -> Iterable[Finding]:
    assert f.lexed is not None
    if not (js_modules(f.lexed) & _MAIL_JS):
        return
    info = JsInfo(f.lexed)
    for offset, expr in info.compositions(_MAIL_SAFE_JS):
        if expr.composed and _MAIL_HEADER.search(expr.literal):
            yield Finding(
                f.path,
                f.lexed.line_of(offset),
                f"a mail header or SMTP command is built as text from a value "
                f"({_shown(expr.dynamic)}): a line break in it would add headers",
            )


def _mail(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.tree is not None:
            yield from _mail_py(f)
        elif f.lexed is not None:
            yield from _mail_js(f)


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsainject.sql-built-by-string",
        title="SQL passed to a database call is not built by string formatting",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_sql,
        blind_spots=(
            "Reads files that import a known database library (Python and Node). Finds "
            "execute, query, raw and similar calls whose SQL text is an f-string, concatenation, "
            "% or .format result (also through a name assigned from one). It does not see SQL "
            "built in another function and passed in, ORM filters, stored procedures, "
            "NoSQL or GraphQL queries, other languages, or whether a flagged value is trusted."
        ),
        remedy="Pass values as bound parameters; build only fixed SQL text.",
    ),
    Rule(
        id="asvsainject.shell-command-built",
        title="Shell commands are constant strings, or arguments are passed as a list",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_shell,
        blind_spots=(
            "Finds os.system, os.popen, subprocess with shell=True and Node child_process "
            "exec or shell options whose command is not a constant string, and an sh -c list "
            "with a built command. It does not see a command assembled elsewhere and passed "
            "in as a list, quoting done with shlex, other languages, or other process libraries."
        ),
        remedy="Pass the program and its arguments as a list without a shell.",
    ),
    Rule(
        id="asvsainject.ldap-filter-built",
        title="LDAP filters and names built from values go through an escaping function",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_ldap,
        blind_spots=(
            "Reads files that import python-ldap, ldap3, bonsai or an ldap* package for Node. "
            "Flags search and bind style calls given a string built by formatting with no "
            "function whose name contains 'escape' around the values. It cannot tell an escape "
            "function from a look-alike, sees no filter built elsewhere, and reads no other "
            "language."
        ),
        remedy="Wrap each value in the library's filter or DN escape function.",
    ),
    Rule(
        id="asvsainject.xpath-built-by-string",
        title="XPath expressions are not built by string formatting",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_xpath,
        blind_spots=(
            "Finds lxml xpath() and XPath(), ElementTree find calls with a path shape, and "
            "Node xpath library calls given an expression built by formatting. A value placed "
            "through a variable (lxml $name) is not flagged. It does not see XQuery, an "
            "expression built elsewhere and passed in, or other languages."
        ),
        remedy="Pass values as XPath variables or use a precompiled expression.",
    ),
    Rule(
        id="asvsainject.regex-built-unescaped",
        title="Regular expressions built from values escape those values",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_regex,
        blind_spots=(
            "Finds re/regex calls and RegExp constructors whose pattern is an f-string, "
            "concatenation or format result with a dynamic part not passed through a function "
            "named escape. A whole pattern that arrives in one variable is not flagged, a "
            "number interpolated into a quantifier is, and so is a pattern joined from a list of "
            "pieces escaped earlier. Other languages are not read."
        ),
        remedy="Escape every value placed in a pattern (re.escape, an escapeRegExp helper).",
    ),
    Rule(
        id="asvsainject.latex-shell-escape",
        title="LaTeX processors are not started with shell escape enabled",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_latex,
        blind_spots=(
            "Looks for the --shell-escape and --enable-write18 options as a separate string or "
            "inside a command string that names a TeX engine, in Python and JavaScript/"
            "TypeScript. It reads no Makefile, CI or config file, no other language, and says "
            "nothing about an allowlist of commands or about input filtering."
        ),
        remedy="Run the TeX engine without shell escape and restrict the allowed commands.",
    ),
    Rule(
        id="asvsainject.template-from-string",
        title="Template source is not assembled from values before it is compiled",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_template,
        blind_spots=(
            "Finds Jinja2, Mako, Django, Tornado, EJS, Handlebars, Pug, Nunjucks and lodash "
            "template calls whose source is built by formatting or read straight from the "
            "request. A template string passed in from another function, a database or a file "
            "is not seen, and other template engines and languages are not read."
        ),
        remedy="Keep template text constant and pass user data as render variables.",
    ),
    Rule(
        id="asvsainject.mail-header-built",
        title="Mail headers and SMTP commands are not built as text from values",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_mail,
        blind_spots=(
            "Reads files that import smtplib, email, imaplib or nodemailer style packages and "
            "flags text such as 'To: ' + value or 'Subject: %s' % value. Header values set "
            "through a mail library's own API are not flagged, and a library that rejects line "
            "breaks is trusted. Other languages and mail through an API service are not read."
        ),
        remedy="Set headers through the mail library and reject line breaks in values.",
    ),
)
