"""Cases for the `asvsglog.*` rules."""

from __future__ import annotations

from . import Case

GO = {"main.go": 'package main\n\nfunc f() { log.Println("x") }\n'}


def py(*lines: str, path: str = "app/mod.py") -> dict[str, str]:
    return {path: "\n".join(lines) + "\n"}


def js(*lines: str, path: str = "lib/mod.js") -> dict[str, str]:
    return {path: "\n".join(lines) + "\n"}


SENSITIVE = Case(
    violating=(
        (
            py("def f(user, password):", "    logger.info('login %s %s', user, password)"),
            "password",
        ),
        (py("def f(api_key):", "    logging.debug(f'calling with {api_key}')"), "api_key"),
        (
            py("def f(cfg):", "    log.warning('cfg', extra={'client_secret': cfg.s})"),
            "client_secret",
        ),
        (py("def f(r):", "    logger.info('hdr %s', request.headers)"), "request.headers"),
        (js("function f(u, token) {", "  logger.info('auth', u, token);", "}"), "token"),
        (js("const f = (req) => { console.log(req.body.password); };"), "password"),
        (
            js(
                "export function f(card) { console.log(`card ${card.cardNumber}`); }",
                path="lib/m.ts",
            ),
            "cardNumber",
        ),
    ),
    clean=(
        py("def f(user):", "    logger.info('login ok for %s', user)"),
        py("def f(password):", "    logger.info('password length %d', len(password))"),
        py("def f(token):", "    logger.info('token %s', mask(token))"),
        py(
            "def f(token_count, has_password):",
            "    logger.info('%s %s', token_count, has_password)",
        ),
        py("def f(password):", "    check(password)"),
        js("function f(u) { logger.info('login ok', u.id); }"),
        js("function f(t) { console.log('token', redact(t)); }"),
    ),
    unsupported=GO,
    masked=(
        (
            py(
                '"""Do not log the password."""',
                "# logger.info(password)",
                "NOTE = 'logger.info(token)'",
            ),
            "evidence",
        ),
        (js("// console.log(password)", "const note = 'logger.info(token)';"), "evidence"),
    ),
)

INJECTION = Case(
    violating=(
        (py("def f():", "    logger.info(f'search {request.args[\"q\"]}')"), "without encoding"),
        (py("def f():", "    logger.info('search %s', request.args.get('q'))"), "without encoding"),
        (
            py("def f():", "    q = request.form['q']", "    logger.warning('bad query ' + q)"),
            "without encoding",
        ),
        (
            js("app.get('/', (req, res) => {", "  console.log(`q=${req.query.q}`);", "});"),
            "without encoding",
        ),
        (
            js("function f(req) { logger.info('user ' + req.body.name); }"),
            "without encoding",
        ),
    ),
    clean=(
        py("def f():", "    logger.info('search %r', request.args.get('q'))"),
        py("def f():", "    logger.info(f'search {request.args[\"q\"]!r}')"),
        py("def f():", "    logger.info('search %s', json.dumps(request.args.get('q')))"),
        py("def f(q):", "    logger.info('search %s', q)"),
        py("def f():", "    logger.info('page %d', request.args.get('p'))"),
        js("function f(req) { console.log(req.query); }"),
        js("function f(req) { logger.info(`q=${JSON.stringify(req.query.q)}`); }"),
    ),
    unsupported=GO,
    masked=(
        (
            py("# logger.info(f'x {request.args}')", "NOTE = \"logger.info('%s', request.form)\""),
            "evidence",
        ),
        (
            js("// console.log(`${req.query.q}`)", "const s = 'logger.info(req.body + 1)';"),
            "evidence",
        ),
    ),
)

AUTH = Case(
    violating=(
        (
            py(
                "def login(user, pw):",
                "    if check_password_hash(user.hash, pw):",
                "        return True",
                "    return False",
            ),
            "checks credentials",
        ),
        (
            py(
                "def signin(request):",
                "    u = authenticate(username=request.POST['u'], password=request.POST['p'])",
                "    return u",
            ),
            "checks credentials",
        ),
        (
            py("def v(ph, h, pw):", "    return ph.verify(h, pw)"),
            "checks credentials",
        ),
        (
            js(
                "async function login(req, res) {",
                "  const ok = await bcrypt.compare(req.body.pw, user.hash);",
                "  res.json({ ok });",
                "}",
            ),
            "checks credentials",
        ),
        (
            js(
                "const handler = (req, res) => {",
                "  passport.authenticate('local')(req, res);",
                "};",
            ),
            "checks credentials",
        ),
    ),
    clean=(
        py(
            "def login(user, pw):",
            "    ok = check_password_hash(user.hash, pw)",
            "    logger.info('login %s %s', user.name, ok)",
            "    return ok",
        ),
        py(
            "def login(user, pw):",
            "    ok = verify_password(user, pw)",
            "    audit_event('login', user, ok)",
            "    return ok",
        ),
        py("def check_password(self, raw):", "    return check_password_hash(self.hash, raw)"),
        py("def home():", "    return 'hello'"),
        js(
            "async function login(req, res) {",
            "  const ok = await bcrypt.compare(req.body.pw, user.hash);",
            "  logger.info('login', { ok });",
            "  res.json({ ok });",
            "}",
        ),
    ),
    unsupported=GO,
    masked=(
        (
            py(
                "def f():",
                "    # check_password(user, pw)",
                "    s = 'authenticate(u, p)'",
                "    return s",
            ),
            "evidence",
        ),
        (
            js(
                "function f() {",
                "  // bcrypt.compare(a, b)",
                "  return 'passport.authenticate(';",
                "}",
            ),
            "evidence",
        ),
    ),
)

DENIAL = Case(
    violating=(
        (
            py("def view(user):", "    if not user.is_admin:", "        raise PermissionDenied()"),
            "denies access",
        ),
        (
            py("def view(user):", "    if not user.ok:", "        abort(403)", "    return 'x'"),
            "denies access",
        ),
        (
            py("def view(user):", "    if not user.ok:", "        return 'no', 403"),
            "denies access",
        ),
        (
            py(
                "def view(user):",
                "    if not user.ok:",
                "        raise HTTPException(status_code=403, detail='no')",
            ),
            "denies access",
        ),
        (
            js(
                "function guard(req, res, next) {",
                "  if (!req.user.admin) {",
                "    return res.status(403).send('no');",
                "  }",
                "  next();",
                "}",
            ),
            "denied here",
        ),
        (
            js("function g(req) {", "  if (!ok(req)) { throw new ForbiddenError('x'); }", "}"),
            "denied here",
        ),
    ),
    clean=(
        py(
            "def view(user):",
            "    if not user.is_admin:",
            "        logger.warning('denied %s', user)",
            "        raise PermissionDenied()",
        ),
        py(
            "def view(user):",
            "    if not user.ok:",
            "        audit_denied(user)",
            "        abort(403)",
        ),
        py("def view(user):", "    return 'ok'"),
        py("def view():", "    return 'x', 200"),
        py(
            "def view(user):",
            "    log.info('check %s', user)",
            "    if not user.ok:",
            "        abort(403)",
        ),
        js(
            "function guard(req, res, next) {",
            "  logger.info('check', req.user.id);",
            "  if (!req.user.admin) {",
            "    return res.status(403).send('no');",
            "  }",
            "  next();",
            "}",
        ),
        js(
            "function guard(req, res, next) {",
            "  if (!req.user.admin) {",
            "    logger.warn('denied', req.user.id);",
            "    return res.status(403).send('no');",
            "  }",
            "  next();",
            "}",
        ),
    ),
    unsupported=GO,
    masked=(
        (
            py(
                "def view():",
                "    # raise PermissionDenied()",
                "    s = 'abort(403)'",
                "    return s",
            ),
            "evidence",
        ),
        (
            js(
                "function g() {",
                "  // res.status(403).send('x')",
                "  return 'throw new ForbiddenError';",
                "}",
            ),
            "evidence",
        ),
    ),
)

SILENT = Case(
    violating=(
        (
            py("def f():", "    try:", "        run()", "    except Exception:", "        pass"),
            "swallows",
        ),
        (
            py("def f():", "    try:", "        run()", "    except:", "        return None"),
            "swallows",
        ),
        (
            py(
                "def f():",
                "    try:",
                "        run()",
                "    except (OSError, Exception) as e:",
                "        x = 1",
            ),
            "swallows",
        ),
        (js("function f() {", "  try { run(); } catch (e) { }", "}"), "swallows"),
        (js("function f() {", "  try { run(); } catch { return null; }", "}"), "swallows"),
        (js("function f() {", "  p.catch(() => {});", "}"), "discards"),
    ),
    clean=(
        py(
            "def f():",
            "    try:",
            "        run()",
            "    except Exception:",
            "        logger.exception('x')",
        ),
        py("def f():", "    try:", "        run()", "    except Exception:", "        raise"),
        py("def f():", "    try:", "        run()", "    except KeyError:", "        pass"),
        py(
            "def f():",
            "    try:",
            "        run()",
            "    except Exception as e:",
            "        return str(e)",
        ),
        js("function f() {", "  try { run(); } catch (e) { logger.error(e); }", "}"),
        js("function f() {", "  try { run(); } catch (e) { throw e; }", "}"),
        js("function f() {", "  try { run(); } catch (err) { return { error: err }; }", "}"),
    ),
    unsupported=GO,
    masked=(
        (py("# except Exception: pass", "NOTE = 'except: pass'"), "evidence"),
        (js("// catch (e) { }", "const s = 'catch (e) {}';"), "evidence"),
    ),
)

FAIL_OPEN = Case(
    violating=(
        (
            py(
                "def f(x):",
                "    try:",
                "        validate(x)",
                "    except ValueError:",
                "        pass",
                "    return save(x)",
            ),
            "continue",
        ),
        (
            py(
                "def f(t):",
                "    try:",
                "        verify_signature(t)",
                "    except Exception:",
                "        logger.warning('bad sig')",
                "    return use(t)",
            ),
            "continue",
        ),
        (
            py(
                "def f(u):",
                "    try:",
                "        authorize(u)",
                "    except Exception:",
                "        return True",
            ),
            "continue",
        ),
        (
            js(
                "function f(t) {",
                "  try { jwt.verify(t, key); } catch (e) { }",
                "  return go(t);",
                "}",
            ),
            "continue",
        ),
        (
            js(
                "function f(t) {",
                "  try { validateInput(t); } catch (e) { logger.warn('x'); }",
                "  save(t);",
                "}",
            ),
            "continue",
        ),
    ),
    clean=(
        py(
            "def f(x):",
            "    try:",
            "        validate(x)",
            "    except ValueError:",
            "        raise Denied()",
            "    return save(x)",
        ),
        py(
            "def f(x):",
            "    try:",
            "        validate(x)",
            "    except ValueError:",
            "        return False",
            "    return True",
        ),
        py(
            "def f(x):",
            "    try:",
            "        validate(x)",
            "    except ValueError as e:",
            "        errors.append(e)",
        ),
        py("def f(x):", "    try:", "        compute(x)", "    except ValueError:", "        pass"),
        js("function f(t) {", "  try { jwt.verify(t, key); } catch (e) { return deny(res); }", "}"),
        js("function f(t) {", "  try { validateInput(t); } catch (e) { throw e; }", "}"),
    ),
    unsupported=GO,
    masked=(
        (
            py(
                "# try: validate(x)",
                "# except Exception: pass",
                "NOTE = 'try: verify(x) except: pass'",
            ),
            "evidence",
        ),
        (
            js("// try { jwt.verify(t) } catch (e) { }", "const s = 'try { verify() } catch {}';"),
            "evidence",
        ),
    ),
)

LEAK = Case(
    violating=(
        (
            py(
                "def f():",
                "    try:",
                "        run()",
                "    except Exception as e:",
                "        return jsonify({'error': str(e)}), 500",
            ),
            "includes the exception",
        ),
        (
            py(
                "def f():",
                "    try:",
                "        run()",
                "    except Exception:",
                "        return traceback.format_exc()",
            ),
            "includes the exception",
        ),
        (
            py(
                "def f():",
                "    try:",
                "        run()",
                "    except ValueError as err:",
                "        raise HTTPException(status_code=400, detail=repr(err))",
            ),
            "includes the exception",
        ),
        (
            js(
                "app.use((err, req, res, next) => {",
                "  res.status(500).json({ error: err.stack });",
                "});",
            ),
            "includes the error",
        ),
        (
            js("function f(res) {", "  try { run(); } catch (e) { res.send(e.message); }", "}"),
            "includes the error",
        ),
    ),
    clean=(
        py(
            "def f():",
            "    try:",
            "        run()",
            "    except Exception:",
            "        logger.exception('failed')",
            "        return jsonify({'error': 'internal error'}), 500",
        ),
        py(
            "def f():",
            "    try:",
            "        run()",
            "    except Exception as e:",
            "        logger.error('failed %s', e)",
            "        return 'internal error', 500",
        ),
        py("def f(e):", "    return str(e)"),
        py(
            "def main():",
            "    try:",
            "        run()",
            "    except SystemExit as exc:",
            "        return exc.code",
        ),
        py(
            "def f():",
            "    try:",
            "        run()",
            "    except HttpError as exc:",
            "        return Response(exc.status, {'error': str(exc)})",
        ),
        js(
            "app.use((err, req, res, next) => {",
            "  logger.error(err);",
            "  res.status(500).json({ error: 'internal' });",
            "});",
        ),
        js("function f(res) {", "  res.send('ok');", "}"),
    ),
    unsupported=GO,
    masked=(
        (py("# return str(e)", "NOTE = 'jsonify(error=str(e))'"), "evidence"),
        (js("// res.send(err.stack)", "const s = 'res.json(err)';"), "evidence"),
    ),
)

LAST_RESORT = Case(
    violating=(
        (
            js(
                "const express = require('express');", "const app = express();", "app.listen(3000);"
            ),
            "no process-level or error-handling catch-all",
        ),
        (
            js(
                "import express from 'express';",
                "const app = express();",
                "process.on('uncaughtException', (e) => { shutdown(); });",
            ),
            "does not log",
        ),
        (
            js(
                "const express = require('express');",
                "app.use((err, req, res, next) => {",
                "  res.status(500).send('x');",
                "});",
            ),
            "does not log",
        ),
        (
            py(
                "from flask import Flask",
                "app = Flask(__name__)",
                "@app.errorhandler(Exception)",
                "def handle(e):",
                "    return 'error', 500",
            ),
            "does not log",
        ),
        (
            py(
                "import sys",
                "def hook(t, v, tb):",
                "    pass",
                "sys.excepthook = hook",
            ),
            "does not log",
        ),
    ),
    clean=(
        js(
            "const express = require('express');",
            "process.on('uncaughtException', (e) => { logger.error(e); });",
        ),
        js(
            "import express from 'express';",
            "app.use((err, req, res, next) => {",
            "  logger.error(err);",
            "  res.status(500).send('x');",
            "});",
        ),
        py(
            "from flask import Flask",
            "@app.errorhandler(Exception)",
            "def handle(e):",
            "    logger.exception('unhandled')",
            "    return 'error', 500",
        ),
        py(
            "import sys",
            "def hook(t, v, tb):",
            "    logging.critical('crash', exc_info=(t, v, tb))",
            "sys.excepthook = hook",
        ),
    ),
    unsupported=GO,
    masked=(
        (
            js(
                "// process.on('uncaughtException', () => {});",
                "const s = 'app.use((err, req, res, next) => {})';",
            ),
            "unavailable",
        ),
        (
            py("# @app.errorhandler(Exception)", "NOTE = 'sys.excepthook = f'"),
            "unavailable",
        ),
    ),
)

FORMAT = Case(
    violating=(
        (py("import logging", "logging.basicConfig(level=logging.INFO)"), "no format"),
        (py("import logging", "logging.basicConfig(format='%(message)s')"), "no timestamp"),
        (
            py("import logging", "h = logging.Formatter('%(levelname)s %(message)s')"),
            "no timestamp",
        ),
        (
            py("import logging", "logging.basicConfig(format='%(asctime)s %(message)s')"),
            "says when but not where",
        ),
        (
            py("CFG = {'formatters': {'d': {'format': '%(levelname)s %(message)s'}}}"),
            "no timestamp",
        ),
        (
            js(
                "const winston = require('winston');",
                "const l = winston.createLogger({ level: 'info' });",
            ),
            "no timestamp",
        ),
        (
            js("const pino = require('pino');", "const l = pino({ timestamp: false });"),
            "timestamp: false",
        ),
    ),
    clean=(
        py("import logging", "logging.basicConfig(format='%(asctime)s %(name)s %(message)s')"),
        py(
            "import logging",
            "f = logging.Formatter('%(asctime)s %(module)s %(levelname)s %(message)s')",
        ),
        py("import structlog", "logging.basicConfig(level=1)"),
        py("import logging", "logging.basicConfig(handlers=[h])"),
        js(
            "const winston = require('winston');",
            "const l = winston.createLogger({ format: winston.format.combine(winston.format.timestamp(), winston.format.json()) });",  # noqa: E501
        ),
        js("const pino = require('pino');", "const l = pino({ level: 'info' });", "l.info('x');"),
    ),
    unsupported=GO,
    masked=(
        (
            py(
                "import logging",
                "# logging.basicConfig(level=1)",
                "NOTE = 'logging.Formatter(\"%(message)s\")'",
            ),
            "unavailable",
        ),
        (
            py(
                "import logging",
                "logging.basicConfig(format='%(asctime)s %(name)s %(message)s')",
                "# Formatter('%(message)s')",
            ),
            "evidence",
        ),
    ),
)

CASES = {
    "asvsglog.no-sensitive-values-logged": SENSITIVE,
    "asvsglog.request-data-encoded-in-logs": INJECTION,
    "asvsglog.auth-outcomes-logged": AUTH,
    "asvsglog.access-denials-logged": DENIAL,
    "asvsglog.errors-not-swallowed": SILENT,
    "asvsglog.checks-fail-closed": FAIL_OPEN,
    "asvsglog.no-internals-in-error-responses": LEAK,
    "asvsglog.last-resort-handler": LAST_RESORT,
    "asvsglog.log-format-has-timestamp": FORMAT,
}
