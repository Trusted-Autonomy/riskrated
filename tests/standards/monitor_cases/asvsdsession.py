"""Cases for the `asvsdsession.*` rules. Every fixture is invented."""
# ruff: noqa: E501  (each fixture is a one-line source string; breaking it would hide the file layout)
from __future__ import annotations

from . import Case

GO = {"web/session.go": "package web\n\nfunc Logout() {}\n"}
OTHER = {"util.py": "import json\n\n\ndef load(text):\n    return json.loads(text)\n"}

RANDOMNESS = Case(
    violating=(
        (
            {
                "auth.py": "import random\nimport string\n\n\ndef new_sid():\n    return ''.join(random.choice(string.ascii_letters) for _ in range(32))\n"
            },
            "random.choice() is not a cryptographically secure source",
        ),
        (
            {
                "auth.py": "import random\n\n\ndef issue():\n    session_id = str(random.getrandbits(64))\n    return session_id\n"
            },
            "random.getrandbits() is not",
        ),
        (
            {
                "auth.py": "import secrets\n\n\ndef issue():\n    api_token = secrets.token_hex(8)\n    return api_token\n"
            },
            "token_hex(8) gives fewer than 128 bits",
        ),
        (
            {
                "auth.py": "import hashlib\nimport time\n\n\ndef issue():\n    csrf_token = hashlib.md5(str(time.time()).encode()).hexdigest()\n    return csrf_token\n"
            },
            "time.time() is not",
        ),
        (
            {
                "lib/auth.js": "exports.issue = () => {\n  const sessionId = Math.random().toString(36).slice(2);\n  return sessionId;\n};\n"
            },
            "Math.random() is not a cryptographically secure source",
        ),
        (
            {
                "lib/auth.ts": "import { randomBytes } from 'crypto';\nexport function newToken(): string {\n  const token = randomBytes(8).toString('hex');\n  return token;\n}\n"
            },
            "randomBytes(8) gives fewer than 128 bits",
        ),
        (
            {
                "lib/auth.js": "function generateSessionId() {\n  return Math.random().toString(16);\n}\nmodule.exports = { generateSessionId };\n"
            },
            "in generateSessionId()",
        ),
    ),
    clean=(
        {"auth.py": "import secrets\n\n\ndef new_sid():\n    return secrets.token_urlsafe(32)\n"},
        {
            "auth.py": "import os\nimport random\n\n\ndef shuffle_deck(cards):\n    random.shuffle(cards)\n    return os.urandom(16).hex()\n"
        },
        {
            "auth.py": "import random\n\n\ndef pick_color():\n    color = random.choice(['red', 'blue'])\n    return color\n"
        },
        {
            "lib/auth.js": "const crypto = require('crypto');\nexports.issue = () => {\n  const sessionId = crypto.randomBytes(32).toString('hex');\n  return sessionId;\n};\n"
        },
        {
            "lib/jitter.js": "exports.delay = () => {\n  const retryDelay = Math.random() * 1000;\n  return retryDelay;\n};\n"
        },
        {
            "auth.py": "import random\n\n\ndef make_token_expiry():\n    token_ttl = 3600 + random.randint(0, 5)\n    return token_ttl\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "auth.py": "import secrets\n# session_id = str(random.random())\nDOC = 'token = random.choice(x)'\n\n\ndef new_sid():\n    return secrets.token_hex(16)\n"
            },
            "evidence",
        ),
        (
            {
                "lib/auth.js": "const crypto = require('crypto');\n// const sessionId = Math.random();\nconst note = 'sessionId = Math.random()';\nexports.s = () => crypto.randomBytes(16).toString('hex') + note;\n"
            },
            "evidence",
        ),
    ),
)

LOGIN = Case(
    violating=(
        (
            {
                "views.py": "from flask import session\n\n\ndef login(user):\n    session['user_id'] = user.id\n"
            },
            "without renewing the session",
        ),
        (
            {"views.py": "def sign_in(request, user):\n    request.session['user'] = user.pk\n"},
            "sign_in() stores who the user is",
        ),
        (
            {
                "routes.py": "from flask import Flask, session\n\napp = Flask(__name__)\n\n\n@app.route('/login', methods=['POST'])\ndef handle():\n    session['uid'] = 7\n    return 'ok'\n"
            },
            "handle() stores who the user is",
        ),
        (
            {
                "lib/app.js": "app.post('/login', async (req, res) => {\n  const user = await find(req.body);\n  req.session.userId = user.id;\n  res.sendStatus(204);\n});\n"
            },
            "without regenerating",
        ),
        (
            {
                "lib/auth.ts": "export function loginUser(req: Req, user: User) {\n  req.session.user = user.id;\n}\n"
            },
            "without regenerating",
        ),
    ),
    clean=(
        {
            "views.py": "from flask import session\n\n\ndef login(user):\n    session.clear()\n    session['user_id'] = user.id\n"
        },
        {
            "views.py": "from django.contrib.auth import login as auth_login\n\n\ndef login(request, user):\n    auth_login(request, user)\n    request.session['user'] = user.pk\n"
        },
        {
            "views.py": "from flask import session\n\n\ndef update_theme(color):\n    session['theme'] = color\n"
        },
        {
            "lib/app.js": "app.post('/login', (req, res) => {\n  req.session.regenerate((err) => {\n    req.session.userId = 1;\n    res.end();\n  });\n});\n"
        },
        {
            "lib/app.js": "app.get('/theme', (req, res) => {\n  req.session.theme = 'dark';\n  res.end();\n});\n",
            **OTHER,
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "views.py": "from flask import session\n\n\ndef login(user):\n    # session['user_id'] = user.id without clearing\n    note = \"session['user_id'] = 1\"\n    return note\n"
            },
            "evidence",
        ),
        (
            {
                "lib/app.js": "app.post('/login', (req, res) => {\n  // req.session.userId = 5;\n  const n = 'req.session.userId = 5';\n  res.send(n);\n});\n"
            },
            "evidence",
        ),
    ),
)

LOGOUT = Case(
    violating=(
        (
            {
                "views.py": "def logout(response):\n    response.delete_cookie('sid')\n    return response\n"
            },
            "logout() does not end the session on the server",
        ),
        (
            {
                "views.py": "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.route('/signout')\ndef bye(response):\n    response.set_cookie('sid', '', max_age=0)\n    return 'bye'\n"
            },
            "bye() does not end the session",
        ),
        (
            {
                "lib/app.js": "app.post('/logout', (req, res) => {\n  res.clearCookie('sid');\n  res.sendStatus(204);\n});\n"
            },
            "logout handler does not end the session",
        ),
        (
            {
                "lib/app.ts": "export function signOut(req: Req, res: Res) {\n  res.clearCookie('sid');\n  res.end();\n}\n"
            },
            "logout handler does not end the session",
        ),
    ),
    clean=(
        {"views.py": "from flask import session\n\n\ndef logout():\n    session.clear()\n"},
        {
            "views.py": "def logout_view(request):\n    SESSIONS.delete(request.cookies['sid'])\n    return 'ok'\n"
        },
        {"views.py": "def logout(token):\n    revoke_token(token)\n"},
        {
            "lib/app.js": "app.post('/logout', (req, res) => {\n  req.session.destroy(() => res.sendStatus(204));\n});\n"
        },
        {
            "lib/app.js": "function logout(req, res) {\n  denylist.add(req.token);\n  res.end();\n}\nmodule.exports = { logout };\n"
        },
        {
            "views.py": "def logout_url():\n    return '/logout'\n\n\ndef logout_user_session(s):\n    s.flush()\n",
            **OTHER,
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "views.py": "def logout():\n    # session.clear() is done by the caller\n    return 'session.clear()'\n"
            },
            "finding",
        ),
        (
            {
                "lib/app.js": "app.post('/logout', (req, res) => {\n  // req.session.destroy();\n  res.send('req.session.destroy()');\n});\n"
            },
            "finding",
        ),
    ),
)

REAUTH = Case(
    violating=(
        (
            {
                "views.py": "def change_email(request):\n    request.user.email = request.POST['email']\n    request.user.save()\n"
            },
            "change_email() changes a sign-in or recovery detail",
        ),
        (
            {
                "views.py": "async def update_phone_number(user, number):\n    user.phone = number\n    await user.save()\n"
            },
            "update_phone_number()",
        ),
        (
            {"views.py": "def disable_mfa(user):\n    user.totp_secret = None\n    user.save()\n"},
            "disable_mfa()",
        ),
        (
            {
                "lib/acct.js": "async function changeEmail(req, res) {\n  await db.users.update(req.user.id, { email: req.body.email });\n  res.end();\n}\n"
            },
            "changeEmail changes a sign-in",
        ),
        (
            {
                "lib/acct.ts": "router.put('/account/change-email', async (req, res) => {\n  await save(req.body.email);\n  res.end();\n});\n"
            },
            "/account/change-email changes",
        ),
    ),
    clean=(
        {
            "views.py": "def change_email(request):\n    if not request.user.check_password(request.POST['current_password']):\n        raise PermissionError\n    request.user.email = request.POST['email']\n"
        },
        {
            "views.py": "from flask_login import fresh_login_required\n\n\n@fresh_login_required\ndef update_phone(user, n):\n    user.phone = n\n"
        },
        {
            "views.py": "def disable_mfa(user, code):\n    verify_totp(user, code)\n    user.totp_secret = None\n"
        },
        {
            "lib/acct.js": "async function changeEmail(req, res) {\n  await verifyPassword(req.user, req.body.currentPassword);\n  await save(req.body.email);\n}\n"
        },
        {
            "views.py": "def update_email_preferences(user, flag):\n    user.mail_ok = flag\n\n\ndef change_phone(user, n, password):\n    check_password(user, password)\n    user.phone = n\n"
        },
        {
            "views.py": "def set_recovery_email(user, mail, request):\n    require_recent_login(request)\n    user.recovery = mail\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "views.py": 'def send_welcome(user):\n    # def change_email(request): would need a password\n    return "change_email"\n\n\ndef update_email_preferences(u):\n    u.ok = True\n'
            },
            "unavailable",
        ),
    ),
)

IDLE = Case(
    violating=(
        (
            {
                "app.py": "from flask import Flask, session\n\napp = Flask(__name__)\napp.config['SECRET_KEY'] = 'x'\n"
            },
            "idle or inactivity timeout",
        ),
        (
            {
                "app.js": "const session = require('express-session');\napp.use(session({ secret: 'x', cookie: { maxAge: 3600000 } }));\n"
            },
            "idle or inactivity timeout",
        ),
        (
            {
                "settings.py": "SESSION_ENGINE = 'django.contrib.sessions.backends.db'\nSESSION_COOKIE_AGE = 3600\n"
            },
            "idle or inactivity timeout",
        ),
    ),
    clean=(
        {
            "settings.py": "SESSION_ENGINE = 'x'\nSESSION_SAVE_EVERY_REQUEST = True\nSESSION_COOKIE_AGE = 900\n"
        },
        {
            "app.js": "const session = require('express-session');\napp.use(session({ secret: 'x', rolling: true, cookie: { maxAge: 900000 } }));\n"
        },
        {"app.py": "from flask import Flask, session\nIDLE_TIMEOUT = 900\n"},
        {
            "app.py": "from flask import session\n\n\ndef touch():\n    session['last_activity'] = 1\n",
            **OTHER,
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app.py": 'from flask import session\n# idle_timeout = 900 would be nice\nNOTE = \'rolling sessions\'\nDOC = """inactivity_timeout"""\n'
            },
            "finding",
        ),
    ),
)

ABSOLUTE = Case(
    violating=(
        (
            {"app.py": "from flask import Flask, session\n\napp = Flask(__name__)\n"},
            "absolute session lifetime",
        ),
        (
            {
                "app.js": "const session = require('express-session');\napp.use(session({ secret: 'x', resave: false }));\n"
            },
            "absolute session lifetime",
        ),
        (
            {"settings.py": "SESSION_ENGINE = 'django.contrib.sessions.backends.db'\n"},
            "absolute session lifetime",
        ),
    ),
    clean=(
        {
            "app.py": "from flask import Flask\nfrom datetime import timedelta\n\napp = Flask(__name__)\napp.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=8)\nfrom flask import session\n"
        },
        {
            "app.js": "const session = require('express-session');\napp.use(session({ secret: 'x', cookie: { maxAge: 28800000 } }));\n"
        },
        {"settings.py": "SESSION_ENGINE = 'x'\nSESSION_COOKIE_AGE = 28800\n"},
        {
            "app.ts": "import session from 'express-session';\nexport const opts = { cookie: { maxAge: 1000 * 60 } };\nexport const s = session;\n",
            **OTHER,
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app.py": "from flask import session\n# PERMANENT_SESSION_LIFETIME = 8h\nNOTE = 'SESSION_COOKIE_AGE'\n"
            },
            "finding",
        ),
    ),
)

CASES = {
    "asvsdsession.token-randomness": RANDOMNESS,
    "asvsdsession.login-renews-session": LOGIN,
    "asvsdsession.logout-ends-session": LOGOUT,
    "asvsdsession.sensitive-change-reauth": REAUTH,
    "asvsdsession.idle-timeout-set": IDLE,
    "asvsdsession.absolute-lifetime-set": ABSOLUTE,
}
