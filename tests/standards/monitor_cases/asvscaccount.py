"""Cases for the `asvscaccount.*` rules."""

from __future__ import annotations

from . import Case

GO = {"main.go": "package main\n\nfunc main() {}\n"}
GATE_PY = (
    "import bcrypt\n\n\ndef hash_password(password):\n"
    "    return bcrypt.hashpw(password, bcrypt.gensalt())\n"
)
GATE_JS = "const bcrypt = require('bcrypt');\nexports.hashPassword = (p) => bcrypt.hash(p, 12);\n"

WELL_KNOWN = Case(
    violating=(
        (
            {
                "app/seed.py": (
                    "def seed():\n    User.objects.create_superuser('admin', 'a@x.org', 'pw')\n"
                )
            },
            "creates the account 'admin'",
        ),
        (
            {"app/seed.py": "USERS = [{'username': 'root', 'password': 'toor'}]\n"},
            "well-known username 'root'",
        ),
        (
            {
                "app/seed.py": (
                    "def seed(db):\n    db.add(User(username='administrator', password_hash=h))\n"
                )
            },
            "well-known username 'administrator'",
        ),
        (
            {"src/seed.js": "await User.create({ username: 'admin', password: hash });\n"},
            "well-known username 'admin'",
        ),
        ({"src/seed.ts": "createUser('sa', 'x');\n"}, "creates the account 'sa'"),
    ),
    clean=(
        {
            "app/seed.py": (
                "def f(user):\n    if user.username == 'admin':\n        return 1\n"
                "USERS = [{'username': 'alice', 'password': 'x'}]\n"
            )
        },
        {"src/seed.js": "const u = { username: 'alice', password: pw };\n"},
        {
            "app/install.py": (
                "def first_admin(name, password):\n    return create_user(name, password)\n"
            )
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/seed.js": (
                    "// createUser('admin', 'x')\n"
                    "const s = \"{ username: 'admin', password: 'x' }\";\n"
                    "const u = { username: 'alice', password: x };\n"
                )
            },
            "evidence",
        ),
        (
            {
                "app/seed.py": (
                    "# User(username='root', password='x')\n"
                    "DOC = \"create_superuser('admin', 'a', 'b')\"\n"
                    "x = 1\n"
                )
            },
            "evidence",
        ),
    ),
)

EMAIL = Case(
    violating=(
        ({"app/mfa.py": "def send_email_otp(user):\n    pass\n"}, "send_email_otp"),
        ({"src/auth.js": "function sendMagicLink(email) {}\n"}, "sendMagicLink"),
        ({"app/mfa.py": "def send_otp_email(u):\n    pass\n"}, "send_otp_email"),
        ({"src/mfa.ts": "export const emailMfa = true;\n"}, "emailMfa"),
    ),
    clean=(
        {
            "app/mail.py": (
                "def send_verification_email(u):\n    pass\n"
                "def send_password_reset_email(u):\n    pass\n"
            )
        },
        {"src/auth.js": "function sendWelcomeEmail(user) {}\nfunction verifyTotp(code) {}\n"},
        {
            "app/mfa.py": (
                "import pyotp\ndef check_totp(secret, code):\n"
                "    return pyotp.TOTP(secret).verify(code)\n"
            )
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/mfa.py": (
                    "# def send_email_otp(user): pass\nDOC = 'send email otp to the user'\nx = 1\n"
                )
            },
            "evidence",
        ),
        (
            {"src/auth.js": "// sendMagicLink(email)\nconst s = 'send a magic link by mail';\n"},
            "evidence",
        ),
    ),
)

ENUMERATION = Case(
    violating=(
        (
            {
                "app/views.py": (
                    "@app.post('/login')\n"
                    "def login(request):\n"
                    "    user = find(request.form['email'])\n"
                    "    if not user:\n"
                    "        return 'User not found', 404\n"
                    "    return 'ok'\n"
                )
            },
            "'User not found'",
        ),
        (
            {
                "app/views.py": (
                    "@app.post('/login')\n"
                    "def login(request):\n"
                    "    if not ok:\n        return 'Wrong password', 401\n"
                )
            },
            "'Wrong password'",
        ),
        (
            {
                "src/routes.js": (
                    "app.post('/login', async (req, res) => {\n"
                    "  if (!u) return res.status(404).json({ error: 'No such user' });\n"
                    "});\n"
                )
            },
            "'No such user'",
        ),
        (
            {
                "src/routes.ts": (
                    "app.post('/forgot-password', async (req, res) => {\n"
                    "  if (!u) return res.json({ error: 'Email not found' });\n"
                    "});\n"
                )
            },
            "'Email not found'",
        ),
    ),
    clean=(
        {
            "app/views.py": (
                "@app.post('/login')\ndef login(request):\n"
                "    return 'Invalid username or password', 401\n"
            )
        },
        {
            "src/routes.js": (
                "app.post('/login', (req, res) => {\n"
                "  res.status(401).json({ error: 'Invalid credentials' });\n});\n"
            )
        },
        {
            "src/routes.js": (
                "app.post('/forgot-password', (req, res) => {\n"
                "  res.json({ message: 'If the address is known, we sent a link.' });\n});\n"
            )
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "src/routes.js": (
                    "app.post('/login', (req, res) => {\n"
                    "  // user not found\n"
                    "  res.status(401).json({ error: 'Invalid credentials' });\n});\n"
                )
            },
            "evidence",
        ),
        (
            {
                "app/views.py": (
                    "@app.post('/login')\n"
                    "def login(request):\n"
                    "    # return 'Wrong password'\n"
                    "    return 'Invalid username or password', 401\n"
                )
            },
            "evidence",
        ),
    ),
)

HINTS = Case(
    violating=(
        ({"app/models.py": "class User:\n    password_hint = Column(String)\n"}, "password_hint"),
        ({"src/signup.js": "const securityQuestions = ['Pet?'];\n"}, "securityQuestions"),
        ({"app/forms.py": "FIELDS = {'security_answer': 'a'}\n"}, "security_answer"),
        ({"src/model.ts": "interface U { passwordHint?: string }\n"}, "passwordHint"),
    ),
    clean=(
        {"app/models.py": "class User:\n    email = Column(String)\n    type_hint = 1\n"},
        {"src/signup.js": "const hint = 'use a long phrase';\nconst questions = [];\n"},
        {"app/forms.py": "def f(x: int) -> None:\n    return None\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {"app/models.py": "# password_hint is gone\nDOC = 'no password hint here'\nx = 1\n"},
            "evidence",
        ),
        (
            {"src/signup.js": "// securityQuestions removed\nconst s = 'security answer text';\n"},
            "evidence",
        ),
    ),
)

ADMIN = Case(
    violating=(
        (
            {
                "app/admin.py": GATE_PY
                + (
                    "\n\n@app.post('/admin/users/{id}/password')\n"
                    "def admin_set_password(id, payload):\n"
                    "    user.set_password(payload.new_password)\n"
                )
            },
            "admin_set_password",
        ),
        (
            {
                "src/admin.js": GATE_JS
                + (
                    "router.put('/admin/users/:id/password', async (req, res) => {\n"
                    "  const { password } = req.body;\n"
                    "});\n"
                )
            },
            "/admin/users/:id/password",
        ),
        (
            {
                "app/admin.py": GATE_PY
                + "\n\ndef staff_change_password(request, user_id, new_password):\n    return 1\n"
            },
            "staff_change_password",
        ),
    ),
    clean=(
        {
            "app/admin.py": GATE_PY
            + (
                "\n\n@app.post('/admin/users/{id}/password-reset')\n"
                "def admin_send_password_reset(id, request):\n    send_link(id)\n"
            )
        },
        {"app/account.py": GATE_PY + "\n\ndef change_password(user, password):\n    return 1\n"},
        {
            "src/admin.js": GATE_JS
            + "router.post('/admin/users/:id/disable', (req, res) => { res.json({}); });\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/admin.py": GATE_PY
                + "# def admin_set_password(id, payload): pass\nDOC = 'admin set password'\n"
            },
            "evidence",
        ),
        (
            {"src/admin.js": GATE_JS + "// router.put('/admin/users/:id/password', h);\n"},
            "evidence",
        ),
    ),
)

CASES = {
    "asvscaccount.no-wellknown-in-code": WELL_KNOWN,
    "asvscaccount.no-email-factor": EMAIL,
    "asvscaccount.no-enumerating-messages": ENUMERATION,
    "asvscaccount.no-hints-or-questions": HINTS,
    "asvscaccount.admin-cannot-set-password": ADMIN,
}
