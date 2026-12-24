"""Cases for the `asvscpassword.*` rules."""

from __future__ import annotations

from . import Case

GO = {"main.go": "package main\n\nfunc main() {}\n"}
GATE_PY = (
    "import bcrypt\n\n\ndef hash_password(password):\n"
    "    return bcrypt.hashpw(password, bcrypt.gensalt())\n"
)
GATE_JS = "const bcrypt = require('bcrypt');\nexports.hashPassword = (p) => bcrypt.hash(p, 12);\n"

MIN_LENGTH = Case(
    violating=(
        (
            {
                "app/schemas.py": (
                    "from pydantic import BaseModel, Field\n\n\n"
                    "class Register(BaseModel):\n"
                    "    email: str = Field(min_length=3)\n"
                    "    password: str = Field(min_length=6)\n"
                )
            },
            "minimum length of 6",
        ),
        (
            {
                "site/settings.py": (
                    "AUTH_PASSWORD_VALIDATORS = [\n"
                    "    {\n"
                    "        'NAME': 'django.contrib.auth.password_validation."
                    "MinimumLengthValidator',\n"
                    "        'OPTIONS': {'min_length': 5},\n"
                    "    },\n"
                    "]\n"
                )
            },
            "minimum length of 5",
        ),
        (
            {
                "src/schema.js": (
                    "const schema = z.object({\n"
                    "  email: z.string().email(),\n"
                    "  password: z.string().min(6),\n"
                    "});\n"
                )
            },
            "minimum length of 6",
        ),
        (
            {
                "src/signup.ts": (
                    "export function check(req: Request) {\n"
                    "  if (req.body.password.length < 7) throw new Error('short');\n"
                    "}\n"
                )
            },
            "minimum length of 7",
        ),
    ),
    clean=(
        {
            "app/check.py": (
                "def register(password):\n    if len(password) < 8:\n        raise ValueError\n"
            )
        },
        {
            "src/routes.js": (
                "app.post('/signup', body('password').isLength({ min: 12 }), handler);\n"
            )
        },
        {
            "site/settings.py": (
                "AUTH_PASSWORD_VALIDATORS = [\n"
                "    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'},\n"
                "]\n"
            )
        },
        {
            "app/schemas.py": (
                "from pydantic import BaseModel, Field\n\n\n"
                "class Register(BaseModel):\n"
                "    nickname: str = Field(min_length=2)\n"
                "    password: str = Field(min_length=15)\n"
            )
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/check.py": (
                    "# password min_length=4 was the old value\n"
                    "MSG = 'len(password) < 4 is rejected'\n"
                    "def register(password):\n"
                    "    if len(password) < 10:\n"
                    "        raise ValueError\n"
                )
            },
            "evidence",
        ),
        (
            {
                "src/signup.js": (
                    "// if (password.length < 3) reject\n"
                    "const note = 'password: z.string().min(2)';\n"
                    "app.post('/s', body('password').isLength({ min: 10 }), h);\n"
                )
            },
            "evidence",
        ),
    ),
)

MAX_LENGTH = Case(
    violating=(
        (
            {
                "app/check.py": (
                    "def register(password):\n    if len(password) > 20:\n"
                    "        raise ValueError\n"
                )
            },
            "maximum length of 20",
        ),
        (
            {
                "app/schemas.py": (
                    "from pydantic import BaseModel, Field\n\n\n"
                    "class Register(BaseModel):\n"
                    "    password: str = Field(max_length=32)\n"
                )
            },
            "maximum length of 32",
        ),
        (
            {"src/form.js": "const rules = { passwordField: { maxLength: 16 } };\n"},
            "maximum length of 16",
        ),
        (
            {"src/schema.ts": "export const s = z.object({ password: z.string().max(30) });\n"},
            "maximum length of 30",
        ),
    ),
    clean=(
        {"app/auth.py": GATE_PY},
        {
            "app/check.py": GATE_PY + "\n\ndef register(password):\n    if len(password) > 1024:\n"
            "        raise ValueError\n"
        },
        {
            "src/routes.js": GATE_JS
            + "app.post('/s', body('password').isLength({ min: 12, max: 128 }), h);\n"
        },
        {
            "app/schemas.py": GATE_PY
            + (
                "from pydantic import BaseModel, Field\n\n\n"
                "class Register(BaseModel):\n"
                "    nickname: str = Field(max_length=20)\n"
                "    password: str = Field(max_length=128)\n"
            )
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/auth.py": (
                    GATE_PY + "# if len(password) > 20: reject (removed)\n"
                    "NOTE = 'password max_length=16'\n"
                )
            },
            "evidence",
        ),
        (
            {
                "src/f.js": GATE_JS
                + '// password maxLength: 12\nconst n = "password.length > 10";\n'
            },
            "evidence",
        ),
    ),
)

COMPOSITION = Case(
    violating=(
        (
            {
                "app/policy.py": (
                    "import re\n\n\n"
                    "def check_password(password):\n"
                    "    return bool(re.search(r'[A-Z]', password)) and "
                    "any(c.isdigit() for c in password)\n"
                )
            },
            "tested by class",
        ),
        (
            {
                "app/policy.py": (
                    "import re\n"
                    "STRONG = re.compile(r'^(?=.*[a-z])(?=.*\\d).{8,}$')\n"
                    "def check_password(password):\n    return True\n"
                )
            },
            "lookahead",
        ),
        (
            {
                "app/policy.py": (
                    "import string\n\n\n"
                    "def validate_password(self, value):\n"
                    "    if not any(ch in string.punctuation for ch in value):\n"
                    "        raise ValueError\n"
                )
            },
            "tested by class",
        ),
        (
            {
                "src/policy.js": (
                    "function validatePassword(password) {\n"
                    "  return /[A-Z]/.test(password) && /\\d/.test(password);\n"
                    "}\n"
                )
            },
            "character class",
        ),
        (
            {
                "src/schema.js": (
                    "const p = Joi.string().pattern(/^(?=.*[A-Z])(?=.*[0-9]).{8,}$/);\n"
                    "function hashPassword(x) { return x; }\n"
                )
            },
            "lookahead",
        ),
    ),
    clean=(
        {
            "app/policy.py": (
                "import re\n\n\n"
                "def check_password_hash(stored, password):\n"
                "    return len(password) >= 8\n\n\n"
                "def slug(username):\n"
                "    return re.match(r'^[a-z0-9_]+$', username)\n"
            )
        },
        {"src/policy.js": "function hashPassword(x) { return /^[a-z]+$/.test(username); }\n"},
        {"app/auth.py": GATE_PY},
        {
            "app/policy.py": (
                "def check_password_hash(p):\n"
                "    '''Not like (?=.*[A-Z])(?=.*\\\\d) rules.'''\n"
                "    return 1\n"
            )
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/policy.py": (
                    GATE_PY + "# password must match (?=.*[A-Z])(?=.*[a-z]) once\n"
                    "# if not re.search(r'[A-Z]', password): reject\n"
                )
            },
            "evidence",
        ),
        (
            {
                "src/policy.js": (
                    GATE_JS + "// validatePassword: /[A-Z]/.test(password)\n"
                    "const old = 'old rule /[0-9]/.test(password)';\n"
                )
            },
            "evidence",
        ),
    ),
)

NO_EXPIRY = Case(
    violating=(
        ({"app/config.py": GATE_PY + "PASSWORD_MAX_AGE = 90\n"}, "PASSWORD_MAX_AGE"),
        ({"src/user.js": GATE_JS + "user.passwordExpiresAt = Date.now();\n"}, "passwordExpiresAt"),
        (
            {"app/policy.py": GATE_PY + "\n\ndef password_expired(user):\n    return True\n"},
            "password_expired",
        ),
        (
            {"src/model.ts": GATE_JS + "export const passwordRotationDays = 60;\n"},
            "passwordRotationDays",
        ),
    ),
    clean=(
        {"app/auth.py": GATE_PY},
        {"app/config.py": GATE_PY + "PASSWORD_RESET_TIMEOUT = 3600\nreset_password_expires = 1\n"},
        {"src/user.js": GATE_JS + "const lastPasswordChange = user.password_changed_at;\n"},
        {"app/model.py": GATE_PY + "must_change_password = True\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/auth.py": GATE_PY
                + "# PASSWORD_MAX_AGE = 90 (removed)\nNOTE = 'the password expires at midnight'\n"
            },
            "evidence",
        ),
        (
            {
                "src/user.js": GATE_JS
                + "// user.passwordExpiresAt = 1\nconst s = 'password rotation';\n"
            },
            "evidence",
        ),
    ),
)

UNALTERED = Case(
    violating=(
        (
            {
                "app/login.py": (
                    GATE_PY + "\n\ndef login(request):\n"
                    "    password = request.form['password'].strip()\n    return password\n"
                )
            },
            ".strip()",
        ),
        (
            {
                "app/login.py": (
                    GATE_PY
                    + "\n\ndef login(form):\n    pw = form.password.data.lower()\n    return pw\n"
                )
            },
            ".lower()",
        ),
        (
            {"app/auth.py": "def hash_password(password):\n    return digest(password[:32])\n"},
            "cut to a length",
        ),
        (
            {
                "src/login.js": (
                    GATE_JS + "async function login(req) {\n"
                    "  const password = (req.body.password || '').trim();\n  return password;\n}\n"
                )
            },
            ".trim()",
        ),
        (
            {
                "src/login.js": (
                    GATE_JS + "function login(req) {\n"
                    "  const password = req.body.password.toLowerCase();\n  return password;\n}\n"
                )
            },
            ".toLowerCase()",
        ),
    ),
    clean=(
        {"app/auth.py": GATE_PY},
        {
            "app/login.py": (
                GATE_PY + "\n\ndef login(request):\n"
                "    name = request.form['username'].strip()\n"
                "    return bcrypt.checkpw(request.form['password'].encode(), stored)\n"
            )
        },
        {
            "app/config.py": (
                GATE_PY + "import os\nDB_PASSWORD = os.environ['DB_PASSWORD'].strip()\n"
            )
        },
        {
            "src/login.js": (
                GATE_JS + "function login(req) {\n"
                "  const user = req.body.username.trim();\n"
                "  return bcrypt.compare(req.body.password, hash);\n}\n"
            )
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/auth.py": GATE_PY
                + "# password = form.password.strip()\nS = 'password.lower()'\n"
            },
            "evidence",
        ),
        (
            {
                "src/login.js": GATE_JS
                + "// req.body.password.trim()\nconst s = 'password.trim()';\n"
            },
            "evidence",
        ),
    ),
)

CHANGE_PRESENT = Case(
    violating=(
        ({"app/auth.py": GATE_PY}, "no function, route or framework view"),
        (
            {"src/auth.js": GATE_JS + "router.post('/login', loginHandler);\n"},
            "no function, route or framework view",
        ),
        (
            {
                "app/auth.py": (
                    GATE_PY + "\n\ndef login(request):\n    return check_password(request)\n"
                )
            },
            "no function, route or framework view",
        ),
    ),
    clean=(
        {"app/auth.py": GATE_PY + "\n\ndef change_password(user, old, new):\n    return 1\n"},
        {"src/auth.js": GATE_JS + "router.post('/account/change-password', h);\n"},
        {
            "site/urls.py": (
                "from django.urls import include, path\n"
                "import django.contrib.auth\n"
                "urlpatterns = [path('', include('django.contrib.auth.urls'))]\n"
            )
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/auth.py": GATE_PY
                + "# def change_password(user): pass\nS = 'the change_password page is missing'\n"
            },
            "finding",
        ),
        (
            {"src/auth.js": GATE_JS + "// router.post('/change-password', h);\n"},
            "finding",
        ),
    ),
)

CURRENT_REQUIRED = Case(
    violating=(
        (
            {
                "app/views.py": (
                    "@app.post('/change-password')\n"
                    "def change_password(payload):\n"
                    "    user.set_password(payload.new_password)\n"
                )
            },
            "change_password changes a password",
        ),
        (
            {
                "src/routes.js": (
                    "router.post('/change-password', async (req, res) => {\n"
                    "  const { newPassword } = req.body;\n"
                    "  await User.update({ password: newPassword });\n"
                    "  res.json({});\n});\n"
                )
            },
            "/change-password changes a password",
        ),
        (
            {
                "src/account.js": (
                    "async function changePassword(req, res) {\n"
                    "  const { newPassword } = req.body;\n"
                    "  res.json({});\n}\n"
                )
            },
            "changePassword changes a password",
        ),
    ),
    clean=(
        {
            "app/views.py": (
                "@app.post('/change-password')\n"
                "def change_password(payload):\n"
                "    if not check_password(payload.old_password):\n"
                "        return\n"
                "    user.set_password(payload.new_password)\n"
            )
        },
        {
            "src/routes.js": (
                "router.post('/change-password', async (req, res) => {\n"
                "  const { currentPassword, newPassword } = req.body;\n"
                "  res.json({});\n});\n"
            )
        },
        {
            "app/views.py": (
                "def change_password(request):\n"
                "    old = request.form['old_password']\n"
                "    return old\n"
            )
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/views.py": (
                    "@app.post('/change-password')\n"
                    "def change_password(payload):\n"
                    "    # check old_password first\n"
                    "    user.set_password(payload.new_password)\n"
                )
            },
            "finding",
        ),
        (
            {
                "src/routes.js": (
                    "router.post('/change-password', async (req, res) => {\n"
                    "  // currentPassword is checked upstream\n"
                    "  const { newPassword } = req.body;\n"
                    "  res.json({});\n});\n"
                )
            },
            "finding",
        ),
    ),
)

CASES = {
    "asvscpassword.min-length": MIN_LENGTH,
    "asvscpassword.max-length": MAX_LENGTH,
    "asvscpassword.no-composition-rules": COMPOSITION,
    "asvscpassword.no-expiry": NO_EXPIRY,
    "asvscpassword.unaltered": UNALTERED,
    "asvscpassword.change-function-present": CHANGE_PRESENT,
    "asvscpassword.current-password-required": CURRENT_REQUIRED,
}
