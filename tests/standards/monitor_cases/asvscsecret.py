"""Cases for the `asvscsecret.*` rules."""

from __future__ import annotations

from . import Case

GO = {"main.go": "package main\n\nfunc main() {}\n"}
SECURE_PY = (
    "import secrets\n\n\ndef new_token():\n    reset_token = secrets.token_urlsafe(32)\n"
    "    return reset_token\n"
)
SECURE_JS = (
    "const crypto = require('crypto');\n"
    "const resetToken = crypto.randomBytes(32).toString('hex');\n"
)

CSPRNG = Case(
    violating=(
        (
            {
                "app/tok.py": (
                    "import random\n\n\ndef make():\n"
                    "    reset_token = ''.join(random.choices('abcdef', k=20))\n"
                    "    return reset_token\n"
                )
            },
            "random.choices is not a cryptographic random source",
        ),
        (
            {
                "app/tok.py": (
                    "import random\n\n\ndef make():\n"
                    "    otp = str(random.randint(100000, 999999))\n    return otp\n"
                )
            },
            "random.randint is not a cryptographic random source",
        ),
        (
            {
                "src/tok.js": (
                    "function make() {\n"
                    "  const sessionToken = Math.random().toString(36);\n  return sessionToken;\n"
                    "}\n"
                )
            },
            "Math.random is not a cryptographic random source",
        ),
        (
            {
                "src/tok.ts": (
                    "export const apiKeySecret = () => Math.random().toString(16).slice(2);\n"
                )
            },
            "Math.random is not a cryptographic random source",
        ),
    ),
    clean=(
        {"app/tok.py": SECURE_PY},
        {"src/tok.js": SECURE_JS},
        {"app/tok.py": SECURE_PY + "import random\ncolour = random.choice(['red', 'blue'])\n"},
        {
            "src/tok.js": (
                "import { nanoid } from 'nanoid';\n"
                "const colour = Math.random();\nconst sessionToken = nanoid();\n"
            )
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/tok.py": SECURE_PY
                + "# reset_token = random.choice(x)\nDOC = 'otp = random.randint(1, 9)'\n"
            },
            "evidence",
        ),
        (
            {
                "src/tok.js": SECURE_JS
                + "// const sessionToken = Math.random()\nconst s = 'otp = Math.random() * 9';\n"
            },
            "evidence",
        ),
    ),
)

SIZE_ARGS = {"words": ["otp", "code"], "min_bits": 19.5}
SIZE = Case(
    violating=(
        (
            {
                "app/code.py": (
                    "import secrets\nimport string\n\n\ndef make():\n"
                    "    otp_code = ''.join(secrets.choice(string.digits) for _ in range(4))\n"
                    "    return otp_code\n"
                )
            },
            "about 13 random bits",
        ),
        (
            {
                "app/code.py": (
                    "import secrets\n\n\ndef make():\n"
                    "    verification_code = secrets.randbelow(1000)\n"
                    "    return verification_code\n"
                )
            },
            "about 10 random bits",
        ),
        (
            {
                "src/code.js": (
                    "const crypto = require('crypto');\n"
                    "function make() {\n  const otpCode = crypto.randomInt(1000);\n"
                    "  return otpCode;\n}\n"
                )
            },
            "about 10 random bits",
        ),
        (
            {
                "app/code.py": (
                    "import secrets\n\n\ndef make():\n    otp = secrets.token_hex(1)\n"
                    "    return otp\n"
                )
            },
            "about 8 random bits",
        ),
    ),
    clean=(
        {
            "app/code.py": (
                "import secrets\n\n\ndef make():\n    otp = secrets.token_hex(8)\n    return otp\n"
            )
        },
        {
            "app/code.py": (
                "import secrets\nimport string\n\n\ndef make():\n"
                "    otp = ''.join(secrets.choice(string.digits) for _ in range(6))\n"
                "    return otp\n"
            )
        },
        {
            "src/code.js": (
                "const crypto = require('crypto');\n"
                "function makeOtp() {\n  return crypto.randomInt(100000, 1000000);\n}\n"
            )
        },
        {
            "app/code.py": (
                "import secrets\n\n\ndef make():\n    otp = secrets.token_urlsafe(16)\n"
                "    return otp\n"
            )
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/code.py": (
                    "# otp = secrets.token_hex(1)\nDOC = 'otp = secrets.randbelow(10)'\n"
                    "import secrets\n\n\ndef make():\n    otp = secrets.token_hex(8)\n"
                    "    return otp\n"
                )
            },
            "evidence",
        ),
        (
            {
                "src/code.js": (
                    "// const otp = crypto.randomBytes(1)\n"
                    "const s = 'otp = crypto.randomInt(10)';\n"
                    "const crypto = require('crypto');\nconst otp = crypto.randomBytes(8);\n"
                )
            },
            "evidence",
        ),
    ),
    args=SIZE_ARGS,
)

LIFE_ARGS = {"words": ["otp", "passcode", "oob", "code"], "max_seconds": 600}
LIFETIME = Case(
    violating=(
        ({"app/conf.py": "OTP_TTL_SECONDS = 3600\n"}, "lives 3600 s"),
        (
            {
                "app/conf.py": (
                    "def make():\n    otp_expiry = timedelta(hours=2)\n    return otp_expiry\n"
                )
            },
            "lives 7200 s",
        ),
        ({"src/conf.js": "const OTP_TTL_SECONDS = 3600;\n"}, "lives 3600 s"),
        ({"src/conf.ts": "const otpExpiresInMinutes = 30;\n"}, "lives 1800 s"),
        ({"src/conf.js": "const otp = { ttl: '2h' };\n"}, "lives 7200 s"),
    ),
    clean=(
        {"app/conf.py": "OTP_TTL_SECONDS = 300\n"},
        {"app/conf.py": "otp_expiry = timedelta(minutes=10)\n"},
        {"src/conf.js": "const otpExpiresInMinutes = 5;\n"},
        {"app/conf.py": "SESSION_TTL_SECONDS = 86400\nOTP_TTL_SECONDS = 600\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/conf.py": (
                    "# OTP_TTL_SECONDS = 99999\nDOC = 'otp_ttl_seconds = 99999'\n"
                    "OTP_TTL_SECONDS = 300\n"
                )
            },
            "evidence",
        ),
        (
            {
                "src/conf.js": (
                    "// OTP_TTL_SECONDS = 9999\nconst s = 'otp_ttl_seconds = 99999';\n"
                    "const OTP_TTL_SECONDS = 300;\n"
                )
            },
            "evidence",
        ),
    ),
    args=LIFE_ARGS,
)

PERIOD = Case(
    violating=(
        (
            {"app/mfa.py": "import pyotp\ntotp = pyotp.TOTP(secret, interval=60)\n"},
            "period of 60 s",
        ),
        (
            {
                "src/mfa.js": (
                    "const speakeasy = require('speakeasy');\n"
                    "speakeasy.totp({ secret, step: 120 });\n"
                )
            },
            "step of 120 s",
        ),
        (
            {
                "src/mfa.js": (
                    "const otplib = require('otplib');\n"
                    "otplib.authenticator.options = { step: 60 };\notplib.totp.generate(secret)\n"
                )
            },
            "step of 60 s",
        ),
    ),
    clean=(
        {"app/mfa.py": "import pyotp\ntotp = pyotp.TOTP(secret, interval=30)\n"},
        {"app/mfa.py": "import pyotp\ntotp = pyotp.TOTP(secret)\n"},
        {
            "src/mfa.js": (
                "const speakeasy = require('speakeasy');\nspeakeasy.totp({ secret, step: 30 });\n"
            )
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/mfa.py": (
                    "import pyotp\n# totp = pyotp.TOTP(secret, interval=60)\n"
                    "DOC = 'pyotp.TOTP(s, interval=90)'\ntotp = pyotp.TOTP(secret)\n"
                )
            },
            "evidence",
        ),
        (
            {
                "src/mfa.js": (
                    "const speakeasy = require('speakeasy');\n// speakeasy.totp({ step: 120 })\n"
                    "const s = 'totp step: 300';\nspeakeasy.totp({ secret });\n"
                )
            },
            "evidence",
        ),
    ),
)

TRUSTED_TIME = Case(
    violating=(
        (
            {
                "app/mfa.py": (
                    "import pyotp\n\n\ndef verify(request, secret):\n"
                    "    return pyotp.TOTP(secret).verify(request.form['code'], "
                    "for_time=request.form['ts'])\n"
                )
            },
            "comes from the request",
        ),
        (
            {
                "src/mfa.js": (
                    "const speakeasy = require('speakeasy');\n"
                    "app.post('/v', (req, res) => {\n"
                    "  speakeasy.totp.verify({ secret, token: req.body.token, time: req.body.time "
                    "});\n"
                    "});\n"
                )
            },
            "comes from the request",
        ),
        (
            {
                "app/mfa.py": (
                    "import pyotp\n\n\ndef verify(payload, secret):\n"
                    "    t = payload.get('time')\n"
                    "    return pyotp.TOTP(secret).verify(payload['code'], "
                    "for_time=payload['time'])\n"
                )
            },
            "comes from the request",
        ),
    ),
    clean=(
        {
            "app/mfa.py": (
                "import pyotp\n\n\ndef verify(request, secret):\n"
                "    return pyotp.TOTP(secret).verify(request.form['code'])\n"
            )
        },
        {
            "app/mfa.py": (
                "import pyotp\nimport time\n\n\ndef verify(code, secret):\n"
                "    return pyotp.TOTP(secret).verify(code, for_time=time.time())\n"
            )
        },
        {
            "src/mfa.js": (
                "const speakeasy = require('speakeasy');\n"
                "app.post('/v', (req, res) => {\n"
                "  speakeasy.totp.verify({ secret, token: req.body.token });\n});\n"
            )
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/mfa.py": (
                    "import pyotp\n\n\ndef verify(request, secret):\n"
                    "    # for_time=request.form['ts'] is not accepted\n"
                    "    return pyotp.TOTP(secret).verify(request.form['code'])\n"
                )
            },
            "evidence",
        ),
        (
            {
                "src/mfa.js": (
                    "const speakeasy = require('speakeasy');\n"
                    "app.post('/v', (req, res) => {\n"
                    "  // time: req.body.time is ignored\n"
                    "  speakeasy.totp.verify({ secret, token: req.body.token });\n});\n"
                )
            },
            "evidence",
        ),
    ),
)

CASES = {
    "asvscsecret.csprng-for-secrets": CSPRNG,
    "asvscsecret.secret-size": SIZE,
    "asvscsecret.code-lifetime": LIFETIME,
    "asvscsecret.totp-period": PERIOD,
    "asvscsecret.totp-trusted-time": TRUSTED_TIME,
}
