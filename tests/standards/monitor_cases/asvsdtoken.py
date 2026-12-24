"""Cases for the `asvsdtoken.*` rules. Every fixture is invented."""
# ruff: noqa: E501  (each fixture is a one-line source string; breaking it would hide the file layout)
from __future__ import annotations

from . import Case

GO = {
    "auth/token.go": 'package auth\n\nimport "github.com/example/jwt"\n\nfunc Who(t string) string { return jwt.Decode(t) }\n'
}

PY_SAFE = (
    "import jwt\n\n\n"
    "def who(token):\n"
    '    return jwt.decode(token, KEY, algorithms=["RS256"], audience="orders-api")["sub"]\n'
)
JS_SAFE = (
    "const jwt = require('jsonwebtoken');\n"
    "exports.who = (t) => jwt.verify(t, KEY, { algorithms: ['HS256'], audience: 'orders-api' }).sub;\n"
)
OTHER = {"util.py": "import json\n\n\ndef load(text):\n    return json.loads(text)\n"}

UNVERIFIED = Case(
    violating=(
        (
            {
                "auth.py": (
                    "import jwt\n\n\ndef who(token):\n"
                    '    return jwt.decode(token, options={"verify_signature": False})["sub"]\n'
                )
            },
            "reads a token without verifying",
        ),
        (
            {
                "auth.py": "from jose import jwt\n\n\ndef claims(t):\n    return jwt.get_unverified_claims(t)\n"
            },
            "get_unverified_claims",
        ),
        (
            {"auth.py": "import jwt\n\n\ndef who(t):\n    return jwt.decode(t, verify=False)\n"},
            "decode() reads a token",
        ),
        (
            {
                "lib/auth.js": "const jwt = require('jsonwebtoken');\nexports.who = (t) => jwt.decode(t).sub;\n"
            },
            "decode() reads a token without verifying",
        ),
        (
            {
                "lib/auth.ts": "import { decodeJwt } from 'jose';\nexport const who = (t: string) => decodeJwt(t).sub;\n"
            },
            "decodeJwt() reads a token",
        ),
    ),
    clean=(
        {"auth.py": PY_SAFE},
        {
            "auth.py": (
                "import jwt\n\n\ndef check(token):\n"
                '    peek = jwt.decode(token, options={"verify_signature": False})\n'
                '    key = KEYS[peek["iss"]]\n'
                '    return jwt.decode(token, key, algorithms=["RS256"])\n'
            )
        },
        {
            "lib/auth.js": (
                "const jwt = require('jsonwebtoken');\n"
                "exports.check = (t) => {\n  const v = jwt.verify(t, KEY, { algorithms: ['HS256'] });\n"
                "  const c = jwt.decode(t, { complete: true });\n  return [v, c];\n};\n"
            )
        },
        {"auth.py": PY_SAFE, **OTHER},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "auth.py": (
                    "import jwt\n# jwt.decode(token, options={'verify_signature': False})\n"
                    'NOTE = "jwt.get_unverified_claims(t)"\n\n\n'
                    "def who(t):\n"
                    '    return jwt.decode(t, KEY, algorithms=["HS256"], audience="a")\n'
                )
            },
            "evidence",
        ),
        (
            {
                "lib/a.js": (
                    "const jwt = require('jsonwebtoken');\n// jwt.decode(t).sub\n"
                    "const note = `jwt.decode(t) is unsafe`;\nconst v = (t) => jwt.verify(t, K, { algorithms: ['HS256'] });\n"
                    "module.exports = { note, v };\n"
                )
            },
            "evidence",
        ),
    ),
)

ALGORITHMS = Case(
    violating=(
        (
            {"auth.py": "import jwt\n\n\ndef who(t):\n    return jwt.decode(t, KEY)\n"},
            "without an explicit algorithms list",
        ),
        (
            {
                "auth.py": 'import jwt\n\n\ndef who(t):\n    return jwt.decode(t, KEY, algorithms=["HS256", "none"])\n'
            },
            "includes 'none'",
        ),
        (
            {
                "auth.py": (
                    "import jwt\n\n\ndef who(t):\n"
                    '    return jwt.decode(t, KEY, algorithms=[jwt.get_unverified_header(t)["alg"]])\n'
                )
            },
            "token's own header",
        ),
        (
            {
                "lib/a.js": "const jwt = require('jsonwebtoken');\nexports.v = (t) => jwt.verify(t, SECRET);\n"
            },
            "without an options object naming algorithms",
        ),
        (
            {
                "lib/a.js": "const jwt = require('jsonwebtoken');\nexports.v = (t) => jwt.verify(t, K, { issuer: 'x' });\n"
            },
            "options do not set algorithms",
        ),
        (
            {
                "lib/a.js": "const jwt = require('jsonwebtoken');\nexports.v = (t) => jwt.verify(t, K, { algorithms: ['RS256', 'none'] });\n"
            },
            "allows the 'none' algorithm",
        ),
        (
            {
                "lib/a.ts": "import { jwtVerify } from 'jose';\nexport const v = (t: string) => jwtVerify(t, KEY);\n"
            },
            "jwtVerify() is called without an options object",
        ),
        (
            {
                "lib/a.js": "const { expressjwt } = require('express-jwt');\nmodule.exports = expressjwt({ secret: S });\n"
            },
            "options do not set algorithms",
        ),
    ),
    clean=(
        {"auth.py": PY_SAFE},
        {
            "auth.py": 'import jwt\n\nALGS = ["RS256"]\n\n\ndef who(t):\n    return jwt.decode(t, KEY, algorithms=ALGS)\n'
        },
        {"lib/a.js": JS_SAFE},
        {
            "lib/a.js": (
                "const jwt = require('jsonwebtoken');\nconst opts = { algorithms: ['RS256'] };\n"
                "exports.v = (t) => jwt.verify(t, K, opts);\n"
            )
        },
        {
            "lib/a.ts": "import { jwtVerify } from 'jose';\nexport const v = (t: string) => jwtVerify(t, KEY, { algorithms: ['ES256'] });\n"
        },
        {
            "lib/a.js": "const { expressjwt } = require('express-jwt');\nmodule.exports = expressjwt({ secret: S, algorithms: ['HS256'] });\n",
            **OTHER,
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "auth.py": (
                    "import jwt\n# jwt.decode(t, KEY)  with no algorithms\n"
                    'DOC = "jwt.decode(t, KEY)"\n\n\n'
                    'def who(t):\n    return jwt.decode(t, KEY, algorithms=["HS256"])\n'
                )
            },
            "evidence",
        ),
        (
            {
                "lib/a.js": (
                    "const jwt = require('jsonwebtoken');\n// jwt.verify(t, SECRET)\n"
                    "const n = 'jwt.verify(t, SECRET)';\nconst v = (t) => jwt.verify(t, K, { algorithms: ['HS256'] });\n"
                    "module.exports = { n, v };\n"
                )
            },
            "evidence",
        ),
    ),
)

KEY_HEADER = Case(
    violating=(
        (
            {
                "auth.py": (
                    "import jwt\n\n\ndef key_for(t):\n    header = jwt.get_unverified_header(t)\n"
                    '    return fetch(header["jku"])\n'
                )
            },
            "jku, x5u or jwk",
        ),
        (
            {
                "auth.py": (
                    "import jwt\n\n\ndef key_for(t):\n    h = jwt.get_unverified_header(t)\n"
                    '    return fetch(h.get("x5u"))\n'
                )
            },
            "read from the token header",
        ),
        (
            {
                "lib/a.js": (
                    "const jwt = require('jsonwebtoken');\n"
                    "exports.keyFor = async (t) => {\n  const { header } = jwt.decode(t, { complete: true });\n"
                    "  return fetch(header.jku);\n};\n"
                )
            },
            "jku or x5u",
        ),
        (
            {
                "lib/a.ts": (
                    "import jwt from 'jsonwebtoken';\nexport function keyFor(h: any) {\n"
                    "  return fetch(h['x5u']);\n}\nexport const v = jwt.verify;\n"
                )
            },
            "jku or x5u",
        ),
        (
            {
                "auth.py": (
                    "import jwt\n\n\ndef key_for(t):\n    header = jwt.get_unverified_header(t)\n"
                    '    return header["jwk"]\n'
                )
            },
            "jwk",
        ),
    ),
    clean=(
        {"auth.py": PY_SAFE},
        {
            "auth.py": (
                "import jwt\n\nTRUSTED = {'https://idp.example.test/keys'}\n\n\ndef key_for(t):\n"
                '    header = jwt.get_unverified_header(t)\n    url = header["jku"]\n'
                "    if url not in TRUSTED:\n        raise ValueError(url)\n    return fetch(url)\n"
            )
        },
        {
            "lib/a.js": (
                "const jwt = require('jsonwebtoken');\nconst ALLOWED = ['https://idp.example.test/k'];\n"
                "exports.keyFor = async (t) => {\n  const { header } = jwt.decode(t, { complete: true });\n"
                "  if (!ALLOWED.includes(header.jku)) throw new Error('no');\n  return fetch(header.jku);\n};\n"
            )
        },
        {"lib/a.js": JS_SAFE, **OTHER},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "auth.py": (
                    "import jwt\n# header[\"jku\"] must never be fetched\nDOC = 'x5u'\nMSG = \"header['jku']\"\n\n\n"
                    'def who(t):\n    return jwt.decode(t, KEY, algorithms=["HS256"])\n'
                )
            },
            "evidence",
        ),
        (
            {
                "lib/a.js": (
                    "const jwt = require('jsonwebtoken');\n// header.jku is dangerous\n"
                    "const s = 'h.jku';\nconst t = `${s}.x5u`;\nmodule.exports = { s, t, jwt };\n"
                )
            },
            "evidence",
        ),
    ),
)

TIME = Case(
    violating=(
        (
            {
                "auth.py": 'import jwt\n\n\ndef who(t):\n    return jwt.decode(t, KEY, algorithms=["HS256"], options={"verify_exp": False})\n'
            },
            "verify_exp is switched off",
        ),
        (
            {
                "auth.py": 'import jwt\n\n\ndef who(t):\n    return jwt.decode(t, KEY, algorithms=["HS256"], verify_nbf=False)\n'
            },
            "verify_nbf is switched off",
        ),
        (
            {"auth.py": 'from jose import jwt\n\nopts = {}\nopts["verify_exp"] = False\n'},
            "verify_exp is switched off",
        ),
        (
            {
                "lib/a.js": "const jwt = require('jsonwebtoken');\nexports.v = (t) => jwt.verify(t, K, { algorithms: ['HS256'], ignoreExpiration: true });\n"
            },
            "ignoreExpiration: true",
        ),
        (
            {
                "lib/a.ts": "import jwt from 'jsonwebtoken';\nexport const v = (t: string) => jwt.verify(t, K, { algorithms: ['HS256'], ignoreNotBefore: true });\n"
            },
            "ignoreNotBefore: true",
        ),
    ),
    clean=(
        {"auth.py": PY_SAFE},
        {"lib/a.js": JS_SAFE},
        {
            "auth.py": 'import jwt\n\n\ndef who(t):\n    return jwt.decode(t, KEY, algorithms=["HS256"], options={"verify_exp": True, "require": ["exp"]})\n'
        },
        {
            "lib/a.js": "const jwt = require('jsonwebtoken');\nexports.v = (t) => jwt.verify(t, K, { algorithms: ['HS256'], ignoreExpiration: false });\n",
            **OTHER,
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "auth.py": (
                    "import jwt\n# options={'verify_exp': False} would be wrong\n"
                    'DOC = "verify_nbf=False"\n\n\n'
                    'def who(t):\n    return jwt.decode(t, KEY, algorithms=["HS256"])\n'
                )
            },
            "evidence",
        ),
        (
            {
                "lib/a.js": (
                    "const jwt = require('jsonwebtoken');\n// { ignoreExpiration: true } is wrong\n"
                    "const n = 'ignoreExpiration: true';\nmodule.exports = { n, jwt };\n"
                )
            },
            "evidence",
        ),
    ),
)

AUDIENCE = Case(
    violating=(
        (
            {
                "auth.py": 'import jwt\n\n\ndef who(t):\n    return jwt.decode(t, KEY, algorithms=["HS256"])\n'
            },
            "without an audience",
        ),
        (
            {
                "auth.py": 'import jwt\n\n\ndef who(t):\n    return jwt.decode(t, KEY, algorithms=["HS256"], audience="a", options={"verify_aud": False})\n'
            },
            "verify_aud is switched off",
        ),
        (
            {
                "lib/a.js": "const jwt = require('jsonwebtoken');\nexports.v = (t) => jwt.verify(t, K, { algorithms: ['HS256'] });\n"
            },
            "options do not set an audience",
        ),
        (
            {
                "lib/a.js": "const jwt = require('jsonwebtoken');\nexports.v = (t) => jwt.verify(t, K);\n"
            },
            "without options naming an audience",
        ),
        (
            {
                "lib/a.ts": "import { jwtVerify } from 'jose';\nexport const v = (t: string) => jwtVerify(t, KEY, { algorithms: ['ES256'] });\n"
            },
            "options do not set an audience",
        ),
    ),
    clean=(
        {"auth.py": PY_SAFE},
        {"lib/a.js": JS_SAFE},
        {
            "lib/a.ts": "import { jwtVerify } from 'jose';\nexport const v = (t: string) => jwtVerify(t, KEY, { audience: 'orders-api', algorithms: ['ES256'] });\n"
        },
        {
            "lib/a.js": (
                "const jwt = require('jsonwebtoken');\nconst opts = { audience: 'orders-api', algorithms: ['HS256'] };\n"
                "exports.v = (t) => jwt.verify(t, K, opts);\n"
            ),
            **OTHER,
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "auth.py": (
                    "import jwt\n# jwt.decode(t, KEY) without audience\nDOC = 'verify_aud'\n\n\n"
                    'def who(t):\n    return jwt.decode(t, KEY, algorithms=["HS256"], audience="a")\n'
                )
            },
            "evidence",
        ),
        (
            {
                "lib/a.js": (
                    "const jwt = require('jsonwebtoken');\n// jwt.verify(t, K)\nconst n = 'jwt.verify(t, K)';\n"
                    "const v = (t) => jwt.verify(t, K, { audience: 'a', algorithms: ['HS256'] });\nmodule.exports = { n, v };\n"
                )
            },
            "evidence",
        ),
    ),
)

CASES = {
    "asvsdtoken.no-unverified-decode": UNVERIFIED,
    "asvsdtoken.algorithms-allowlisted": ALGORITHMS,
    "asvsdtoken.no-untrusted-key-header": KEY_HEADER,
    "asvsdtoken.time-claims-enforced": TIME,
    "asvsdtoken.audience-checked": AUDIENCE,
}
