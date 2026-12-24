"""Cases for `asvsctoken.assertion-signatures`."""

from __future__ import annotations

from . import Case

GO = {"main.go": "package main\n\nfunc main() {}\n"}
GOOD_PY = (
    "import jwt\n\n\ndef read(token, key):\n"
    "    return jwt.decode(token, key, algorithms=['RS256'])\n"
)
GOOD_JS = "const jwt = require('jsonwebtoken');\nconst read = (t, k) => jwt.verify(t, k);\n"

SIGNATURES = Case(
    violating=(
        (
            {
                "app/tok.py": (
                    "import jwt\n\n\ndef read(token):\n"
                    "    return jwt.decode(token, options={'verify_signature': False})\n"
                )
            },
            "verify_signature is set to false",
        ),
        (
            {
                "app/tok.py": (
                    "import jwt\n\n\ndef read(token, key):\n"
                    "    return jwt.decode(token, key, algorithms=['none'])\n"
                )
            },
            "'none' algorithm",
        ),
        (
            {
                "app/tok.py": (
                    "import jwt\n\n\ndef read(token, key):\n"
                    "    return jwt.decode(token, key, verify=False)\n"
                )
            },
            "verify=False",
        ),
        (
            {
                "src/tok.js": (
                    "const jwt = require('jsonwebtoken');\nconst read = (t) => jwt.decode(t).sub;\n"
                )
            },
            "no signature check appears in this file",
        ),
        (
            {
                "src/saml.ts": (
                    "import { SAML } from 'samlify';\n"
                    "export const sp = { wantAssertionsSigned: false, entityID: 'x' };\n"
                )
            },
            "wantAssertionsSigned is set to false",
        ),
        (
            {
                "src/tok.js": (
                    "const jwt = require('jsonwebtoken');\n"
                    "jwt.verify(t, k, { algorithms: ['none'] });\n"
                )
            },
            "'none' algorithm",
        ),
    ),
    clean=(
        {"app/tok.py": GOOD_PY},
        {"src/tok.js": GOOD_JS},
        {
            "src/saml.ts": (
                "import { SAML } from 'samlify';\n"
                "export const sp = { wantAssertionsSigned: true, wantMessageSigned: true };\n"
            )
        },
        {
            "app/tok.py": GOOD_PY,
            "app/other.py": "def f(verify):\n    return call(verify=False)\n",
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/tok.py": GOOD_PY
                + "# jwt.decode(t, verify=False)\nDOC = \"options={'verify_signature': False}\"\n"
            },
            "evidence",
        ),
        (
            {
                "src/tok.js": GOOD_JS
                + "// const x = jwt.decode(t)\nconst s = 'wantAssertionsSigned: false';\n"
            },
            "evidence",
        ),
    ),
)

CASES = {"asvsctoken.assertion-signatures": SIGNATURES}
