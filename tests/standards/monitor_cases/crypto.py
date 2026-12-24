"""Cases for `crypto.no-reimplemented-primitives`."""

from __future__ import annotations

from . import Case

SHA1_PY = (
    "def sha1(data):\n"
    "    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0\n"
    "    return h0\n"
)
MD5_JS = (
    "const A = 0x67452301, B = 0xefcdab89, C = 0x98badcfe;\nexport const md5 = () => A + B + C;\n"
)
SHA256_TS = (
    "const H: number[] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a];\n"
    "export const sha = (): number => H[0];\n"
)
SAFE_PY = "import hashlib\n\n\ndef digest(data):\n    return hashlib.sha256(data).hexdigest()\n"

REIMPLEMENTED = Case(
    violating=(
        ({"src/sha1.py": SHA1_PY}, "MD5 / SHA-1 initial values"),
        ({"lib/md5.js": MD5_JS}, "MD5 / SHA-1 initial values"),
        ({"lib/sha.ts": SHA256_TS}, "SHA-256 constants"),
        (
            {"src/stream.py": 'SIGMA = b"expand 32-byte k"\n'},
            "expand 32-byte k",
        ),
        (
            {
                "src/ok.py": SAFE_PY,
                "src/aes.py": "T = [0xC66363A5, 0xF87C7C84, 0xEE777799]\n",
            },
            "AES table entries",
        ),
    ),
    clean=(
        {"src/digest.py": SAFE_PY},
        {
            "lib/hash.js": (
                "import { createHash } from 'node:crypto';\n"
                "export const h = (d) => createHash('sha256').update(d).digest('hex');\n"
            )
        },
        {"src/one.py": "SEED = 0x67452301\n"},  # one constant alone is not an implementation
        {
            "src/app.py": SAFE_PY,
            "tests/test_vectors.py": SHA1_PY,  # tests are not source
        },
    ),
    unsupported={"hash.go": "package main\n\nvar h = []uint32{0x67452301, 0xEFCDAB89}\n"},
    masked=(
        (
            {
                "lib/tpl.js": (
                    "const a = 1;\n"
                    "const msg = `start ${a} 0x67452301 0xEFCDAB89 0x98BADCFE`;\n"
                    "const re = /0x67452301|0xEFCDAB89|0x98BADCFE/;\n"
                    "export { msg, re };\n"
                )
            },
            "evidence",
        ),
        (
            {
                "lib/notes.js": (
                    "// SHA-1 starts from 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476\n"
                    "const note = 'values 0x67452301 0xEFCDAB89 0x98BADCFE';\n"
                    "/* 0xC3D2E1F0 0x67452301 */\nexport default note;\n"
                )
            },
            "evidence",
        ),
        (
            {
                "src/notes.py": (
                    '"""SHA-1 starts at 0x67452301, 0xEFCDAB89, 0x98BADCFE."""\n'
                    "# 0x10325476 0xC3D2E1F0\n"
                    "NOTE = '0x67452301 0xEFCDAB89'\n"
                )
            },
            "evidence",
        ),
    ),
)

CASES = {"crypto.no-reimplemented-primitives": REIMPLEMENTED}
