"""Cases for the `asvsfcrypto.*` rules (ASVS V11)."""

# ruff: noqa: E501  (fixtures keep each source file on one readable line)

from __future__ import annotations

from . import Case

GO = {"main.go": 'package main\n\nimport "crypto/md5"\n\nvar _ = md5.New()\n'}
SAFE_PY = "import hashlib\n\n\ndef digest(data):\n    return hashlib.sha256(data).hexdigest()\n"
SAFE_JS = (
    "import { createHash } from 'node:crypto';\n"
    "export const h = (d) => createHash('sha256').update(d).digest('hex');\n"
)

# ---------------------------------------------------------------- hashes

DISALLOWED = Case(
    violating=(
        (
            {
                "app/sig.py": "import hashlib\n\n\ndef f(b):\n    return hashlib.md5(b).hexdigest()\n"
            },
            "MD5",
        ),
        (
            {"app/sig.py": "from hashlib import sha1 as h\n\nDIGEST = h(b'x').hexdigest()\n"},
            "SHA-1",
        ),
        (
            {
                "app/mac.py": "import hmac\nimport hashlib\n\nmac = hmac.new(k, m, digestmod=hashlib.sha1)\n"
            },
            "SHA-1",
        ),
        (
            {
                "app/x.py": "import hashlib\n\nh = hashlib.new('MD5')\ng = hashlib.pbkdf2_hmac('sha1', b'p', b's', 9)\n"
            },
            "selected by name",
        ),
        (
            {
                "lib/h.js": "const c = require('crypto');\nexport const h = (d) => c.createHash('md5').update(d);\n"
            },
            "MD5",
        ),
        (
            {
                "lib/h.ts": "import { createHmac } from 'crypto';\nexport const m = createHmac('sha1', k);\n"
            },
            "SHA-1",
        ),
        ({"lib/h.js": "const md5 = require('md5');\nmodule.exports = md5;\n"}, "md5 module"),
        (
            {"lib/h.js": "import CryptoJS from 'crypto-js';\nexport const s = CryptoJS.SHA1(x);\n"},
            "CryptoJS",
        ),
    ),
    clean=(
        {"app/d.py": SAFE_PY},
        {"lib/h.js": SAFE_JS},
        {
            "app/etag.py": (
                "import hashlib\n\n\ndef etag(b):\n"
                "    return hashlib.md5(b, usedforsecurity=False).hexdigest()\n"
            )
        },
        {"app/d.py": "import hashlib\n\nh = hashlib.sha512(b'x')\ng = hashlib.sha3_256(b'x')\n"},
        {"app/local.py": "md5 = 'not a hash function'\nprint(md5)\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/n.py": (
                    '"""Never call hashlib.md5 or sha1 here."""\n'
                    "# hashlib.md5(b)\n"
                    "NOTE = 'createHash(md5) is banned'\n"
                )
            },
            "evidence",
        ),
        (
            {
                "lib/n.js": (
                    "// createHash('md5')\n/* CryptoJS.SHA1(x) */\n"
                    'const note = "md5 and sha1 are weak";\nexport default note;\n'
                )
            },
            "evidence",
        ),
    ),
)

SHORT = Case(
    violating=(
        ({"app/a.py": "import hashlib\n\nh = hashlib.sha224(b'x')\n"}, "SHA-224"),
        (
            {
                "app/a.py": "from cryptography.hazmat.primitives import hashes\n\nalg = hashes.SHA1()\n"
            },
            "SHA-1",
        ),
        ({"app/a.py": "from Crypto.Hash import RIPEMD160\n\nh = RIPEMD160.new()\n"}, "RIPEMD"),
        (
            {"lib/a.js": "import c from 'crypto';\nexport const h = c.createHash('sha224');\n"},
            "SHA-224",
        ),
        (
            {
                "lib/a.ts": "export const d = (b: ArrayBuffer) => crypto.subtle.digest('SHA-1', b);\n"
            },
            "SHA-1",
        ),
    ),
    clean=(
        {"app/a.py": SAFE_PY},
        {"lib/a.js": SAFE_JS},
        {
            "app/a.py": (
                "from cryptography.hazmat.primitives import hashes\n\n"
                "alg = hashes.SHA384()\nbeta = hashes.SHA512_256()\n"
            )
        },
        {"lib/a.ts": "export const d = (b: ArrayBuffer) => crypto.subtle.digest('SHA-384', b);\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {"app/a.py": "# hashlib.sha224(b)\nX = 'SHA-224 is too short'\nprint(X)\n"},
            "evidence",
        ),
        (
            {
                "lib/a.js": "/* createHash('sha224') */\nconst s = 'sha-1 needs more bits';\nexport default s;\n"
            },
            "evidence",
        ),
    ),
)

# ---------------------------------------------------------------- modes and ciphers

ECB = Case(
    violating=(
        (
            {"app/c.py": "from Crypto.Cipher import AES\n\nc = AES.new(key, AES.MODE_ECB)\n"},
            "ECB mode",
        ),
        (
            {
                "app/c.py": (
                    "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n\n"
                    "c = Cipher(algorithms.AES(k), modes.ECB())\n"
                )
            },
            "ECB mode",
        ),
        (
            {
                "app/c.py": "from cryptography.hazmat.primitives.asymmetric import padding\n\np = padding.PKCS1v15()\n"
            },
            "PKCS#1 v1.5",
        ),
        (
            {
                "lib/c.js": "import c from 'crypto';\nexport const x = c.createCipheriv('aes-128-ecb', k, null);\n"
            },
            "ECB",
        ),
        (
            {
                "lib/c.ts": "import c from 'crypto';\nc.publicEncrypt({ key, padding: c.constants.RSA_PKCS1_PADDING }, b);\n"
            },
            "PKCS#1 v1.5",
        ),
        ({"app/c.py": "import rsa\n\nct = rsa.encrypt(b'x', pub)\n"}, "rsa.encrypt"),
    ),
    clean=(
        {"app/ids.py": "RULE_ID = 'checks.no-ecb-or-pkcs1v15'\nMODE = 'ECB'\nNAME = 'MODE_ECB'\n"},
        {"app/c.py": "from Crypto.Cipher import AES\n\nc = AES.new(key, AES.MODE_GCM)\n"},
        {
            "lib/c.js": "import c from 'crypto';\nexport const x = c.createCipheriv('aes-256-gcm', k, iv);\n"
        },
        {
            "lib/c.ts": (
                "import c from 'crypto';\n"
                "c.publicEncrypt({ key, padding: c.constants.RSA_PKCS1_OAEP_PADDING }, b);\n"
            )
        },
        {
            "app/c.py": "from cryptography.hazmat.primitives.asymmetric import padding\n\np = padding.OAEP\n"
        },
    ),
    unsupported={
        "Main.java": 'class Main { Object c = Cipher.getInstance("AES/ECB/PKCS5Padding"); }\n'
    },
    masked=(
        (
            {
                "app/c.py": '"""MODE_ECB is unsafe."""\n# padding.PKCS1v15()\nNOTE = "ECB is unsafe"\nprint(NOTE)\n'
            },
            "evidence",
        ),
        (
            {
                "lib/c.js": "// createCipheriv('aes-128-ecb')\n/* RSA_PKCS1_PADDING */\nconst t = 'ECB mode';\nexport default t;\n"
            },
            "evidence",
        ),
    ),
)

CIPHER = Case(
    violating=(
        (
            {"app/c.py": "from Crypto.Cipher import DES\n\nc = DES.new(k, DES.MODE_CBC, iv)\n"},
            "DES",
        ),
        (
            {
                "app/c.py": (
                    "from cryptography.hazmat.primitives.ciphers import algorithms\n\n"
                    "a = algorithms.TripleDES(k)\n"
                )
            },
            "TripleDES",
        ),
        ({"app/c.py": "from Crypto.Cipher import ARC4\n\nc = ARC4.new(k)\n"}, "ARC4"),
        (
            {
                "lib/c.js": "import c from 'crypto';\nexport const x = c.createCipheriv('des-ede3-cbc', k, iv);\n"
            },
            "des-ede3-cbc",
        ),
        (
            {
                "lib/c.ts": "import c from 'crypto';\nexport const x = c.createDecipheriv('rc4', k, '');\n"
            },
            "rc4",
        ),
        (
            {
                "lib/c.js": "import CryptoJS from 'crypto-js';\nexport const x = CryptoJS.TripleDES.encrypt(m, k);\n"
            },
            "CryptoJS",
        ),
    ),
    clean=(
        {"app/c.py": "from Crypto.Cipher import AES\n\nc = AES.new(key, AES.MODE_GCM)\n"},
        {
            "lib/c.js": "import c from 'crypto';\nexport const x = c.createCipheriv('aes-256-gcm', k, iv);\n"
        },
        {
            "app/c.py": (
                "from cryptography.hazmat.primitives.ciphers import algorithms\n\n"
                "a = algorithms.AES(k)\nb = algorithms.ChaCha20(k, n)\n"
            )
        },
        {"app/seed.py": "import random\n\nrandom.seed('seed')\nCONFIG = {'seed': 3, 'des': 1}\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/c.py": '"""DES and RC4 are weak."""\n# from Crypto.Cipher import DES\nN = "DES"\nprint(N)\n'
            },
            "evidence",
        ),
        (
            {
                "lib/c.js": "// createCipheriv('rc4', k)\n/* CryptoJS.DES */\nconst t = 'RC4 is weak';\nexport default t;\n"
            },
            "evidence",
        ),
    ),
)

UNAUTH = Case(
    violating=(
        (
            {
                "app/c.py": "from Crypto.Cipher import AES\n\n\ndef enc(k, iv, m):\n    return AES.new(k, AES.MODE_CBC, iv).encrypt(m)\n"
            },
            "unauthenticated cipher mode",
        ),
        (
            {
                "app/c.py": (
                    "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n\n"
                    "c = Cipher(algorithms.AES(k), modes.CTR(n))\n"
                )
            },
            "unauthenticated cipher mode",
        ),
        (
            {
                "lib/c.js": "import c from 'crypto';\nexport const e = (k, iv) => c.createCipheriv('aes-256-cbc', k, iv);\n"
            },
            "unauthenticated cipher mode",
        ),
        (
            {
                "lib/c.ts": "import CryptoJS from 'crypto-js';\nexport const e = CryptoJS.AES.encrypt(m, k, { mode: CryptoJS.mode.CTR });\n"
            },
            "unauthenticated cipher mode",
        ),
    ),
    clean=(
        {"app/c.py": "from Crypto.Cipher import AES\n\nc = AES.new(key, AES.MODE_GCM)\n"},
        {
            "app/c.py": (
                "import hmac\nfrom Crypto.Cipher import AES\n\n"
                "c = AES.new(k, AES.MODE_CBC, iv)\ntag = hmac.new(mk, c.encrypt(m), 'sha256')\n"
            )
        },
        {
            "lib/c.js": (
                "import c from 'crypto';\n"
                "const e = c.createCipheriv('aes-256-cbc', k, iv);\n"
                "const tag = c.createHmac('sha256', mk);\nexport { e, tag };\n"
            )
        },
        {
            "lib/c.ts": "import c from 'crypto';\nexport const e = c.createCipheriv('chacha20-poly1305', k, n);\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/c.py": '"""Do not use MODE_CBC alone."""\n# AES.MODE_CBC\nX = "aes-256-cbc"\nprint(X)\n'
            },
            "evidence",
        ),
        (
            {
                "lib/c.js": "// createCipheriv('aes-256-cbc', k, iv)\n/* mode.CTR */\nexport const t = 1;\n"
            },
            "evidence",
        ),
    ),
)

# ---------------------------------------------------------------- nonce, keys, comparison

NONCE = Case(
    violating=(
        (
            {
                "app/c.py": "from Crypto.Cipher import AES\n\nc = AES.new(k, AES.MODE_CBC, iv=b'0123456789abcdef')\n"
            },
            "fixed value",
        ),
        (
            {
                "app/c.py": (
                    "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n\n"
                    "c = Cipher(algorithms.AES(k), modes.CBC(b'\\x00' * 16))\n"
                )
            },
            "fixed value",
        ),
        (
            {
                "app/c.py": (
                    "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n"
                    "NONCE = bytes(12)\nct = AESGCM(k).encrypt(NONCE, m, None)\n"
                )
            },
            "fixed value",
        ),
        (
            {
                "lib/c.js": "import c from 'crypto';\nexport const x = c.createCipheriv('aes-256-cbc', k, Buffer.alloc(16, 0));\n"
            },
            "fixed value",
        ),
        (
            {
                "lib/c.ts": "import c from 'crypto';\nconst IV = '0123456789abcdef';\nexport const x = c.createCipheriv('aes-256-cbc', k, IV);\n"
            },
            "fixed value",
        ),
        (
            {
                "lib/c.js": "const opts = { name: 'AES-GCM', iv: new Uint8Array(12) };\nexport default opts;\n"
            },
            "fixed value",
        ),
    ),
    clean=(
        {
            "app/c.py": "import os\nfrom Crypto.Cipher import AES\n\nc = AES.new(k, AES.MODE_GCM, nonce=os.urandom(12))\n"
        },
        {
            "app/c.py": (
                "import os\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\n"
                "def enc(k, m):\n    nonce = os.urandom(12)\n    return nonce + AESGCM(k).encrypt(nonce, m, None)\n"
            )
        },
        {
            "lib/c.js": "import c from 'crypto';\nexport const x = (k) => c.createCipheriv('aes-256-gcm', k, c.randomBytes(12));\n"
        },
        {"lib/c.ts": "export const o = (iv: Uint8Array) => ({ name: 'AES-GCM', iv });\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/c.py": "# AES.new(k, AES.MODE_CBC, iv=b'0000000000000000')\nNOTE = \"iv=b'0000'\"\nprint(NOTE)\n"
            },
            "evidence",
        ),
        (
            {
                "lib/c.js": "// createCipheriv('aes-256-cbc', k, Buffer.alloc(16))\nconst s = \"iv: new Uint8Array(12)\";\nexport default s;\n"
            },
            "evidence",
        ),
    ),
)

SIZES = Case(
    violating=(
        (
            {
                "app/k.py": (
                    "from cryptography.hazmat.primitives.asymmetric import rsa\n\n"
                    "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
                )
            },
            "RSA key size 2048",
        ),
        (
            {
                "app/k.py": "from Crypto.PublicKey import RSA\n\nBITS = 1024\nk = RSA.generate(BITS)\n"
            },
            "RSA key size 1024",
        ),
        (
            {
                "app/k.py": "from cryptography.hazmat.primitives.asymmetric import dh\n\np = dh.generate_parameters(2, 1024)\n"
            },
            "Diffie-Hellman key size 1024",
        ),
        (
            {
                "app/k.py": "from cryptography.hazmat.primitives.asymmetric import ec\n\nc = ec.SECP192R1()\n"
            },
            "SECP192R1",
        ),
        (
            {
                "lib/k.js": "import c from 'crypto';\nc.generateKeyPairSync('rsa', { modulusLength: 1024 });\n"
            },
            "below 3072",
        ),
        (
            {
                "lib/k.ts": "import c from 'crypto';\nexport const d = c.createDiffieHellman(1024);\n"
            },
            "1024",
        ),
        (
            {"lib/k.js": "import c from 'crypto';\nexport const e = c.createECDH('secp192k1');\n"},
            "secp192k1",
        ),
    ),
    clean=(
        {
            "app/k.py": (
                "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n\n"
                "k = rsa.generate_private_key(public_exponent=65537, key_size=4096)\n"
                "c = ec.SECP384R1()\nd = ec.SECP256R1()\n"
            )
        },
        {
            "lib/k.js": "import c from 'crypto';\nc.generateKeyPairSync('rsa', { modulusLength: 3072 });\nc.getDiffieHellman('modp14');\n"
        },
        {
            "app/k.py": "import os\n\nBITS = int(os.environ['BITS'])\nfrom Crypto.PublicKey import RSA\nk = RSA.generate(BITS)\n"
        },
        {"lib/k.ts": "export const curve = 'P-256';\nexport const size = 1024;\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/k.py": '"""RSA.generate(1024) is too small."""\n# key_size=1024\nN = "secp 192"\nprint(N)\n'
            },
            "evidence",
        ),
        (
            {
                "lib/k.js": "// modulusLength: 1024\n/* createDiffieHellman(512) */\nexport const t = 1;\n"
            },
            "evidence",
        ),
    ),
)

COMPARE = Case(
    violating=(
        (
            {
                "app/v.py": "def ok(sig, expected_signature):\n    return sig == expected_signature\n"
            },
            "expected_signature",
        ),
        (
            {
                "app/v.py": "import hmac\n\n\ndef ok(k, m, tag):\n    return hmac.new(k, m, 'sha256').hexdigest() != tag\n"
            },
            "an HMAC digest",
        ),
        (
            {"app/v.py": "def ok(request, csrf_token):\n    return request.token == csrf_token\n"},
            "csrf_token",
        ),
        (
            {"lib/v.js": "export const ok = (sig, expected) => sig === expected.signature;\n"},
            "signature is compared",
        ),
        (
            {
                "lib/v.ts": "import c from 'crypto';\nexport const ok = (k: string, m: string, tag: string) => c.createHmac('sha256', k).update(m).digest('hex') === tag;\n"
            },
            "an HMAC digest",
        ),
        (
            {"lib/v.js": "export const ok = (req, apiKey) => req.headers.token != apiKey;\n"},
            "apiKey",
        ),
    ),
    clean=(
        {
            "app/v.py": "import hmac\n\n\ndef ok(sig, expected_signature):\n    return hmac.compare_digest(sig, expected_signature)\n"
        },
        {
            "app/v.py": "def f(token):\n    if token == '':\n        return None\n    return token is None or token == None\n"
        },
        {
            "lib/v.js": "import { timingSafeEqual } from 'crypto';\nexport const ok = (a, b) => timingSafeEqual(a, b);\n"
        },
        {
            "lib/v.ts": "export const empty = (token?: string) => token === undefined || token === '' || typeof token === 'string';\n"
        },
        {"app/v.py": "def same(user_id, other_id):\n    return user_id == other_id\n"},
        {
            "app/v.py": "import hashlib\n\n\ndef intact(raw, expected_sha):\n    return hashlib.sha256(raw).hexdigest() == expected_sha\n"
        },
        {"app/cli.py": "FLAG = '--x'\n\n\ndef parse(token):\n    return token == FLAG\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/v.py": '"""Do not write sig == expected_signature."""\n# return token == csrf_token\nNOTE = "mac == tag"\nprint(NOTE)\n'
            },
            "evidence",
        ),
        (
            {
                "lib/v.js": "// return sig === expected.signature\n/* digest() === tag */\nconst note = 'token === csrfToken';\nexport default note;\n"
            },
            "evidence",
        ),
    ),
)

# ---------------------------------------------------------------- passwords

PASSWORD = Case(
    violating=(
        (
            {
                "app/p.py": "import hashlib\n\n\ndef store(password):\n    return hashlib.sha256(password.encode()).hexdigest()\n"
            },
            "fast hash",
        ),
        (
            {
                "app/p.py": "from hashlib import md5\n\n\ndef store(user_password, salt):\n    return md5((salt + user_password).encode())\n"
            },
            "fast hash",
        ),
        (
            {"app/p.py": "import hashlib\n\nh = hashlib.sha512()\nh.update(passwd)\n"},
            "fast hash",
        ),
        (
            {
                "app/settings.py": "PASSWORD_HASHERS = ['django.contrib.auth.hashers.MD5PasswordHasher']\n"
            },
            "MD5PasswordHasher",
        ),
        (
            {
                "lib/p.js": "import c from 'crypto';\nexport const s = (password) => c.createHash('sha256').update(password).digest('hex');\n"
            },
            "fast hash",
        ),
        (
            {
                "lib/p.ts": "import CryptoJS from 'crypto-js';\nexport const s = (pwd: string) => sha256(pwd);\n"
            },
            "sha256",
        ),
    ),
    clean=(
        {
            "app/p.py": "import bcrypt\n\n\ndef store(password):\n    return bcrypt.hashpw(password, bcrypt.gensalt(12))\n"
        },
        {
            "app/p.py": "import hashlib\n\n\ndef etag(body):\n    return hashlib.sha256(body).hexdigest()\n"
        },
        {
            "lib/p.js": "import bcrypt from 'bcrypt';\nexport const s = (password) => bcrypt.hash(password, 12);\n"
        },
        {
            "lib/p.ts": "import c from 'crypto';\nexport const f = (data: Buffer) => c.createHash('sha256').update(data).digest('hex');\n"
        },
        {"app/p.py": "import hashlib\n\nh = hashlib.sha256(password_hash.encode())\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/p.py": '"""hashlib.sha256(password) is wrong."""\n# md5(password)\nNOTE = "sha256(password)"\nprint(NOTE)\n'
            },
            "evidence",
        ),
        (
            {
                "lib/p.js": "// createHash('sha256').update(password)\n/* sha256(password) */\nconst s = 'md5(password)';\nexport default s;\n"
            },
            "evidence",
        ),
    ),
)

KDF = Case(
    violating=(
        (
            {
                "app/k.py": "import hashlib\n\nk = hashlib.pbkdf2_hmac('sha256', b'pw', b'salt', 10000)\n"
            },
            "PBKDF2 iterations 10000",
        ),
        (
            {
                "app/k.py": (
                    "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\n\n"
                    "kdf = PBKDF2HMAC(algorithm=a, length=32, salt=s, iterations=1000)\n"
                )
            },
            "PBKDF2 iterations 1000",
        ),
        ({"app/k.py": "import bcrypt\n\nsalt = bcrypt.gensalt(rounds=4)\n"}, "bcrypt cost 4"),
        (
            {
                "app/k.py": "import hashlib\n\nk = hashlib.scrypt(b'p', salt=b's', n=1024, r=8, p=1)\n"
            },
            "scrypt N 1024",
        ),
        (
            {
                "lib/k.js": "import c from 'crypto';\nexport const k = c.pbkdf2Sync(pw, salt, 5000, 32, 'sha256');\n"
            },
            "PBKDF2 iterations 5000",
        ),
        (
            {
                "lib/k.ts": "import bcrypt from 'bcrypt';\nexport const h = (p: string) => bcrypt.hash(p, 6);\n"
            },
            "bcrypt cost 6",
        ),
    ),
    clean=(
        {
            "app/k.py": "import hashlib\n\nk = hashlib.pbkdf2_hmac('sha256', b'pw', b'salt', 600000)\n"
        },
        {
            "app/k.py": "import bcrypt\n\nsalt = bcrypt.gensalt(rounds=12)\nother = bcrypt.gensalt()\n"
        },
        {
            "lib/k.js": "import c from 'crypto';\nexport const k = c.pbkdf2Sync(pw, salt, 1000000, 32, 'sha256');\n"
        },
        {
            "lib/k.ts": "import bcrypt from 'bcrypt';\nconst rounds = Number(process.env.ROUNDS);\nexport const h = (p: string) => bcrypt.hash(p, rounds);\n"
        },
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/k.py": '"""pbkdf2_hmac(..., 1000)"""\n# bcrypt.gensalt(rounds=4)\nNOTE = "iterations=10"\nprint(NOTE)\n'
            },
            "evidence",
        ),
        (
            {
                "lib/k.js": "// pbkdf2Sync(pw, salt, 10, 32, 'sha256')\n/* bcrypt.hash(p, 4) */\nconst s = 'iterations: 5';\nexport default s;\n"
            },
            "evidence",
        ),
    ),
    args={},
)

RANDOM = Case(
    violating=(
        (
            {
                "app/t.py": "import random\nimport string\n\n\ndef make_token():\n    return ''.join(random.choice(string.ascii_letters) for _ in range(32))\n"
            },
            "random.choice",
        ),
        (
            {"app/t.py": "import uuid\n\nsession_id = str(uuid.uuid4())\n"},
            "uuid.uuid4",
        ),
        (
            {"app/t.py": "import secrets\n\ntoken = secrets.token_hex(8)\n"},
            "8 random bytes",
        ),
        (
            {"app/t.py": "from random import randint\n\napi_key = str(randint(0, 10**12))\n"},
            "random.randint",
        ),
        (
            {
                "lib/t.js": "export function generatePassword() {\n  return Math.random().toString(36).slice(2);\n}\n"
            },
            "Math.random",
        ),
        (
            {
                "lib/t.ts": "import { v4 as uuidv4 } from 'uuid';\nconst resetToken = uuidv4();\nexport default resetToken;\n"
            },
            "UUID",
        ),
        (
            {
                "lib/t.js": "import c from 'crypto';\nconst apiKey = c.randomBytes(8);\nexport default apiKey;\n"
            },
            "8 random bytes",
        ),
    ),
    clean=(
        {
            "app/n.py": "import secrets\n\n\ndef seal():\n    nonce = secrets.token_bytes(12)\n    return nonce\n"
        },
        {"lib/n.js": "import { randomBytes } from 'crypto';\nexport const iv = randomBytes(12);\n"},
        {
            "app/t.py": "import secrets\n\n\ndef make_token():\n    return secrets.token_urlsafe(32)\n"
        },
        {
            "app/t.py": "import random\n\n\ndef pick_color():\n    return random.choice(['red', 'blue'])\n"
        },
        {"app/t.py": "import uuid\n\nrequest_id = str(uuid.uuid4())\n"},
        {
            "lib/t.js": "import c from 'crypto';\nexport const token = () => c.randomBytes(32).toString('hex');\n"
        },
        {"lib/t.ts": "export const jitter = () => Math.random() * 100;\n"},
    ),
    unsupported=GO,
    masked=(
        (
            {
                "app/t.py": '"""make_token must not use random.choice."""\n# token = random.random()\nNOTE = "session_id = uuid.uuid4()"\nprint(NOTE)\n'
            },
            "evidence",
        ),
        (
            {
                "lib/t.js": "// const token = Math.random();\n/* sessionId = uuidv4() */\nconst s = 'password = Math.random()';\nexport default s;\n"
            },
            "evidence",
        ),
    ),
)

CASES = {
    "asvsfcrypto.no-disallowed-hash": DISALLOWED,
    "asvsfcrypto.no-short-digest-hash": SHORT,
    "asvsfcrypto.no-ecb-or-pkcs1v15": ECB,
    "asvsfcrypto.no-unapproved-cipher": CIPHER,
    "asvsfcrypto.no-unauthenticated-cipher-mode": UNAUTH,
    "asvsfcrypto.no-fixed-nonce": NONCE,
    "asvsfcrypto.key-sizes-meet-floor": SIZES,
    "asvsfcrypto.secrets-compared-in-constant-time": COMPARE,
    "asvsfcrypto.password-not-fast-hashed": PASSWORD,
    "asvsfcrypto.kdf-cost-floors": KDF,
    "asvsfcrypto.random-for-secrets": RANDOM,
}
