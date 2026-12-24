"""Rules for ASVS chapter V11 (cryptography): what source code shows about algorithms and keys.

Languages: Python (syntax tree, import aliases resolved) and JavaScript/TypeScript (lexed, so a
comment or a string body never counts as code). Every rule looks for a construct that is written
down in the source: a named algorithm, a literal key size, a fixed value. None of them sees an
algorithm chosen at run time from configuration, a library call hidden behind a project wrapper,
or any other language. The rules decide on literals only; a value that comes from a variable the
rule cannot resolve is never reported, so a clean result is partial evidence.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterable, Iterator
from typing import Any

from ..monitorkit import Arg, Finding, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_f import (
    arg_at,
    callee,
    js_args,
    js_calls,
    js_definitions,
    js_enclosing_names,
    js_imported_modules,
    js_is_constant,
    js_statement,
    js_strings,
    kwarg,
    match_close,
    py_calls,
    py_imports,
    py_int,
    py_is_constant,
    py_refs,
    py_single_assigns,
    py_strings,
    str_value,
    tokens,
)

LANGS = ("python", "javascript", "typescript")
Hit = tuple[int, str]
Hits = Callable[[SourceFile], Iterable[Hit]]


def _each(scan: Scan, py: Hits, js: Hits) -> Iterator[Finding]:
    for f in scan.files:
        if f.tree is not None:
            hits = py(f)
        elif f.lexed is not None:
            hits = js(f)
        else:
            continue
        for line, message in sorted(set(hits)):
            yield Finding(f.path, line, message)


def _tree(f: SourceFile) -> ast.Module:
    assert f.tree is not None
    return f.tree


def _lexed(f: SourceFile) -> Any:
    assert f.lexed is not None
    return f.lexed


# ------------------------------------------------------------------ hashes

_DISALLOWED = {"md2": "MD2", "md4": "MD4", "md5": "MD5", "sha1": "SHA-1"}
_SHORT = {
    **_DISALLOWED,
    "sha224": "SHA-224",
    "sha512224": "SHA-512/224",
    "sha3224": "SHA3-224",
    "ripemd160": "RIPEMD-160",
    "ripemd128": "RIPEMD-128",
    "ripemd": "RIPEMD",
    "rmd160": "RIPEMD-160",
}
_NON_ALNUM = re.compile(r"[^a-z0-9]")
_HASH_CALLS = {
    "hashlib.new",
    "hashlib.pbkdf2_hmac",
    "hashlib.file_digest",
    "hmac.new",
    "hmac.digest",
    "hmac.HMAC",
}
_JS_HASH_CALLS = frozenset(
    {"createHash", "createHmac", "createSign", "createVerify", "pbkdf2", "pbkdf2Sync", "hkdf",
     "hkdfSync", "digest", "sign", "verify"}
)  # fmt: skip
_JS_HASH_MODULES = {
    "md5": "MD5", "sha1": "SHA-1", "js-md5": "MD5", "js-sha1": "SHA-1", "spark-md5": "MD5",
    "md5-hex": "MD5", "blueimp-md5": "MD5", "md5.js": "MD5", "crypto-js/md5": "MD5",
    "crypto-js/sha1": "SHA-1", "sha-1": "SHA-1",
}  # fmt: skip
_CRYPTOJS = re.compile(r"\bCryptoJS\s*\.\s*(?:Hmac)?(MD5|SHA1|SHA224|RIPEMD160)\b")


def _hash_name(text: str) -> str:
    n = _NON_ALNUM.sub("", text.lower())
    n = n.removeprefix("rsa")
    for suffix in ("withrsaencryption", "withrsa"):
        n = n.removesuffix(suffix)
    return n


def _py_hashes(f: SourceFile, banned: dict[str, str]) -> Iterator[Hit]:
    tree = _tree(f)
    imports = py_imports(tree)
    exempt: set[int] = set()
    for call, name in py_calls(tree, imports):
        flag = kwarg(call, "usedforsecurity")
        if isinstance(flag, ast.Constant) and flag.value is False:
            exempt.add(id(call.func))
        if name in _HASH_CALLS:
            for a in [*call.args, *(k.value for k in call.keywords)]:
                s = str_value(a)
                if s is not None and _hash_name(s) in banned:
                    yield call.lineno, f"{banned[_hash_name(s)]} is selected by name in {name}"
    for node, dotted in py_refs(tree, imports):
        if id(node) in exempt:
            continue
        parts = dotted.split(".")
        label = ""
        if dotted.startswith("hashlib.") and len(parts) == 2:
            label = banned.get(_hash_name(parts[1]), "")
        elif parts[:2] in (["Crypto", "Hash"], ["Cryptodome", "Hash"]) and len(parts) >= 3:
            n = "sha1" if parts[2] == "SHA" else _hash_name(parts[2])
            label = banned.get(n, "")
        elif dotted.startswith("cryptography.hazmat.primitives.hashes.") and len(parts) == 5:
            label = banned.get(_hash_name(parts[4]), "")
        elif parts[0] in ("md5", "sha") and parts[0] in imports and len(parts) >= 2:
            label = "MD5" if parts[0] == "md5" else "SHA-1"
        if label:
            yield node.lineno, f"{label} is used (a hash function that is not approved here)"


def _js_hashes(f: SourceFile, banned: dict[str, str]) -> Iterator[Hit]:
    lexed = _lexed(f)
    for call in js_calls(lexed, _JS_HASH_CALLS):
        for s in js_strings(lexed, call.open, call.close):
            if s.kind != "template" or not s.interpolated:
                n = _hash_name(s.value)
                if n in banned:
                    yield call.line, f"{banned[n]} is selected by name in {call.name}"
    for m in _CRYPTOJS.finditer(lexed.code):
        n = _hash_name(m.group(1))
        if n in banned:
            yield lexed.line_of(m.start()), f"{banned[n]} is used through CryptoJS"
    for line, module in js_imported_modules(lexed):
        label = _JS_HASH_MODULES.get(module)
        if label and _hash_name(label) in banned:
            yield line, f"the {module} module computes {label}"


def _hash_detect(banned: dict[str, str]) -> Callable[[Scan], Iterator[Finding]]:
    def detect(scan: Scan) -> Iterator[Finding]:
        yield from _each(scan, lambda f: _py_hashes(f, banned), lambda f: _js_hashes(f, banned))

    return detect


# ------------------------------------------------------------------ modes, padding, ciphers

_ECB_STR = re.compile(
    r"(?i)\A(?:aes|des|des3|des-ede3?|3des|bf|blowfish|camellia|cast5?|seed|idea|rc2|aria|sm4|"
    r"twofish|serpent)(?:[-_/][a-z0-9]+)*[-_/]ecb(?:[-_/][a-z0-9]+)*\Z"
)
_SHAPE = re.compile(r"\A[A-Za-z0-9_./-]{3,40}\Z")
_PKCS1_PY = {"PKCS1v15", "PKCS1_v1_5"}
_PKCS1_PYTHON_RSA = {"rsa.encrypt", "rsa.decrypt", "rsa.sign", "rsa.verify", "rsa.sign_hash"}
_JS_MODE_CODE = re.compile(
    r"\bRSA_PKCS1_PADDING\b|\bPKCS1v15\b|\bPKCS1_v1_5\b|\bmodes?\s*\.\s*ECB\b|\bMODE_ECB\b"
)


_PKCS1_NAME = re.compile(r"(?:rsa|rsaes|rsassa|rsaecb)?pkcs1(?:v15|padding)\Z")


def _pkcs1_str(s: str) -> bool:
    return bool(_SHAPE.match(s)) and bool(_PKCS1_NAME.match(_NON_ALNUM.sub("", s.lower())))


def _py_modes(f: SourceFile) -> Iterator[Hit]:
    tree = _tree(f)
    imports = py_imports(tree)
    for node, dotted in py_refs(tree, imports):
        last = dotted.rsplit(".", 1)[-1]
        if last == "MODE_ECB" or dotted.endswith("modes.ECB"):
            yield node.lineno, "ECB mode is used"
        elif last in _PKCS1_PY:
            yield node.lineno, "PKCS#1 v1.5 padding is used"
    for call, name in py_calls(tree, imports):
        if name in _PKCS1_PYTHON_RSA:
            yield call.lineno, f"{name} uses PKCS#1 v1.5 padding"
    for line, s in py_strings(tree):
        if _SHAPE.match(s) and _ECB_STR.match(s):
            yield line, f"the algorithm name {s!r} selects ECB mode"
        elif _pkcs1_str(s):
            yield line, f"the name {s!r} selects PKCS#1 v1.5 padding"


def _js_modes(f: SourceFile) -> Iterator[Hit]:
    lexed = _lexed(f)
    for m in _JS_MODE_CODE.finditer(lexed.code):
        what = "ECB mode" if "ECB" in m.group(0) else "PKCS#1 v1.5 padding"
        yield lexed.line_of(m.start()), f"{what} is used"
    for s in lexed.strings:
        if s.kind == "regex" or (s.kind == "template" and s.interpolated):
            continue
        if _SHAPE.match(s.value) and _ECB_STR.match(s.value):
            yield s.line, f"the algorithm name {s.value!r} selects ECB mode"
        elif _pkcs1_str(s.value):
            yield s.line, f"the name {s.value!r} selects PKCS#1 v1.5 padding"


def _modes(scan: Scan) -> Iterator[Finding]:
    yield from _each(scan, _py_modes, _js_modes)


_WEAK_CIPHER_STR = re.compile(
    r"(?i)\A(?:des|3des|des3|rc4|arcfour\d*|rc2|blowfish|des-[a-z0-9]+(?:-[a-z0-9]+)*"
    r"|rc4-[a-z0-9]+|rc2-[a-z0-9]+(?:-[a-z0-9]+)*|bf-[a-z0-9]+|blowfish-[a-z0-9]+"
    r"|cast5?-[a-z0-9]+|idea-[a-z0-9]+|seed-[a-z0-9]+)\Z"
)
_PY_CIPHER_MODULES = {"Crypto.Cipher", "Cryptodome.Cipher"}
_PY_WEAK_CIPHERS = {"DES", "DES3", "ARC2", "ARC4", "Blowfish", "CAST", "XOR"}
_PY_WEAK_ALGORITHMS = {"TripleDES", "ARC4", "ARC2", "Blowfish", "CAST5", "IDEA", "SEED"}
_PY_WEAK_MODULES = {"pyDes", "arc4", "rc4"}
_JS_CIPHER_CALLS = frozenset(
    {"createCipher", "createCipheriv", "createDecipher", "createDecipheriv", "getCipherInfo"}
)
_CRYPTOJS_WEAK = re.compile(r"\bCryptoJS\s*\.\s*(DES|TripleDES|RC4|RC4Drop|Rabbit|RabbitLegacy)\b")
_JS_WEAK_MODULES = {"crypto-js/tripledes", "crypto-js/rc4", "crypto-js/rabbit", "des.js", "rc4"}


def _py_ciphers(f: SourceFile) -> Iterator[Hit]:
    tree = _tree(f)
    imports = py_imports(tree)
    for node, dotted in py_refs(tree, imports):
        parts = dotted.split(".")
        if ".".join(parts[:2]) in _PY_CIPHER_MODULES and len(parts) >= 3:
            if parts[2] in _PY_WEAK_CIPHERS:
                yield node.lineno, f"the {parts[2]} cipher is used"
        elif parts[-1] in _PY_WEAK_ALGORITHMS and ".algorithms" in dotted:
            yield node.lineno, f"the {parts[-1]} cipher is used"
        elif parts[0] in _PY_WEAK_MODULES and parts[0] in imports and len(parts) >= 2:
            yield node.lineno, f"the {parts[0]} module implements a weak cipher"
    for call, name in py_calls(tree, imports):
        lowered = name.lower()
        if "cipher" not in lowered and "crypt" not in lowered:
            continue
        for a in [*call.args, *(k.value for k in call.keywords)]:
            s = str_value(a)
            if s is not None and _WEAK_CIPHER_STR.match(s.replace("_", "-")):
                yield call.lineno, f"the cipher name {s!r} is a weak cipher"


def _js_ciphers(f: SourceFile) -> Iterator[Hit]:
    lexed = _lexed(f)
    for call in js_calls(lexed, _JS_CIPHER_CALLS):
        for s in js_strings(lexed, call.open, call.close):
            if _WEAK_CIPHER_STR.match(s.value.replace("_", "-")):
                yield call.line, f"the cipher name {s.value!r} is a weak cipher"
    for m in _CRYPTOJS_WEAK.finditer(lexed.code):
        yield lexed.line_of(m.start()), f"CryptoJS {m.group(1)} is a weak cipher"
    for line, module in js_imported_modules(lexed):
        if module in _JS_WEAK_MODULES:
            yield line, f"the {module} module implements a weak cipher"


def _ciphers(scan: Scan) -> Iterator[Finding]:
    yield from _each(scan, _py_ciphers, _js_ciphers)


# ------------------------------------------------------------------ unauthenticated modes

_PY_PLAIN_MODES = {"MODE_CBC", "MODE_CTR", "MODE_CFB", "MODE_OFB", "MODE_ECB", "MODE_OPENPGP"}
_PY_PLAIN_MODE_CLASSES = {"CBC", "CTR", "CFB", "CFB8", "OFB", "ECB", "XTS"}
_JS_PLAIN_MODE_STR = re.compile(
    r"(?i)\A(?:[a-z0-9]+-\d+-(?:cbc|ctr|cfb\d*|ofb|ecb)(?:-[a-z0-9]+)*|aes-(?:cbc|ctr))\Z"
)
_JS_PLAIN_MODE_CODE = re.compile(r"\bmode\s*\.\s*(CBC|CTR|CFB|OFB|ECB)\b")
_AUTH_SUBSTRINGS = ("hmac", "cmac", "gcm", "ccm", "poly1305", "fernet", "aead", "secretbox")
_AUTH_TOKENS = {"mac", "eax", "ocb", "siv"}
_AUTH_STRING = re.compile(r"(?i)gcm|ccm|poly1305|hmac|\beax\b|\bocb\b")


def _authenticated(names: Iterable[str], strings: Iterable[str]) -> bool:
    for name in names:
        low = name.lower()
        if any(s in low for s in _AUTH_SUBSTRINGS) or _AUTH_TOKENS & set(tokens(name)):
            return True
    return any(_AUTH_STRING.search(s) for s in strings)


def _py_plain_mode(f: SourceFile) -> Iterator[Hit]:
    tree = _tree(f)
    imports = py_imports(tree)
    first = 0
    for node, dotted in py_refs(tree, imports):
        last = dotted.rsplit(".", 1)[-1]
        if last in _PY_PLAIN_MODES or (
            last in _PY_PLAIN_MODE_CLASSES and dotted.endswith(f"modes.{last}")
        ):
            first = first or node.lineno
    if not first:
        return
    names = [*imports, *imports.values()]
    for n in ast.walk(tree):
        if isinstance(n, ast.Name):
            names.append(n.id)
        elif isinstance(n, ast.Attribute):
            names.append(n.attr)
        elif isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            names.append(n.name)
    if not _authenticated(names, (s for _, s in py_strings(tree))):
        yield first, _PLAIN_MESSAGE


def _js_plain_mode(f: SourceFile) -> Iterator[Hit]:
    lexed = _lexed(f)
    first = 0
    for call in js_calls(lexed, _JS_CIPHER_CALLS):
        for s in js_strings(lexed, call.open, call.close):
            if _JS_PLAIN_MODE_STR.match(s.value):
                first = first or call.line
    for s in lexed.strings:
        if s.kind in ("single", "double") and re.fullmatch(r"(?i)aes-(cbc|ctr)", s.value):
            first = first or s.line
    m = _JS_PLAIN_MODE_CODE.search(lexed.code)
    if m:
        first = first or lexed.line_of(m.start())
    if not first:
        return
    names = re.findall(r"[A-Za-z_$][\w$]*", lexed.code)
    if not _authenticated(names, (s.value for s in lexed.strings if s.kind != "regex")):
        yield first, _PLAIN_MESSAGE


_PLAIN_MESSAGE = (
    "an unauthenticated cipher mode (CBC, CTR, CFB, OFB or ECB) is used and no MAC or "
    "authenticated-encryption name appears anywhere in this file"
)


def _plain_modes(scan: Scan) -> Iterator[Finding]:
    yield from _each(scan, _py_plain_mode, _js_plain_mode)


# ------------------------------------------------------------------ fixed nonce or IV

_AEAD = "cryptography.hazmat.primitives.ciphers.aead."
_AEAD_CLASSES = {"AESGCM", "AESCCM", "ChaCha20Poly1305", "AESGCMSIV", "AESOCB3"}
_MODES_WITH_IV = {"CBC", "CFB", "CFB8", "OFB", "CTR", "GCM"}
_JS_IV_KEY = re.compile(r"\b(iv|nonce|counter)\s*:\s*")
_FIXED_IV = "the IV or nonce is a fixed value written in the source"


def _py_nonce(f: SourceFile) -> Iterator[Hit]:
    tree = _tree(f)
    imports = py_imports(tree)
    assigns = py_single_assigns(tree)

    def is_aead(node: ast.expr) -> bool:
        for _ in range(2):
            if isinstance(node, ast.Name) and node.id in assigns:
                node = assigns[node.id]
        return (
            isinstance(node, ast.Call)
            and callee(node, imports).startswith(_AEAD)
            and (callee(node, imports).rsplit(".", 1)[-1] in _AEAD_CLASSES)
        )

    for call, name in py_calls(tree, imports):
        value: ast.expr | None = None
        if name.endswith(".new") and name.split(".")[:2] in (
            ["Crypto", "Cipher"],
            ["Cryptodome", "Cipher"],
        ):
            mode = arg_at(call, 1, "mode")
            if isinstance(mode, ast.Attribute) and mode.attr == "MODE_ECB":
                continue
            value = arg_at(call, 2, "iv", "nonce", "IV")
        elif name.startswith("cryptography.hazmat.primitives.ciphers.modes.") and (
            name.rsplit(".", 1)[-1] in _MODES_WITH_IV
        ):
            value = arg_at(call, 0, "initialization_vector", "nonce")
        elif (
            isinstance(call.func, ast.Attribute)
            and call.func.attr in ("encrypt", "decrypt")
            and is_aead(call.func.value)
        ):
            value = arg_at(call, 0, "nonce")
        if value is not None and py_is_constant(value, assigns):
            yield call.lineno, _FIXED_IV


def _js_nonce(f: SourceFile) -> Iterator[Hit]:
    lexed = _lexed(f)
    code = lexed.code
    defs = js_definitions(code)
    for call in js_calls(lexed, frozenset({"createCipheriv", "createDecipheriv"})):
        args = js_args(code, call.open, call.close)
        if len(args) >= 3 and js_is_constant(code[args[2][0] : args[2][1]], defs):
            yield call.line, _FIXED_IV
    for m in _JS_IV_KEY.finditer(code):
        end = m.end()
        depth = 0
        i = end
        while i < len(code):
            c = code[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif c == "," and depth == 0:
                break
            i += 1
        if js_is_constant(code[end:i], defs):
            yield lexed.line_of(m.start()), _FIXED_IV


def _nonces(scan: Scan) -> Iterator[Finding]:
    yield from _each(scan, _py_nonce, _js_nonce)


# ------------------------------------------------------------------ key sizes and curves

_ASYM = "cryptography.hazmat.primitives.asymmetric."
_CURVE = re.compile(
    r"(?i)\A(?:secp|sect|brainpoolp)(\d{3})[a-z]\d\Z|\Aprime(\d{3})v\d\Z|\AP-(\d{3})\Z"
)
_MODP = {"modp1": 768, "modp2": 1024, "modp5": 1536, "modp14": 2048, "modp15": 3072,
         "modp16": 4096, "modp17": 6144, "modp18": 8192}  # fmt: skip
_JS_KEYGEN = frozenset({"generateKeyPair", "generateKeyPairSync", "generateKey"})
_JS_SIZE = re.compile(r"\b(modulusLength|bits|primeLength)\s*:\s*(\d+)")


def _curve_bits(text: str) -> int | None:
    m = _CURVE.match(text)
    if not m:
        return None
    bits = int(next(g for g in m.groups() if g))
    return bits if bits in (160, 163, 192, 224, 233, 239, 256, 283, 384, 409, 521, 571) else None


def _floors(scan: Scan) -> tuple[int, int, int]:
    return (
        int(scan.arg("min_rsa_bits", 3072)),
        int(scan.arg("min_dh_bits", 2048)),
        int(scan.arg("min_ec_bits", 256)),
    )


def _py_sizes(f: SourceFile, rsa: int, dh: int, ec: int) -> Iterator[Hit]:
    tree = _tree(f)
    imports = py_imports(tree)
    assigns = py_single_assigns(tree)
    sized: dict[str, tuple[str, int, tuple[str, ...], int]] = {
        _ASYM + "rsa.generate_private_key": ("RSA", rsa, ("key_size",), 1),
        "Crypto.PublicKey.RSA.generate": ("RSA", rsa, ("bits",), 0),
        "Cryptodome.PublicKey.RSA.generate": ("RSA", rsa, ("bits",), 0),
        "rsa.newkeys": ("RSA", rsa, ("nbits",), 0),
        "paramiko.RSAKey.generate": ("RSA", rsa, ("bits",), 0),
        _ASYM + "dsa.generate_private_key": ("DSA", rsa, ("key_size",), 0),
        "Crypto.PublicKey.DSA.generate": ("DSA", rsa, ("bits",), 0),
        "Cryptodome.PublicKey.DSA.generate": ("DSA", rsa, ("bits",), 0),
        _ASYM + "dh.generate_parameters": ("Diffie-Hellman", dh, ("key_size",), 1),
    }  # fmt: skip
    for call, name in py_calls(tree, imports):
        spec = sized.get(name)
        if not spec:
            continue
        label, floor, kws, index = spec
        bits = py_int(arg_at(call, index, *kws), assigns)
        if bits is not None and bits < floor:
            yield call.lineno, f"{label} key size {bits} is below {floor} bits"
    for node, dotted in py_refs(tree, imports):
        if dotted.startswith(_ASYM + "ec."):
            bits = _curve_bits(dotted.rsplit(".", 1)[-1])
            if bits is not None and bits < ec:
                yield (
                    node.lineno,
                    f"elliptic curve {dotted.rsplit('.', 1)[-1]} has {bits} bits, below {ec}",
                )
    for line, s in py_strings(tree):
        bits = _curve_bits(s)
        if bits is not None and bits < ec and not s.startswith("P-"):
            yield line, f"elliptic curve {s} has {bits} bits, below {ec}"


def _js_sizes(f: SourceFile, rsa: int, dh: int, ec: int) -> Iterator[Hit]:
    lexed = _lexed(f)
    code = lexed.code
    for m in re.finditer(r"\bmodulusLength\s*:\s*(\d+)", code):
        if int(m.group(1)) < rsa:
            yield lexed.line_of(m.start()), f"key size {m.group(1)} is below {rsa} bits"
    for call in js_calls(lexed, _JS_KEYGEN):
        kind = next((s.value.lower() for s in js_strings(lexed, call.open, call.close)), "")
        for m in _JS_SIZE.finditer(code, call.open, call.close):
            if m.group(1) == "modulusLength":
                continue
            bits = int(m.group(2))
            floor = dh if m.group(1) == "primeLength" or kind == "dh" else rsa
            if bits < floor:
                yield call.line, f"key size {bits} is below {floor} bits"
    for call in js_calls(lexed, frozenset({"createDiffieHellman"})):
        args = js_args(code, call.open, call.close)
        if args:
            text = code[args[0][0] : args[0][1]].strip()
            if text.isdigit() and int(text) < dh:
                yield call.line, f"Diffie-Hellman prime of {text} bits is below {dh} bits"
    for call in js_calls(lexed, frozenset({"getDiffieHellman"})):
        for s in js_strings(lexed, call.open, call.close):
            if _MODP.get(s.value.lower(), dh) < dh:
                yield call.line, f"the group {s.value} is below {dh} bits"
    for s in lexed.strings:
        if s.kind in ("single", "double"):
            curve = _curve_bits(s.value)
            if curve is not None and curve < ec and not s.value.startswith("P-"):
                yield s.line, f"elliptic curve {s.value} has {curve} bits, below {ec}"


def _sizes(scan: Scan) -> Iterator[Finding]:
    rsa, dh, ec = _floors(scan)
    yield from _each(scan, lambda f: _py_sizes(f, rsa, dh, ec), lambda f: _js_sizes(f, rsa, dh, ec))


# ------------------------------------------------------------------ constant-time comparison

_SECRET_TAILS = frozenset(
    {
        ("mac",), ("hmac",), ("signature",), ("secret",), ("otp",), ("totp",), ("apikey",),
        ("csrftoken",), ("csrf", "token"), ("xsrf", "token"), ("auth", "token"),
        ("access", "token"), ("session", "token"), ("reset", "token"), ("api", "key"),
        ("api", "token"), ("secret", "key"),
    }
)  # fmt: skip


def _secret_operand_name(name: str) -> bool:
    t = tuple(tokens(name))
    return t[-1:] in _SECRET_TAILS or t[-2:] in _SECRET_TAILS


def _hmac_digest(node: ast.expr) -> bool:
    """`hmac.new(...).hexdigest()` and similar: a digest taken straight off an HMAC object."""
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
        return False
    if node.func.attr not in {"digest", "hexdigest"} or not isinstance(node.func.value, ast.Call):
        return False
    inner = callee(node.func.value, {})
    return "hmac" in inner.lower()


def _py_secret_operand(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        name = node.id
    elif isinstance(node, ast.Attribute):
        name = node.attr
    elif _hmac_digest(node):
        return "an HMAC digest"
    else:
        return ""
    return name if _secret_operand_name(name) else ""


def _py_compare(f: SourceFile) -> Iterator[Hit]:
    for n in ast.walk(_tree(f)):
        if not isinstance(n, ast.Compare):
            continue
        left = n.left
        for op, right in zip(n.ops, n.comparators, strict=True):
            if isinstance(op, (ast.Eq, ast.NotEq)) and not (
                isinstance(left, ast.Constant) or isinstance(right, ast.Constant)
            ):
                name = _py_secret_operand(left) or _py_secret_operand(right)
                if name:
                    yield (
                        n.lineno,
                        f"{name} is compared with {'==' if isinstance(op, ast.Eq) else '!='}",
                    )
            left = right


_JS_COMPARE = re.compile(r"(?<![=!<>])(===?|!==?)(?!=)")
_JS_LEFT = re.compile(r"((?:[\w$]+\s*(?:\?\.|\.)\s*)*[\w$]+)\s*(?:\([^()]*\))?\s*\Z")
_JS_RIGHT = re.compile(r"\A\s*((?:[\w$]+\s*(?:\?\.|\.)\s*)*[\w$]+)")
_JS_SKIP = {"null", "undefined", "true", "false", "NaN", "this"}


def _js_compare(f: SourceFile) -> Iterator[Hit]:
    lexed = _lexed(f)
    code = lexed.code
    for m in _JS_COMPARE.finditer(code):
        left_text = code[max(0, m.start() - 120) : m.start()]
        right_text = code[m.end() : m.end() + 120]
        if re.match(r"\s*[\"'`\d\-+!\[{]", right_text) or re.search(
            r"[\"'`]\s*\Z|(?<![\w$])\d[\d.]*\s*\Z", left_text
        ):
            continue
        lm, rm = _JS_LEFT.search(left_text), _JS_RIGHT.match(right_text)
        if not lm or not rm:
            continue
        names = [
            lm.group(1).replace(" ", "").split(".")[-1],
            rm.group(1).replace(" ", "").split(".")[-1],
        ]
        if any(n in _JS_SKIP for n in names) or re.match(r"\s*(typeof|void)\b", right_text):
            continue
        if names[0] == "digest" and "createHmac" in left_text:
            names[0] = "an HMAC digest"
        for name in names:
            if name == "an HMAC digest" or _secret_operand_name(name):
                yield lexed.line_of(m.start()), f"{name} is compared with {m.group(1)}"
                break


def _compare(scan: Scan) -> Iterator[Finding]:
    yield from _each(scan, _py_compare, _js_compare)


# ------------------------------------------------------------------ passwords and key derivation

_FAST_HASH = re.compile(r"\Ahashlib\.(?:md5|sha\d+(?:_\d+)?|blake2[bs]|new)\Z")
_PASSWORD = {"password", "passwd", "pwd", "passphrase", "pw"}
_NOT_RAW = {"hash", "hashed", "digest", "length", "len", "policy", "field", "regex", "min", "max"}
_DJANGO_WEAK = re.compile(
    r"\A(?:\w+\.)*(?:(?:Unsalted)?(?:MD5|SHA1)|Crypt|PlainText)PasswordHasher\Z"
)
_JS_FAST = frozenset(
    {
        "md5",
        "sha1",
        "sha224",
        "sha256",
        "sha384",
        "sha512",
        "MD5",
        "SHA1",
        "SHA256",
        "SHA512",
        "SHA384",
    }
)


def _is_password(name: str) -> bool:
    t = set(tokens(name))
    return bool(t & _PASSWORD) and not t & _NOT_RAW


def _py_password_hash(f: SourceFile) -> Iterator[Hit]:
    tree = _tree(f)
    imports = py_imports(tree)
    assigns = py_single_assigns(tree)

    def fast(call: ast.Call) -> bool:
        name = callee(call, imports)
        if _FAST_HASH.match(name):
            return True
        parts = name.split(".")
        return parts[:2] in (["Crypto", "Hash"], ["Cryptodome", "Hash"]) and parts[-1] == "new"

    def holds_password(nodes: Iterable[ast.expr]) -> bool:
        for node in nodes:
            for n in ast.walk(node):
                ident = (
                    n.id
                    if isinstance(n, ast.Name)
                    else n.attr
                    if isinstance(n, ast.Attribute)
                    else ""
                )
                if ident and _is_password(ident):
                    return True
        return False

    for call, _name in py_calls(tree, imports):
        args = [*call.args, *(k.value for k in call.keywords)]
        if fast(call) and holds_password(args):
            yield call.lineno, "a password is passed straight to a fast hash function"
        elif isinstance(call.func, ast.Attribute) and call.func.attr == "update":
            recv = call.func.value
            if isinstance(recv, ast.Name) and isinstance(assigns.get(recv.id), ast.Call):
                made = assigns[recv.id]
                if isinstance(made, ast.Call) and fast(made) and holds_password(args):
                    yield call.lineno, "a password is fed to a fast hash function"
    for line, s in py_strings(tree):
        if _DJANGO_WEAK.search(s):
            yield line, f"the password hasher {s!r} is not a slow password hash"


def _js_password_hash(f: SourceFile) -> Iterator[Hit]:
    lexed = _lexed(f)
    code = lexed.code

    def has_password(text: str) -> bool:
        return any(_is_password(w) for w in re.findall(r"[A-Za-z_$][\w$]*", text))

    for call in js_calls(lexed, frozenset({"createHash"})):
        pos = call.close + 1
        while True:
            m = re.compile(r"\s*\.\s*update\s*\(").match(code, pos)
            if not m:
                break
            close = match_close(code, m.end() - 1)
            if close < 0:
                break
            if has_password(code[m.end() : close]):
                yield call.line, "a password is fed to a fast hash function"
                break
            pos = close + 1
    for call in js_calls(lexed, _JS_FAST):
        if has_password(code[call.open + 1 : call.close]):
            yield call.line, f"a password is passed straight to {call.name}"


def _password_hash(scan: Scan) -> Iterator[Finding]:
    yield from _each(scan, _py_password_hash, _js_password_hash)


def _py_kdf(f: SourceFile, pbkdf2: int, bcrypt: int, scrypt: int) -> Iterator[Hit]:
    tree = _tree(f)
    imports = py_imports(tree)
    assigns = py_single_assigns(tree)
    kdf = "cryptography.hazmat.primitives.kdf."
    specs: dict[str, tuple[str, int, int, tuple[str, ...]]] = {
        "hashlib.pbkdf2_hmac": ("PBKDF2 iterations", pbkdf2, 3, ("iterations",)),
        kdf + "pbkdf2.PBKDF2HMAC": ("PBKDF2 iterations", pbkdf2, 99, ("iterations",)),
        "Crypto.Protocol.KDF.PBKDF2": ("PBKDF2 iterations", pbkdf2, 3, ("count",)),
        "Cryptodome.Protocol.KDF.PBKDF2": ("PBKDF2 iterations", pbkdf2, 3, ("count",)),
        "bcrypt.gensalt": ("bcrypt cost", bcrypt, 0, ("rounds",)),
        "hashlib.scrypt": ("scrypt N", scrypt, 99, ("n",)),
        kdf + "scrypt.Scrypt": ("scrypt N", scrypt, 2, ("n",)),
        "Crypto.Protocol.KDF.scrypt": ("scrypt N", scrypt, 3, ("N",)),
        "Cryptodome.Protocol.KDF.scrypt": ("scrypt N", scrypt, 3, ("N",)),
    }  # fmt: skip
    for call, name in py_calls(tree, imports):
        spec = specs.get(name)
        if not spec:
            continue
        label, floor, index, kws = spec
        value = py_int(arg_at(call, index, *kws), assigns)
        if value is not None and value < floor:
            yield call.lineno, f"{label} {value} is below the floor of {floor}"


def _js_kdf(f: SourceFile, pbkdf2: int, bcrypt: int, scrypt: int) -> Iterator[Hit]:
    lexed = _lexed(f)
    code = lexed.code
    for call in js_calls(lexed, frozenset({"pbkdf2", "pbkdf2Sync"})):
        args = js_args(code, call.open, call.close)
        if len(args) >= 3 and code[args[2][0] : args[2][1]].strip().isdigit():
            n = int(code[args[2][0] : args[2][1]])
            if n < pbkdf2:
                yield call.line, f"PBKDF2 iterations {n} is below the floor of {pbkdf2}"
    for m in re.finditer(r"\biterations\s*:\s*(\d+)", code):
        if int(m.group(1)) < pbkdf2:
            yield (
                lexed.line_of(m.start()),
                f"PBKDF2 iterations {m.group(1)} is below the floor of {pbkdf2}",
            )
    for call in js_calls(lexed, frozenset({"hash", "hashSync", "genSalt", "genSaltSync"})):
        if not call.prefix.lower().startswith("bcrypt"):
            continue
        args = js_args(code, call.open, call.close)
        index = 0 if call.name.startswith("genSalt") else 1
        if len(args) > index and code[args[index][0] : args[index][1]].strip().isdigit():
            n = int(code[args[index][0] : args[index][1]])
            if n < bcrypt:
                yield call.line, f"bcrypt cost {n} is below the floor of {bcrypt}"
    for call in js_calls(lexed, frozenset({"scrypt", "scryptSync"})):
        m2 = re.search(r"\bN\s*:\s*(\d+)", code[call.open : call.close])
        if m2 and int(m2.group(1)) < scrypt:
            yield call.line, f"scrypt N {m2.group(1)} is below the floor of {scrypt}"


def _kdf(scan: Scan) -> Iterator[Finding]:
    p = int(scan.arg("min_pbkdf2_iterations", 600_000))
    b = int(scan.arg("min_bcrypt_cost", 10))
    s = int(scan.arg("min_scrypt_n", 32_768))
    yield from _each(scan, lambda f: _py_kdf(f, p, b, s), lambda f: _js_kdf(f, p, b, s))


# ------------------------------------------------------------------ randomness for secrets

_SECURITY_TOKENS = {
    "token", "secret", "password", "passwd", "nonce", "salt", "session", "sid", "otp", "csrf",
    "xsrf", "credential", "apikey", "iv", "passphrase",
}  # fmt: skip
_KEY_BEFORE = {"api", "secret", "private", "encryption", "signing", "master", "auth", "crypto"}
_PY_RANDOM = {
    "random", "randint", "randrange", "choice", "choices", "getrandbits", "sample", "shuffle",
    "randbytes", "uniform",
}  # fmt: skip
_PY_SECRETS_BYTES = {"secrets.token_bytes", "secrets.token_hex", "secrets.token_urlsafe"}
MIN_RANDOM_BYTES = 16
_SHORT_OK = {"nonce", "salt", "iv"}  # these may be shorter than 128 bits


def _needs_full_length(name: str) -> bool:
    return _security_name(name) and not set(tokens(name)) & _SHORT_OK


def _security_name(name: str) -> bool:
    t = tokens(name)
    if set(t) & _SECURITY_TOKENS:
        return True
    return any(a in _KEY_BEFORE and b == "key" for a, b in zip(t, t[1:], strict=False))


class _RandomWalk(ast.NodeVisitor):
    def __init__(self, imports: dict[str, str]) -> None:
        self.imports = imports
        self.context: list[str] = []
        self.hits: list[Hit] = []

    def _with(self, names: list[str], node: ast.AST) -> None:
        self.context.extend(names)
        self.generic_visit(node)
        del self.context[len(self.context) - len(names) :]

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._with([node.name], node)

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

    def visit_Assign(self, node: ast.Assign) -> None:
        self._with([n for t in node.targets for n in _target_names(t)], node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._with(_target_names(node.target), node)

    def visit_Dict(self, node: ast.Dict) -> None:
        for k, v in zip(node.keys, node.values, strict=True):
            key = str_value(k) if k is not None else None
            self.context.extend([key] if key else [])
            self.visit(v)
            if key:
                self.context.pop()

    def visit_keyword(self, node: ast.keyword) -> None:
        self._with([node.arg] if node.arg else [], node)

    def visit_Call(self, node: ast.Call) -> None:
        name = callee(node, self.imports)
        secure = any(_security_name(c) for c in self.context)
        parts = name.split(".")
        if parts[0] == "random" and len(parts) == 2 and parts[1] in _PY_RANDOM and secure:
            self.hits.append(
                (node.lineno, f"{name} is not a secure random source but feeds a secret")
            )
        elif name.startswith("numpy.random.") and secure:
            self.hits.append(
                (node.lineno, f"{name} is not a secure random source but feeds a secret")
            )
        elif name in ("uuid.uuid1", "uuid.uuid4") and secure:
            self.hits.append(
                (node.lineno, f"{name} is used for a secret, and a UUID is not accepted")
            )
        elif name in _PY_SECRETS_BYTES or name == "os.urandom":
            n = py_int(arg_at(node, 0, "nbytes"), {})
            if (
                n is not None
                and n < MIN_RANDOM_BYTES
                and any(_needs_full_length(c) for c in self.context)
            ):
                self.hits.append((node.lineno, f"{n} random bytes are fewer than 16 (128 bits)"))
        self.generic_visit(node)


def _target_names(t: ast.expr) -> list[str]:
    if isinstance(t, ast.Name):
        return [t.id]
    if isinstance(t, ast.Attribute):
        return [t.attr]
    if isinstance(t, ast.Subscript):
        key = str_value(t.slice) if isinstance(t.slice, ast.Constant) else None
        return [key] if key else []
    if isinstance(t, (ast.Tuple, ast.List)):
        return [n for e in t.elts for n in _target_names(e)]
    return []


def _py_random(f: SourceFile) -> Iterator[Hit]:
    walk = _RandomWalk(py_imports(_tree(f)))
    walk.visit(_tree(f))
    yield from walk.hits


_JS_RANDOM_CALLS = frozenset({"random", "uuid", "uuidv4", "v4", "v1", "randomUUID", "randomBytes"})


def _js_random(f: SourceFile) -> Iterator[Hit]:
    lexed = _lexed(f)
    code = lexed.code
    for call in js_calls(lexed, _JS_RANDOM_CALLS):
        what = ""
        if call.name == "random" and call.prefix == "Math.":
            what = "Math.random is not a secure random source but feeds a secret"
        elif call.name in ("uuid", "uuidv4", "v4", "v1", "randomUUID"):
            if call.name in ("v4", "v1") and not call.prefix.lower().startswith("uuid"):
                continue
            what = f"{call.name}() makes a UUID, which is not accepted for a secret"
        elif call.name == "randomBytes":
            args = js_args(code, call.open, call.close)
            text = code[args[0][0] : args[0][1]].strip() if args else ""
            if text.isdigit() and int(text) < MIN_RANDOM_BYTES:
                what = f"{text} random bytes are fewer than 16 (128 bits)"
        if not what:
            continue
        line_start = code.rfind("\n", 0, call.start) + 1
        stmt = js_statement(code, call.start) if call.start - line_start > 0 else ""
        prev = code[code.rfind("\n", 0, max(0, line_start - 1)) + 1 : line_start].rstrip()
        if prev.endswith(("=", "(", ",", "+", ":", "?", "&&", "||", "=>")):
            stmt = prev + " " + stmt
        words = re.findall(r"[A-Za-z_$][\w$]*", stmt) + js_enclosing_names(code, call.start)
        if call.name == "randomBytes":
            if any(_needs_full_length(w) for w in words):
                yield call.line, what
        elif any(_security_name(w) for w in words):
            yield call.line, what


def _random(scan: Scan) -> Iterator[Finding]:
    yield from _each(scan, _py_random, _js_random)


# ------------------------------------------------------------------ the rules

_BLIND_SHARED = (
    "Python and JavaScript/TypeScript only; an algorithm chosen from configuration or a variable, "
    "a wrapper that hides the library call, and other languages are not seen."
)

_FLOOR_ARGS = (
    Arg("min_rsa_bits", "smallest RSA, DSA key size in bits accepted (default 3072)"),
    Arg("min_dh_bits", "smallest Diffie-Hellman prime in bits accepted (default 2048)"),
    Arg("min_ec_bits", "smallest elliptic-curve size in bits accepted (default 256)"),
)

RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsfcrypto.no-disallowed-hash",
        title="Source does not use MD2, MD4, MD5 or SHA-1",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_hash_detect(_DISALLOWED),
        blind_spots=(
            "Finds MD5 and SHA-1 named in hashlib, hmac, PyCryptodome, cryptography, Node crypto "
            "and CryptoJS calls. It cannot tell a security use from a checksum or a protocol that "
            "requires SHA-1 (HMAC-SHA-1 in TOTP, git object ids); Python's usedforsecurity=False "
            "is honoured. " + _BLIND_SHARED
        ),
        remedy="Use SHA-256 or stronger (or a purpose-built KDF for passwords).",
    ),
    Rule(
        id="asvsfcrypto.no-short-digest-hash",
        title="Source does not use a hash with a digest shorter than 256 bits",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_hash_detect(_SHORT),
        blind_spots=(
            "Flags MD2, MD4, MD5, SHA-1, SHA-224, SHA-512/224, SHA3-224 and RIPEMD wherever they "
            "are named; it cannot tell whether the use needs collision resistance (signatures, "
            "integrity) or not, and a truncated digest made from a longer hash is not seen. "
            + _BLIND_SHARED
        ),
        remedy="Use SHA-256, SHA-384, SHA-512 or SHA-3 with a 256-bit or longer digest.",
    ),
    Rule(
        id="asvsfcrypto.no-ecb-or-pkcs1v15",
        title="Source does not select ECB mode or PKCS#1 v1.5 padding",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_modes,
        blind_spots=(
            "Finds ECB and PKCS#1 v1.5 named in PyCryptodome, cryptography, python-rsa, Node and "
            "CryptoJS usage and in algorithm-name strings such as aes-128-ecb. PKCS#1 v1.5 "
            "signatures are flagged too although only the encryption use is clearly weak. "
            + _BLIND_SHARED
        ),
        remedy="Use an authenticated mode such as AES-GCM and RSA-OAEP (or an AEAD for the data).",
    ),
    Rule(
        id="asvsfcrypto.no-unapproved-cipher",
        title="Source does not use DES, 3DES, RC2, RC4, Blowfish, IDEA, CAST or SEED",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_ciphers,
        blind_spots=(
            "A ban list, not an approved list: it names the common weak ciphers in PyCryptodome, "
            "cryptography, Node crypto and CryptoJS calls and cipher-name strings. A cipher not on "
            "the list passes, and a legacy cipher used only to read old data is flagged. "
            + _BLIND_SHARED
        ),
        remedy="Use AES (256-bit) or ChaCha20-Poly1305 through the platform's crypto library.",
    ),
    Rule(
        id="asvsfcrypto.no-unauthenticated-cipher-mode",
        title="A file using CBC, CTR, CFB, OFB or ECB also names a MAC or authenticated mode",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_plain_modes,
        blind_spots=(
            "Looks per file: a file that selects an unauthenticated mode and holds no name "
            "containing hmac, cmac, gcm, ccm, poly1305, fernet, aead, secretbox, mac, eax, ocb or "
            "siv is reported. A MAC computed in another file is a false alarm, and a MAC that is "
            "named but never checked is not seen. " + _BLIND_SHARED
        ),
        remedy="Use an authenticated mode (AES-GCM, ChaCha20-Poly1305) or encrypt then MAC.",
    ),
    Rule(
        id="asvsfcrypto.no-fixed-nonce",
        title="An IV or nonce passed to a cipher is not a constant written in the source",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_nonces,
        blind_spots=(
            "Sees only a constant: a string or bytes literal, zero bytes, a name set once to one. "
            "A counter that repeats, a value derived from the message, a nonce reused across "
            "calls, or a nonce from a variable it cannot resolve is not seen. Covers PyCryptodome, "
            "cryptography modes and AEAD classes, Node createCipheriv and iv/nonce properties. "
            + _BLIND_SHARED
        ),
        remedy="Generate a fresh nonce for every encryption from the secure random source.",
    ),
    Rule(
        id="asvsfcrypto.key-sizes-meet-floor",
        title="Literal key sizes and curves in key generation meet the configured floor",
        kind=KIND_SOURCE,
        languages=LANGS,
        args=_FLOOR_ARGS,
        detect=_sizes,
        blind_spots=(
            "Reads integer literals (or names assigned once to one) given to RSA, DSA and "
            "Diffie-Hellman key generation and named elliptic curves. Sizes from configuration or "
            "computed values, keys generated outside the code, and symmetric key lengths are not "
            "seen. " + _BLIND_SHARED
        ),
        remedy="Generate keys at or above the floor: RSA 3072, 2048-bit DH groups, 256-bit curves.",
    ),
    Rule(
        id="asvsfcrypto.secrets-compared-in-constant-time",
        title="MACs, signatures and secret tokens are not compared with == or !=",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_compare,
        blind_spots=(
            "Judged by operand names ending in mac, hmac, signature, secret, otp, csrf token, "
            "session or access or api token, or api key, and by digests taken straight off an "
            "HMAC object; a comparison against a literal is ignored. A bare token or digest "
            "name is not flagged, so a secret held under such a name is missed, as is one "
            "compared in a helper; a public value named signature is flagged wrongly. "
            + _BLIND_SHARED
        ),
        remedy="Compare with hmac.compare_digest (Python) or crypto.timingSafeEqual (Node).",
    ),
    Rule(
        id="asvsfcrypto.password-not-fast-hashed",
        title="A password is not hashed directly with MD5, SHA-1 or SHA-2",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_password_hash,
        blind_spots=(
            "Finds a hashlib, PyCryptodome, Node createHash or CryptoJS call whose arguments name "
            "a password; a password held in a variable with another name, a hash of a derived "
            "value, and legitimate uses (checking a password against a breach list by its SHA-1 "
            "prefix) are not told apart. Django weak hasher names are found in strings. "
            + _BLIND_SHARED
        ),
        remedy="Hash passwords with Argon2id, scrypt, bcrypt or PBKDF2 through a password library.",
    ),
    Rule(
        id="asvsfcrypto.kdf-cost-floors",
        title="Literal PBKDF2, bcrypt and scrypt cost settings meet the configured floors",
        kind=KIND_SOURCE,
        languages=LANGS,
        args=(
            Arg("min_pbkdf2_iterations", "smallest PBKDF2 iteration count (default 600000)"),
            Arg("min_bcrypt_cost", "smallest bcrypt cost factor (default 10)"),
            Arg("min_scrypt_n", "smallest scrypt N (default 32768)"),
        ),
        detect=_kdf,
        blind_spots=(
            "Reads integer literals (or names assigned once) passed to PBKDF2, bcrypt and scrypt "
            "calls. Counts read from configuration, Argon2 settings, library defaults, passlib "
            "and framework password settings are not seen, and the defaults are a policy "
            "choice a pack can change. " + _BLIND_SHARED
        ),
        remedy="Raise the cost parameter to the floor or let the password library choose it.",
    ),
    Rule(
        id="asvsfcrypto.random-for-secrets",
        title="Secrets, tokens and nonces are not made with a non-secure random source or a UUID",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_random,
        blind_spots=(
            "Decides by names: a call to random, numpy.random, Math.random, uuid or a short "
            "secrets/randomBytes length that sits in a function or assignment named after a "
            "token, secret, password, nonce, salt, session, otp, csrf or an api/secret/private "
            "key. A secret made in a function with another name, or randomness passed through "
            "a helper, is not seen. " + _BLIND_SHARED
        ),
        remedy="Use secrets, os.urandom or crypto.randomBytes with at least 16 bytes.",
    ),
)
