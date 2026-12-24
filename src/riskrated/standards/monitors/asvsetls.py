"""Rules about TLS: certificate verification, unencrypted service URLs, client certificates.

* `tls-verification-not-disabled` (source): a call, option or assignment that turns certificate or
  host name verification off (`verify=False`, `rejectUnauthorized: false`, `check_hostname = False`,
  `ssl._create_unverified_context`, `cert_reqs=CERT_NONE`, `NODE_TLS_REJECT_UNAUTHORIZED = "0"`).
* `tls-verification-not-disabled-in-environment` (configuration, Dockerfile, CI): the same switches
  as environment variables and shell commands (`curl -k`, `wget --no-check-certificate`).
* `no-plain-service-urls-in-config` and `no-plain-service-urls-in-source`: an `http://`, `ws://`,
  `redis://`, `amqp://`, `ftp://` or `mqtt://` URL to a host that is not loopback, under a setting
  named like a URL, an endpoint or a host, or passed to an HTTP client call.
* `mtls-client-certificates-verified` (source): a TLS server that asks for client certificates
  without verifying them.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile, statements
from ..monitorkit.model import KIND_CONFIG, KIND_SOURCE
from ..monitorkit.x_e import (
    PLAIN_SCHEMES,
    Setting,
    in_code,
    js_text,
    norm,
    plain_url,
    settings,
)

_OFF_IF_FALSE = frozenset(
    {
        "verifyssl",
        "sslverify",
        "verifycerts",
        "verifycertificate",
        "verifycertificates",
        "validatecert",
        "validatecerts",
        "tlsverify",
        "strictssl",
        "rejectunauthorized",
        "checkhostname",
        "verifyhost",
        "verifypeer",
        "sslverifypeer",
        "verifytls",
        "sslverification",
        "verifyserver",
        "verifyservercertificate",
    }
)
_OFF_IF_TRUE = frozenset(
    {
        "insecureskipverify",
        "skiptlsverify",
        "skipsslverify",
        "skipverify",
        "sslnoverify",
        "tlsinsecure",
        "disablecertverification",
        "disablesslverification",
        "disabletlsverification",
        "disablecertificateverification",
        "gitsslnoverify",
    }
)
_ENV_ZERO = frozenset({"nodetlsrejectunauthorized", "pythonhttpsverify"})
_FALSY = ("false", "0", "no", "off")
_NOT_TLS_CALLS = frozenset({"decode", "loads", "decodetoken", "decodejwt"})


def _zero(v: object) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v == 0


def _off(v: object) -> bool:
    return v is False or _zero(v) or (isinstance(v, str) and v.strip().lower() in _FALSY)


def _on(v: object) -> bool:
    return v is True or (isinstance(v, str) and v.strip().lower() in ("true", "1", "yes", "on"))


def _tls_switch(s: Setting, *, python: bool) -> str | None:
    n = s.name
    if n in _OFF_IF_FALSE or (python and n == "verify" and s.context not in _NOT_TLS_CALLS):
        if any(_off(v) for v in s.values):
            return f"{n} is off: certificate verification is switched off"
    elif n in _OFF_IF_TRUE:
        if any(_on(v) for v in s.values):
            return f"{n} is on: certificate verification is skipped"
    elif n in _ENV_ZERO:
        if any(_zero(v) or v == "0" for v in s.values):
            return f"{n} is 0: certificate verification is switched off"
    return None


def _call_name(node: ast.Call) -> str:
    f = node.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


def _py_name(node: ast.AST) -> str:
    return (
        node.attr
        if isinstance(node, ast.Attribute)
        else node.id
        if isinstance(node, ast.Name)
        else ""
    )


def _is_server_context(tree: ast.Module) -> bool:
    return any(
        _py_name(n) in ("PROTOCOL_TLS_SERVER", "CLIENT_AUTH")
        for n in ast.walk(tree)
        if isinstance(n, (ast.Name, ast.Attribute))
    )


def _python_extras(f: SourceFile) -> Iterable[tuple[int, str]]:
    assert f.tree is not None
    server = _is_server_context(f.tree)
    for node in ast.walk(f.tree):
        if isinstance(node, (ast.Name, ast.Attribute)) and _py_name(node) in (
            "_create_unverified_context",
            "_create_stdlib_context",
        ):
            yield (
                node.lineno,
                "an unverified TLS context is created (ssl._create_unverified_context)",
            )
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if (
                    isinstance(t, ast.Attribute)
                    and t.attr == "verify_mode"
                    and _py_name(node.value) == "CERT_NONE"
                    and not server
                ):
                    yield (
                        node.lineno,
                        "verify_mode is CERT_NONE: the server certificate is not checked",
                    )
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg in ("cert_reqs", "ssl_cert_reqs") and (
                    _py_name(kw.value) == "CERT_NONE"
                    or (isinstance(kw.value, ast.Constant) and kw.value.value == "CERT_NONE")
                ):
                    yield node.lineno, f"{kw.arg}=CERT_NONE: the server certificate is not checked"


_JS_IDENTITY = re.compile(
    r"checkServerIdentity\s*[:=]\s*(?:\([\w\s,]*\)|\w+)\s*=>\s*(?:undefined|null|void\s+0|\{\s*\})"
)


def _verification(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        found: set[tuple[int, str]] = set()
        for s in settings(f):
            why = _tls_switch(s, python=f.tree is not None)
            if why:
                found.add((s.line, why))
        if f.tree is not None:
            found.update(_python_extras(f))
        elif f.lexed is not None:
            text = js_text(f)
            for m in _JS_IDENTITY.finditer(text):
                if not in_code(f, m.start()):
                    continue
                found.add(
                    (
                        f.lexed.line_of(m.start()),
                        "checkServerIdentity returns nothing: the host name is not checked",
                    )
                )
        for line, why in sorted(found):
            yield Finding(f.path, line, why)


# -- the same switches in environments and commands ------------------------------------------------

_SHELL_PREFILTER = re.compile(
    r"curl|wget|NODE_TLS|PYTHONHTTPSVERIFY|GIT_SSL|sslverify|strict-ssl|insecure-skip|no-verify-ssl",
    re.IGNORECASE,
)
# a command at the start of a statement, so prose that mentions one is not read as a command
_LEAD = r"^(?:(?:sudo|then|do|else|time|env|exec|\w+=\S*)\s+)*"
_SHELL_BAD: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(p, re.IGNORECASE), why)
    for p, why in (
        (r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0\b", "NODE_TLS_REJECT_UNAUTHORIZED=0"),
        (r"PYTHONHTTPSVERIFY\s*=\s*[\"']?0\b", "PYTHONHTTPSVERIFY=0"),
        (r"GIT_SSL_NO_VERIFY\s*=\s*[\"']?(1|true)\b", "GIT_SSL_NO_VERIFY is set"),
        (
            _LEAD + r"curl\b[^\n]*?\s(--insecure|-[A-Za-z]*k[A-Za-z]*)(?=\s|$)",
            "curl with -k/--insecure",
        ),
        (_LEAD + r"wget\b[^\n]*?\s--no-check-certificate\b", "wget --no-check-certificate"),
        (_LEAD + r"git\b[^\n]*?http\.sslVerify\s*[= ]\s*(false|0)\b", "git http.sslVerify false"),
        (_LEAD + r"(npm|yarn|pnpm)\b[^\n]*?strict-ssl\s*[= ]\s*false\b", "strict-ssl false"),
        (
            _LEAD + r"[\w./-]+\s[^\n]*?(--insecure-skip-tls-verify|--no-verify-ssl)\b",
            "an option that skips TLS verification",
        ),
    )
)
_ENV_WORDS = re.compile(
    r"(NODE_TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY|GIT_SSL_NO_VERIFY)[=\s]+[\"']?(\w+)"
)


def _shell(text: str) -> str | None:
    if not _SHELL_PREFILTER.search(text):
        return None
    for stmt in statements(text):
        for pattern, why in _SHELL_BAD:
            if pattern.search(stmt):
                return why
    return None


def _environment(scan: Scan) -> Iterable[Finding]:
    for f in scan.files:
        if f.instructions:
            for ins in f.instructions:
                if ins.name in ("ENV", "ARG"):
                    m = _ENV_WORDS.search(ins.args)
                    if m and (
                        (m.group(1) != "GIT_SSL_NO_VERIFY" and m.group(2) == "0")
                        or (m.group(1) == "GIT_SSL_NO_VERIFY" and m.group(2) in ("1", "true"))
                    ):
                        yield Finding(f.path, ins.line, f"{m.group(1)} is set to {m.group(2)}")
                elif ins.name in ("RUN", "CMD", "ENTRYPOINT"):
                    why = _shell(ins.args)
                    if why:
                        yield Finding(f.path, ins.line, why)
            continue
        if f.config is None:
            continue
        for s in settings(f):
            why = _tls_switch(s, python=False)
            if why:
                yield Finding(f.path, s.line, why)
        for e in f.config.entries:
            if isinstance(e.value, str):
                why = _shell(e.value)
                if why:
                    yield Finding(f.path, e.line, f"{e.dotted()}: {why}")


# -- unencrypted service URLs ----------------------------------------------------------------------

_URL_KEY = re.compile(
    r"(url|uri|urls|endpoint|endpoints|host|address|addr|origin|upstream|backend|server|target|"
    r"service|dsn|broker)$"
)
_NOT_A_SERVICE = re.compile(
    r"homepage|documentation|docs|licen[sc]e|schema|repository|repo|bugs|changelog|website|support|"
    r"issues|icon|logo|source|namespace|xmlns|author|reference|link|help|about|wiki|sponsor|funding|"
    r"contact|mirror|badge|image|avatar|description|readme|keywords"
)
_ENV_ITEM = re.compile(r"([A-Za-z_][\w]*)=(.*)")


def _service_key(names: tuple[str, ...]) -> bool:
    return bool(_URL_KEY.search(names[-1])) and not _NOT_A_SERVICE.search(" ".join(names))


def _config_urls(scan: Scan) -> Iterable[Finding]:
    seen = False
    for f in scan.files:
        assert f.config is not None
        values = {e.path: e.value for e in f.config.entries}
        for e in f.config.entries:
            if not isinstance(e.value, str):
                continue
            names = tuple(norm(p) for p in e.path if isinstance(p, str))
            value = e.value
            if names and names[-1] == "value":
                sibling = values.get((*e.path[:-1], "name"))
                if isinstance(sibling, str):
                    names = (*names[:-1], norm(sibling))
            m = _ENV_ITEM.fullmatch(value)
            if m and e.path and isinstance(e.path[-1], int):
                names, value = (*names, norm(m.group(1))), m.group(2).strip().strip("\"'")
            if not names or not _service_key(names) or "://" not in value:
                continue
            if value.split("://", 1)[0].lower() not in (*PLAIN_SCHEMES, *PLAIN_SCHEMES.values()):
                continue
            seen = True
            hit = plain_url(value)
            if hit:
                yield Finding(
                    f.path,
                    e.line,
                    f"{e.dotted()}: unencrypted {hit[0]}:// URL to {hit[1]} (use {PLAIN_SCHEMES[hit[0]]}://)",
                )
    if not seen:
        raise NotApplicable("no service URL setting was found")


_CLIENT_CALLS = frozenset(
    {
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "request",
        "urlopen",
        "Request",
        "fetch",
    }
)
_JS_CALL = re.compile(
    r"(?<![\w$.])(?:fetch|axios|got|ky|\w+\s*\.\s*(?:get|post|put|patch|delete|head|request))\s*\(\s*(?=[\"'])"
)


def _source_urls(scan: Scan) -> Iterable[Finding]:
    seen = False
    for f in scan.files:
        found: dict[tuple[int, str], None] = {}
        for s in settings(f):
            if not _service_key(s.path):
                continue
            for v in s.values:
                if isinstance(v, str) and "://" in v:
                    seen = True
                    hit = plain_url(v)
                    if hit:
                        found[(s.line, f"{s.name}: unencrypted {hit[0]}:// URL to {hit[1]}")] = None
        urls: list[tuple[int, str]] = []
        if f.tree is not None:
            for node in ast.walk(f.tree):
                if isinstance(node, ast.Call) and _call_name(node) in _CLIENT_CALLS:
                    args = [*node.args[:1], *(k.value for k in node.keywords if k.arg == "url")]
                    urls += [
                        (a.lineno, a.value)
                        for a in args
                        if isinstance(a, ast.Constant) and isinstance(a.value, str)
                    ]
        elif f.lexed is not None:
            text = js_text(f)
            for m in _JS_CALL.finditer(text):
                if not in_code(f, m.start()):
                    continue
                strs = f.lexed.strings_between(m.end(), m.end() + 1)
                if strs and strs[0].kind in ("single", "double"):
                    urls.append((strs[0].line, strs[0].value))
        for line, url in urls:
            if "://" in url:
                seen = True
            hit = plain_url(url, ("http", "ws"))
            if hit:
                found[
                    (line, f"a client call goes to an unencrypted {hit[0]}:// URL ({hit[1]})")
                ] = None
        for line, why in found:
            yield Finding(f.path, line, why)
    if not seen:
        raise NotApplicable("no service URL setting or client call with a URL was found")


# -- TLS servers that ask for client certificates --------------------------------------------------


def _mtls_python(f: SourceFile) -> Iterable[tuple[int, str]] | None:
    """Findings for a Python file that builds a client-certificate TLS server, None if it is not."""
    assert f.tree is not None
    if not _is_server_context(f.tree):
        return None
    ca_line = 0
    modes: dict[str, int] = {}
    for node in ast.walk(f.tree):
        if isinstance(node, ast.Call):
            if _call_name(node) == "load_verify_locations" or any(
                k.arg in ("cafile", "capath", "cadata") for k in node.keywords
            ):
                ca_line = ca_line or node.lineno
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Attribute) and t.attr == "verify_mode":
                    modes[_py_name(node.value)] = node.lineno
    asks = bool(modes.keys() & {"CERT_REQUIRED", "CERT_OPTIONAL"})
    if not ca_line and not asks:
        return None
    if asks:
        return []
    return [
        (
            ca_line,
            "a CA for client certificates is loaded, but verify_mode is never CERT_REQUIRED "
            "or CERT_OPTIONAL",
        )
    ]


def _mtls_js(f: SourceFile) -> Iterable[tuple[int, str]] | None:
    asks: dict[tuple[str, ...], int] = {}
    skips: dict[tuple[str, ...], int] = {}
    for s in settings(f):
        if s.name == "requestcert" and any(v is True for v in s.values):
            asks[s.path[:-1]] = s.line
        elif s.name == "rejectunauthorized" and any(v is False for v in s.values):
            skips[s.path[:-1]] = s.line
    if not asks:
        return None
    text = js_text(f)
    if re.search(r"\.\s*authorized\b|authorizationError", text):
        return []
    return [
        (
            line,
            "requestCert is true with rejectUnauthorized false, and the file never reads "
            "socket.authorized",
        )
        for path, line in asks.items()
        if path in skips
    ]


def _mtls(scan: Scan) -> Iterable[Finding]:
    seen = False
    for f in scan.files:
        res = _mtls_python(f) if f.tree is not None else _mtls_js(f)
        if res is None:
            continue
        seen = True
        for line, why in res:
            yield Finding(f.path, line, why)
    if not seen:
        raise NotApplicable("no TLS server that asks for client certificates was found")


_LANGS = ("python", "javascript", "typescript")
_CONFIG_LANGS = ("yaml", "toml", "json", "ini", "dotenv")

RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsetls.tls-verification-not-disabled",
        title="Source does not switch certificate or host name verification off",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_verification,
        blind_spots=(
            "Reads Python and JavaScript/TypeScript for the common switches: verify=False, "
            "rejectUnauthorized false, strictSSL false, check_hostname False, "
            "an unverified context, CERT_NONE on a client, a checkServerIdentity that returns "
            "nothing and NODE_TLS_REJECT_UNAUTHORIZED=0. A switch passed in a variable, a custom "
            "trust callback, other languages and TLS settings in a service's own configuration "
            "file are not seen. It does not check that internal certificates are trusted "
            "specifically."
        ),
        remedy="Remove the switch and trust the right CA (a CA bundle path) instead.",
    ),
    Rule(
        id="asvsetls.tls-verification-not-disabled-in-environment",
        title="Configuration, Dockerfiles and CI do not switch certificate verification off",
        kind=KIND_CONFIG,
        languages=(*_CONFIG_LANGS, "dockerfile"),
        detect=_environment,
        blind_spots=(
            "Reads settings and environment entries in YAML, TOML, JSON, INI, dotenv and "
            "Dockerfile files, and the shell commands in them (curl -k, wget "
            "--no-check-certificate, git http.sslVerify false, npm strict-ssl false). Commands "
            "inside scripts the files call, Makefile targets and values from a secrets store are "
            "not seen."
        ),
        remedy="Remove the switch and give the client the CA bundle it should trust.",
    ),
    Rule(
        id="asvsetls.no-plain-service-urls-in-config",
        title="Service URLs in configuration files do not use an unencrypted scheme",
        kind=KIND_CONFIG,
        languages=_CONFIG_LANGS,
        detect=_config_urls,
        blind_spots=(
            "Reads string values under keys named like a URL, endpoint, host or server, and "
            "reports http, ws, ftp, redis, amqp and mqtt URLs to hosts other than loopback or a "
            "documentation name. A URL built from parts, a placeholder host, a service reached "
            "through a mesh that adds TLS, and a fallback to plain transport written in code are "
            "not seen; an internal URL under a key with another name is missed."
        ),
        remedy="Use the encrypted scheme (https, wss, sftp, rediss, amqps, mqtts) for the service.",
    ),
    Rule(
        id="asvsetls.no-plain-service-urls-in-source",
        title="Source does not point a client at an unencrypted service URL",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_source_urls,
        blind_spots=(
            "Reads string literals assigned to names like a URL, endpoint or host, and the first "
            "argument of get, post, request, fetch and urlopen style calls; reports http, ws and "
            "other unencrypted schemes for hosts other than loopback or a documentation name. A "
            "URL built from parts or read from the environment, other languages, and a mesh that "
            "adds TLS are not seen."
        ),
        remedy="Use the encrypted scheme for the service and drop any fallback to the plain one.",
    ),
    Rule(
        id="asvsetls.mtls-client-certificates-verified",
        title="A TLS server that asks for client certificates verifies them",
        kind=KIND_SOURCE,
        languages=_LANGS,
        detect=_mtls,
        blind_spots=(
            "Finds Python TLS server contexts that load a CA for client certificates, or set a "
            "verify mode, and Node servers with requestCert true. It reports the verification "
            "left off (no CERT_REQUIRED or CERT_OPTIONAL; rejectUnauthorized false without "
            "reading socket.authorized). Client certificates verified by a proxy, an ingress or "
            "a mesh, other languages, and whether the identity inside is used only after the "
            "check, are not seen."
        ),
        remedy="Make the handshake verify the client certificate against the intended CA.",
    ),
)
