"""Rules about password fields in front-end code (OWASP ASVS V6.2.6 and V6.2.7).

Languages: JavaScript and TypeScript, including JSX and TSX (lexed, so comments and string
contents are not code). The rules find `<input>`, `<Input>`, `<TextField>` and `<TextInput>`
elements that are the user's password field (a `type`, `name`, `id` or `autoComplete` that says so)
and then read their attributes.

HTML, Jinja, Django, Vue and Svelte templates are not readable by the kit, so a server-rendered
login page is not seen. A rule reports `unavailable`, never `evidence`, when it finds no password
field element at all.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_SOURCE
from ..monitorkit.x_c import NOT_A_TYPED_PASSWORD, PASSWORD, js_window, tokens

LANGS = ("javascript", "typescript")
_TAG = re.compile(r"<(input|Input|TextField|TextInput)(?=[\s/>])")
_ATTR = re.compile(r"(?<![\w$.-])([A-Za-z_][\w:.-]*)\s*=\s*(\{|[\"'`])")
_SPREAD = re.compile(r"\{\s*\.\.\.")
MAX_TAG = 3000


@dataclass
class Attr:
    literal: str | None  # the string when the value is a plain string literal
    expr: str  # the original text of the value (an expression, or the string with quotes)


@dataclass
class Field_:
    line: int
    tag: str
    attrs: dict[str, Attr] = field(default_factory=dict)
    spread: bool = False

    def is_password(self) -> bool:
        for key in ("type", "name", "id", "autocomplete"):
            a = self.attrs.get(key)
            if a is None or a.literal is None:
                continue
            t = tokens(a.literal)
            if key == "type":
                if a.literal.lower() == "password":
                    return True
            elif t & PASSWORD and not t & NOT_A_TYPED_PASSWORD:
                return True
        return False


def _tag_end(code: str, start: int) -> int:
    depth = 0
    limit = min(len(code), start + MAX_TAG)
    i = start
    while i < limit:
        c = code[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        elif c == ">" and depth == 0:
            return i
        i += 1
    return -1


def _fields(f: SourceFile) -> list[Field_]:
    assert f.lexed is not None
    lexed, code = f.lexed, f.lexed.code
    by_offset = {s.offset: s for s in lexed.strings}
    out: list[Field_] = []
    for m in _TAG.finditer(code):
        end = _tag_end(code, m.end())
        if end < 0:
            continue
        fld = Field_(lexed.line_of(m.start()), m.group(1))
        body = code[m.end() : end]
        fld.spread = bool(_SPREAD.search(body))
        base = m.end()
        for a in _ATTR.finditer(body):
            name = a.group(1).lower()
            at = base + a.end() - 1
            if a.group(2) == "{":
                depth, j = 0, at
                while j < end:
                    if code[j] == "{":
                        depth += 1
                    elif code[j] == "}":
                        depth -= 1
                        if depth == 0:
                            break
                    j += 1
                inner = code[at + 1 : j].strip()
                literal = None
                if re.fullmatch(r"([\"'`])\s*\1", inner):
                    lit = by_offset.get(at + 1 + code[at + 1 : j].index(inner[0]))
                    literal = lit.value if lit else None
                fld.attrs[name] = Attr(literal, f.text[at + 1 : j])
            else:
                lit = by_offset.get(at)
                fld.attrs[name] = Attr(lit.value if lit else None, f.text[at : at + 1])
        out.append(fld)
    return out


def _password_fields(scan: Scan) -> list[tuple[SourceFile, Field_]]:
    return [(f, fld) for f in scan.files for fld in _fields(f) if fld.is_password()]


def _masked(scan: Scan) -> Iterable[Finding]:
    fields = _password_fields(scan)
    if not fields:
        raise NotApplicable(
            "no password input element was found in JavaScript/TypeScript (HTML and template "
            "files are not read)"
        )
    for f, fld in fields:
        a = fld.attrs.get("type")
        if a is not None and a.literal is not None and a.literal.lower() != "password":
            yield Finding(
                f.path, fld.line, f"password field has type {a.literal!r}: its text is shown"
            )
        elif a is None and fld.tag == "input" and not fld.spread:
            yield Finding(
                f.path, fld.line, "password field has no type attribute, so it is a text field"
            )


_LISTENER = re.compile(r"addEventListener\s*\(\s*['\"`]")
_ONPASTE_ASSIGN = re.compile(r"\bonpaste\s*=")
_PREVENT = re.compile(r"preventDefault\s*\(|return\s+false\b")


def _paste(scan: Scan) -> Iterable[Finding]:
    found: list[Finding] = []
    fields = _password_fields(scan)
    for f, fld in fields:
        a = fld.attrs.get("onpaste")
        if a is not None and _PREVENT.search(a.expr):
            found.append(Finding(f.path, fld.line, "password field blocks pasting (onPaste)"))
        c = fld.attrs.get("autocomplete")
        if c is not None and c.literal is not None and c.literal.lower() in ("off", "false"):
            found.append(
                Finding(
                    f.path,
                    fld.line,
                    "password field turns autocomplete off, which keeps password managers away",
                )
            )
    for f in scan.files:
        assert f.lexed is not None
        lexed, code = f.lexed, f.lexed.code
        by_offset = {s.offset: s for s in lexed.strings}
        for m in _LISTENER.finditer(code):
            event = by_offset.get(m.end() - 1)
            if event is None or event.value != "paste":
                continue
            if _PREVENT.search(code[m.end() : m.end() + 400]) and _password_near(f, m.start()):
                found.append(
                    Finding(f.path, lexed.line_of(m.start()), "a paste handler blocks pasting")
                )
        for m in _ONPASTE_ASSIGN.finditer(code):
            tail = code[m.end() : m.end() + 200]
            if _PREVENT.search(tail) and _password_near(f, m.start()):
                found.append(
                    Finding(f.path, lexed.line_of(m.start()), "an onpaste handler blocks pasting")
                )
    if not found and not fields:
        raise NotApplicable(
            "no password input element was found in JavaScript/TypeScript (HTML and template "
            "files are not read)"
        )
    return found


def _password_near(f: SourceFile, offset: int) -> bool:
    assert f.lexed is not None
    t = js_window(f.lexed, offset) | tokens(f.text[max(0, offset - 250) : offset])
    return bool(t & PASSWORD) and not t & NOT_A_TYPED_PASSWORD


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvscform.password-input-masked",
        title="Password input elements hide what is typed",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_masked,
        blind_spots=(
            "Reads <input>, <Input>, <TextField> and <TextInput> elements in JavaScript, "
            "TypeScript, JSX and TSX whose type, name, id or autoComplete says password. HTML, "
            "Jinja, Django, Vue and Svelte templates are not read, so a server-rendered form is "
            "not seen; a type given as an expression is trusted; a custom component is not seen."
        ),
        remedy='Give the password field type="password" (a show/hide toggle may switch it).',
    ),
    Rule(
        id="asvscform.paste-and-managers-allowed",
        title="Password fields allow pasting and password managers",
        kind=KIND_SOURCE,
        languages=LANGS,
        detect=_paste,
        blind_spots=(
            "Finds onPaste handlers that cancel the event, autoComplete=off on a password field, "
            "and paste listeners that cancel the event next to the word password, in "
            "JavaScript/TypeScript. A handler defined elsewhere and attached by name, templates "
            "in HTML, Vue or Svelte, and scripts that block paste on a page by other means are "
            "not seen."
        ),
        remedy="Remove the paste blocker and autocomplete=off; use autocomplete=current-password "
        "or new-password.",
    ),
)
