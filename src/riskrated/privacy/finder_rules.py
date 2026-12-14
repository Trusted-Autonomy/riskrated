"""Line-pattern passes of the candidate finder: SQL, and the conservative per-language patterns for
TypeScript/JavaScript, Rust, C, C++, Go, Java, C# and JSON.

Each pass returns `Hit`s: (line, name, kind). It reads the lexed file (`finder_lex.Scanned`) so
nothing inside a comment or a string body is matched, except JSON-style quoted keys, which are
read from the text with comments removed. The patterns recognise declarations (variables, fields,
properties, parameters, struct fields, column definitions), `name:` pairs and quoted keys, and
assignments to `.name`. They do not parse: a pattern that fits the shape of a declaration fits
other code of the same shape, and a declaration written in a shape no pattern knows is missed.
The documentation lists the known gaps.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from .finder_lex import Scanned
from .finder_names import NameTable

Hit = tuple[int, str, str]  # (line, name as written, kind)

_IDENT = r"[A-Za-z_$][\w$]*"
_MODS = r"(?:(?:public|private|protected|readonly|static|declare|abstract|override)\s+)*"
_M = re.MULTILINE
_I = re.IGNORECASE


@dataclass(frozen=True)
class Rule:
    pattern: re.Pattern[str]
    kind: str = "field"
    on: str = "bare"             # which lexed text the pattern reads: "bare" or "code"
    multi: bool = False          # group 1 is a comma list of identifiers
    params: bool = False         # group 1 is a parameter list: take each parameter's name
    reject: frozenset[str] = frozenset()  # group 1 is a word that voids the match (`return x;`)
    name_group: int = 1


def _rule(pattern: str, flags: int = 0, **kw: object) -> Rule:
    return Rule(re.compile(pattern, flags), **kw)  # type: ignore[arg-type]


_NOT_A_TYPE = frozenset({
    "return", "throw", "new", "delete", "else", "case", "goto", "yield", "await", "typeof",
    "sizeof", "in", "is", "as", "not", "and", "or", "do", "import", "using", "package",
    "namespace", "extends", "implements", "break", "continue", "assert", "instanceof", "throws",
    "struct", "class", "enum", "union", "interface", "record", "typedef", "include", "define",
    "if", "while", "for", "switch", "default", "from", "when",
})

_GENERIC = r"(?:<[^;(){}=<>]*(?:<[^;(){}=<>]*>[^;(){}=<>]*)*>)?"
_DOTTED_TYPE = rf"[A-Za-z_]\w*(?:\.\w+)*{_GENERIC}(?:\[\])*"
_SCOPED_TYPE = rf"[A-Za-z_]\w*(?:::\w+)*{_GENERIC}"
_AFTER_DECL = r"(?:=(?![=>])|;|,|\)|\[|\{\s*(?:get|set|init)\b|=>)"

# `name = ...` at a statement start or after `{` / `,`; and assignment to a member `.name = ...`
_BARE_ASSIGN = _rule(rf"(?:^|[{{,])[ \t]*({_IDENT})[ \t]*=(?![=>])", _M)
_MEMBER_ASSIGN = _rule(rf"(?:->|\.)({_IDENT})[ \t]*=(?![=>])")
# a quoted key: `"name": ...` at a line start or after `{` / `,`
_QUOTED_KEY = _rule(
    r"""(?:^|[{,])[ \t]*["']([^"'\\\n]{1,64})["'][ \t]*:(?!:)""", _M, kind="key", on="code",
)


def _decl(type_pattern: str, pointer: bool, flags: int = 0) -> Rule:
    sep = r"(?:[ \t]+[*&]*[ \t]*|[ \t]*[*&]+[ \t]*)" if pointer else r"[ \t]+"
    return _rule(
        rf"(?<![\w.$:])({type_pattern}){sep}({_IDENT})[ \t]*{_AFTER_DECL}", flags,
        reject=_NOT_A_TYPE, name_group=2,
    )


_GO_TYPE = r"(?:\*|\[\d*\]|map\[[^\]\n]*\])*[A-Za-z_][\w.]*(?:\[[^\]\n]*\])?"

RULES: dict[str, tuple[Rule, ...]] = {
    "js": (
        _rule(rf"\b(?:const|let|var)\s+({_IDENT})"),
        _rule(rf"(?:^|[{{,(;])[ \t]*{_MODS}({_IDENT})\??[ \t]*:(?!:)", _M),
        _rule(rf"^[ \t]*{_MODS}({_IDENT})[ \t]*=(?![=>])", _M),
        _MEMBER_ASSIGN,
        _rule(r"\bfunction\b[^(\n]*\(([^)]*)\)", params=True),
        _rule(r"\(([^()]*)\)[ \t]*=>", params=True),
        _rule(rf"\b({_IDENT})[ \t]*=>"),
        _QUOTED_KEY,
    ),
    "rust": (
        _rule(rf"\blet\s+(?:mut\s+)?({_IDENT})"),
        _rule(rf"(?:^|[{{,(])[ \t]*(?:pub(?:\([^)\n]*\))?[ \t]+)?({_IDENT})[ \t]*:(?!:)", _M),
        _rule(rf"\b(?:const|static)\s+(?:mut\s+)?({_IDENT})[ \t]*:"),
        _MEMBER_ASSIGN,
        _QUOTED_KEY,
    ),
    "go": (
        _rule(rf"\bvar\s+({_IDENT})"),
        _rule(rf"^[ \t]*((?:{_IDENT}[ \t]*,[ \t]*)*{_IDENT})[ \t]*:=", _M, multi=True),
        _rule(
            rf"^[ \t]*((?:{_IDENT}[ \t]*,[ \t]*)*{_IDENT})[ \t]+{_GO_TYPE}"
            r"[ \t]*(?:`[^`\n]*`)?[ \t]*,?[ \t]*$", _M, multi=True,
        ),
        _rule(rf"(?:^|[(,])[ \t]*({_IDENT})[ \t]+{_GO_TYPE}[ \t]*[,)]", _M),
        _rule(rf"(?:^|[{{,(])[ \t]*({_IDENT})[ \t]*:(?![=:])", _M),
        _BARE_ASSIGN,
        _MEMBER_ASSIGN,
        _QUOTED_KEY,
    ),
    "java": (
        _decl(_DOTTED_TYPE, pointer=False),
        _BARE_ASSIGN,
        _MEMBER_ASSIGN,
        _QUOTED_KEY,
    ),
    "csharp": (
        _decl(_DOTTED_TYPE, pointer=False),
        _BARE_ASSIGN,
        _MEMBER_ASSIGN,
        _QUOTED_KEY,
    ),
    "c": (
        _decl(_SCOPED_TYPE, pointer=True),
        _BARE_ASSIGN,
        _MEMBER_ASSIGN,
        _QUOTED_KEY,
    ),
    "cpp": (
        _decl(_SCOPED_TYPE, pointer=True),
        _BARE_ASSIGN,
        _MEMBER_ASSIGN,
        _QUOTED_KEY,
    ),
    "json": (_QUOTED_KEY,),
}

# Logging calls: the arguments of each match are searched for candidate names. A pattern ending in
# `\(` is followed to its closing parenthesis; a stream pattern (`<<`) to the end of the statement.
_JAVA_LOG = (
    r"\b[\w.]*(?:[Ll]og(?:ger)?|LOG(?:GER)?)\.(?:trace|debug|info|warn|warning|error|fatal|"
    r"severe|fine|finer|finest|log)\s*\("
)
_C_LOG = (
    r"\b(?:printf|fprintf|dprintf|vprintf|vfprintf|puts|syslog|perror)\s*\(",
    r"\b(?:LOG|ALOG[A-Z]?|LOG_[A-Z]+|log_\w+)\s*\(",
)
LOG_CALLS: dict[str, tuple[tuple[str, bool], ...]] = {
    "js": (
        (r"\bconsole\.(?:log|info|warn|error|debug|trace)\s*\(", False),
        (r"\b[\w$.]*[Ll]og(?:ger)?\w*\.(?:log|info|warn|warning|error|debug|trace|fatal|"
         r"verbose)\s*\(", False),
    ),
    "rust": (
        (r"\b(?:println|eprintln|print|eprint|dbg|error|warn|info|debug|trace)!\s*\(", False),
    ),
    "go": (
        (r"\b[\w.]*(?:[Ll]og|[Ll]ogger|slog|zap)\.[A-Z]\w*\s*\(", False),
        (r"\bfmt\.F?[Pp]rint\w*\s*\(", False),
    ),
    "java": (
        (_JAVA_LOG, False),
        (r"\bSystem\.(?:out|err)\.(?:print|println|printf|format)\s*\(", False),
    ),
    "csharp": (
        (r"\b[\w.]*(?:[Ll]og(?:ger)?|LOG)\.(?:Log\w*|Trace|Debug|Information|Info|Warn|Warning|"
         r"Error|Critical|Fatal)\s*\(", False),
        (r"\b(?:Console|Debug)\.Write(?:Line)?\s*\(", False),
    ),
    "c": tuple((p, False) for p in _C_LOG),
    "cpp": (
        *((p, False) for p in _C_LOG),
        (r"\bstd::(?:cout|cerr|clog)\s*<<", True),
        (r"\bspdlog::\w+\s*\(", False),
        (r"\b[\w.]*[Ll]ogger(?:->|\.)\w+\s*\(", False),
    ),
}
_COMPILED_LOGS = {
    lang: tuple((re.compile(p), stream) for p, stream in calls) for lang, calls in LOG_CALLS.items()
}
_WORD = re.compile(r"[A-Za-z_]\w*")
_MAX_ARGS = 4000


def _names(rule: Rule, m: re.Match[str]) -> Iterator[tuple[int, str]]:
    """(offset, name) pairs a rule match yields."""
    group = rule.name_group
    if rule.reject and m.group(1).rsplit(".", 1)[-1] in rule.reject:
        return
    text = m.group(group)
    base = m.start(group)
    if rule.multi:
        for ident in re.finditer(_IDENT, text):
            yield base + ident.start(), ident.group()
    elif rule.params:
        offset = 0
        for chunk in text.split(","):
            head = re.match(rf"\s*(?:\.\.\.)?({_IDENT})\s*(?:[=:?]|$)", chunk)
            if head:
                yield base + offset + head.start(1), head.group(1)
            offset += len(chunk) + 1
    else:
        yield base, text


def pattern_hits(scanned: Scanned, lang: str, table: NameTable) -> list[Hit]:
    hits: list[Hit] = []
    for rule in RULES[lang]:
        source = scanned.bare if rule.on == "bare" else scanned.code
        for m in rule.pattern.finditer(source):
            for offset, name in _names(rule, m):
                if table.match(name):
                    hits.append((scanned.line_of(offset), name, rule.kind))
    return hits


def _args_end(bare: str, start: int, stream: bool) -> int:
    depth = 0
    limit = min(len(bare), start + _MAX_ARGS)
    for k in range(start, limit):
        ch = bare[k]
        if ch == ";" and depth <= 0:
            return k
        if stream:
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                return k
            depth -= 1
    return limit


def log_hits(scanned: Scanned, lang: str, table: NameTable) -> list[Hit]:
    hits: list[Hit] = []
    for pattern, stream in _COMPILED_LOGS.get(lang, ()):
        for m in pattern.finditer(scanned.bare):
            end = _args_end(scanned.bare, m.end(), stream)
            for word in _WORD.finditer(scanned.bare, m.end(), end):
                if table.match(word.group()):
                    hits.append((scanned.line_of(word.start()), word.group(), "log-call"))
    return hits


# ---- SQL ----

_SQL_IDENT = r'"[^"\n]+"|`[^`\n]+`|\[[^\]\n]+\]|[A-Za-z_][\w$]*'
_CREATE_TABLE = re.compile(
    r"\bCREATE\s+(?:(?:GLOBAL\s+|LOCAL\s+)?(?:TEMP|TEMPORARY)\s+|UNLOGGED\s+|VIRTUAL\s+|"
    rf"EXTERNAL\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:{_SQL_IDENT})"
    rf"(?:\s*\.\s*(?:{_SQL_IDENT}))*\s*\(",
    _I,
)
_ALTER_TABLE = re.compile(r"\bALTER\s+TABLE\b", _I)
_ADD_COLUMN = re.compile(
    rf"\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?({_SQL_IDENT})", _I
)
_ITEM_HEAD = re.compile(rf"\s*({_SQL_IDENT})")
_CONSTRAINT_WORDS = frozenset({
    "PRIMARY", "FOREIGN", "UNIQUE", "CONSTRAINT", "CHECK", "KEY", "INDEX", "EXCLUDE", "LIKE",
    "PERIOD", "FULLTEXT", "SPATIAL",
})


def _sql_name(token: str) -> str | None:
    """The column name, or None when the token is a constraint keyword."""
    if token[0] in '"`[':
        return token[1:-1]
    return None if token.upper() in _CONSTRAINT_WORDS else token


def _close_paren(text: str, open_at: int) -> int:
    depth = 0
    for k in range(open_at, len(text)):
        if text[k] == "(":
            depth += 1
        elif text[k] == ")":
            depth -= 1
            if depth == 0:
                return k
    return len(text)


def sql_hits(scanned: Scanned, table: NameTable) -> list[Hit]:
    text = scanned.bare
    hits: list[Hit] = []

    def add(offset: int, token: str) -> None:
        name = _sql_name(token)
        if name is not None and table.match(name):
            hits.append((scanned.line_of(offset), name, "column"))

    for m in _CREATE_TABLE.finditer(text):
        open_at = m.end() - 1
        close = _close_paren(text, open_at)
        item_start, depth = open_at + 1, 0
        for k in range(open_at + 1, close + 1):
            ch = text[k] if k < close else ","
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch == "," and depth == 0:
                head = _ITEM_HEAD.match(text, item_start, k)
                if head:
                    add(head.start(1), head.group(1))
                item_start = k + 1
    for m in _ALTER_TABLE.finditer(text):
        stop = text.find(";", m.end())
        stop = len(text) if stop == -1 else stop
        for col in _ADD_COLUMN.finditer(text, m.end(), stop):
            add(col.start(1), col.group(1))
    return hits
