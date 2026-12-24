"""Read the commands a CI configuration runs. Text only: nothing is run.

A CI YAML file gives `CiCommand`s: the string values under command-bearing keys (`run`, `script`,
`uses`, `image`, `command`, ...). A comment never appears (the YAML parser drops it). A command is
split into shell statements; a statement that installs or prints something is not a run of the
named tool. A command is *advisory* when its step cannot fail the build: `|| true`,
`continue-on-error: true`, `allow_failure: true`.

A CI command may call a repository shell script (`./scripts/scan.sh`, `bash scripts/scan.sh`,
`source ci/env.sh`). `script_refs` finds those calls and `script_statements` reads the script as
text, one level deep: comments, quoted strings and heredoc bodies are masked, so a tool named only
there does not count.

What this cannot see: a script called by a script, a tool run inside a Makefile target, a command
a script builds at run time, a reusable workflow in another repository, `working-directory`, and
whether a tool's exit status is checked (also inside a script).
"""

from __future__ import annotations

import posixpath
import re
import shlex
from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass

from .config import Entry
from .files import SourceFile

COMMAND_KEYS = frozenset(
    {
        "run",
        "script",
        "before_script",
        "after_script",
        "command",
        "commands",
        "uses",
        "image",
        "entrypoint",
        "args",
        "cmd",
        "bash",
        "pwsh",
        "powershell",
        "sh",
        "task",
        "template",
        "docker",
        "orb",
    }
)
_ADVISORY_KEYS = ("continue-on-error", "allow_failure")
_ADVISORY_TEXT = re.compile(r"\|\|\s*(true|:|exit\s+0)\b|;\s*true\s*$")
_SPLIT = re.compile(r"&&|\|\||;|\||\n")
_INSTALL = re.compile(
    r"\b(pip3?|pipx|uv|npm|yarn|pnpm|npx --yes|apt(-get)?|apk|brew|cargo|go|gem|choco|dnf|yum|"
    r"conda|poetry|pdm|bundle|composer)\b\s+(?:\S+\s+)*?(install|add|i|ci|get)\b"
)
_PRINTING = re.compile(r"^\s*(echo|printf|cat|#)\b")
_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "source", "."})
_SHELL_OPTS_WITH_VALUE = frozenset({"-o", "+o", "-O", "+O"})
_WRAPPERS = frozenset({"sudo", "env", "time", "exec", "nohup", "command"})
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
_DYNAMIC = re.compile(r"[$`{}*?\[\]~]|^[/-]")
_HEREDOC = re.compile(r"<<(-?)[ \t]*(?:'([^'\n]+)'|\"([^\"\n]+)\"|\\?([A-Za-z_]\w*))")
_ERREXIT = re.compile(r"(?m)^[ \t]*set[ \t]+(?:-[A-Za-z]*e[A-Za-z]*\b|.*-o[ \t]+errexit\b)")
_SHEBANG_E = re.compile(r"\A#![^\n]*[ \t]-[A-Za-z]*e[A-Za-z]*\b")
_VAR = re.compile(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))")
_ASSIGN = re.compile(
    r"[ \t]*(?:(?:export|readonly|local|declare|typeset)(?:[ \t]+-[A-Za-z]+)*[ \t]+)?"
    r"([A-Za-z_]\w*)="
)
_UNQUOTED_VALUE = re.compile(r"[^\s;&|<>()`'\"\\]*")


@dataclass(frozen=True)
class CiCommand:
    file: str
    line: int
    key: str  # the command-bearing key it sits under ("run", "uses", ...)
    text: str  # the whole value
    job: tuple[str | int, ...]  # the job it belongs to (see `job_of`)
    advisory: bool
    step: str = ""  # the step's `name`, else "step N" (1-based); "" when the file has no steps

    @property
    def is_uses(self) -> bool:
        return self.key in ("uses", "image", "orb", "template", "docker")

    def statements(self) -> list[str]:
        """The shell statements that could run a tool (installs and prints removed)."""
        if self.is_uses:
            return [self.text.strip()]
        return statements(self.text)


def statements(text: str) -> list[str]:
    out = []
    for raw in _SPLIT.split(re.sub(r"\\\r?\n", " ", text)):
        stmt = re.sub(r"(^|\s)#.*$", "", raw).strip()
        if not stmt or _PRINTING.match(stmt) or _INSTALL.search(stmt):
            continue
        out.append(stmt)
    return out


@dataclass(frozen=True)
class ScriptRef:
    """A repository script a CI command names. `explicit`: it is named as a script (a shell
    interpreter and a path, or a `.sh`/`.bash` name), so failing to read it is worth reporting;
    any other `path/with/slash` is followed only when it is a project file."""

    path: str  # normalised, relative to the project root
    explicit: bool
    has_args: bool = False  # the call passes arguments to the script


@dataclass(frozen=True)
class ScriptStatement:
    text: str
    line: int  # the line the statement starts on in the script
    advisory: bool  # its line cannot fail the script: `|| true`, `; true`


def _tokens(stmt: str) -> list[str]:
    try:
        return shlex.split(stmt, comments=False, posix=True)
    except ValueError:
        return stmt.split()


def _project_path(token: str) -> str | None:
    """`token` as a path inside the project, or None for a dynamic, absolute or escaping one."""
    if not token or _DYNAMIC.search(token):
        return None
    norm = posixpath.normpath(token)
    if norm == ".." or norm.startswith("../"):
        return None
    return norm


def _script_token(tokens: list[str]) -> tuple[str, bool, bool] | None:
    """(the script a statement runs, explicit, has arguments), or None: not a script call."""
    i = 0
    while i < len(tokens):
        if tokens[i] in _WRAPPERS:
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                i += 1
        elif _ASSIGNMENT.match(tokens[i]):
            i += 1
        else:
            break
    if i >= len(tokens):
        return None
    prog, rest = tokens[i], tokens[i + 1 :]
    if posixpath.basename(prog) in _SHELLS and posixpath.dirname(prog) in ("", "/bin", "/usr/bin"):
        j = 0
        while j < len(rest) and rest[j].startswith(("-", "+")):
            opt = rest[j]
            if opt == "-c" or (opt.startswith("-") and not opt.startswith("--") and "c" in opt):
                return None  # `bash -c "..."`: an inline command, not a script
            j += 2 if opt in _SHELL_OPTS_WITH_VALUE else 1
        return (rest[j], True, len(rest) > j + 1) if j < len(rest) else None
    if "/" in prog or prog.endswith((".sh", ".bash")):
        return prog, prog.endswith((".sh", ".bash")), bool(rest)
    return None


def script_refs(cmd: CiCommand, paths: frozenset[str]) -> list[ScriptRef]:
    """The repository scripts `cmd` runs (one level: what those scripts run is not followed).

    A token with `$`, `{`, a glob or `~`, an absolute path and a path above the project root are
    ignored: they cannot be resolved to a project file by reading text.
    """
    if cmd.is_uses:
        return []
    out: dict[str, ScriptRef] = {}
    for stmt in cmd.statements():
        got = _script_token(_tokens(stmt))
        if got is None:
            continue
        token, explicit, has_args = got
        norm = _project_path(token)
        if norm is None:
            continue
        if explicit or norm in paths:
            out.setdefault(norm, ScriptRef(norm, explicit, has_args))
    return list(out.values())


class _Vars:
    """Literal shell variable values by line: `NAME=value`, in order, one pass.

    `timeline[name]` lists (line, value); value None is an assignment that is not literal (a
    command substitution or an expression). `used_unresolved` collects the names of such variables
    a command uses as a whole word."""

    def __init__(self, timeline: dict[str, list[tuple[int, str | None]]]) -> None:
        self.timeline = timeline
        self.used_unresolved: dict[str, None] = {}

    def at(self, line: int, name: str) -> tuple[bool, str | None]:
        """(known, value) of `name` as set before `line` (0-based)."""
        for ln, value in reversed(self.timeline.get(name, ())):
            if ln < line:
                return True, value
        return False, None


def _literal(body: str, known: _Vars, line: int) -> str | None:
    """`body` with `$NAME` replaced by an already literal value; None when any other expansion
    (an unknown or non-literal variable, `${X:-d}`, `$1`) is left."""
    unresolved = False

    def sub(m: re.Match[str]) -> str:
        nonlocal unresolved
        got = known.at(line, m.group(1) or m.group(2))[1]
        unresolved = unresolved or got is None
        return got or ""

    value = _VAR.sub(sub, body)
    return None if unresolved or "$" in value else value


def _assignments(text: str, masked: str) -> _Vars:
    """The literal `NAME=value` assignments in command position (never in a comment, a heredoc or
    quotes: `masked` blanks those). A value is literal when it holds no command substitution,
    backtick or expansion other than `$OTHER` for an already literal OTHER (one level)."""
    timeline: dict[str, list[tuple[int, str | None]]] = {}
    pos = 0
    raw = text.split("\n")
    for k, mline in enumerate(masked.split("\n")):
        start = pos
        pos += len(raw[k]) + 1
        m = _ASSIGN.match(mline)
        if m is None:
            continue
        name = m.group(1)
        v = start + m.end()
        line = text[start : start + len(raw[k])]
        rest = v - start
        ch = line[rest : rest + 1]
        if ch in ('"', "'"):
            close = rest + 1
            while close < len(line) and line[close] != ch:
                close += 2 if line[close] == "\\" and ch == '"' else 1
            if close >= len(line):
                timeline.setdefault(name, []).append((k, None))
                continue
            body, end = line[rest + 1 : close], close + 1
        else:
            w = _UNQUOTED_VALUE.match(line, rest)
            assert w is not None
            body, end = w.group(0), w.end()
            if line[end : end + 1] in ("(", "`"):  # `$(...)` or a backtick: not a literal
                timeline.setdefault(name, []).append((k, None))
                continue
        tail = mline[end:].strip()
        if tail and not tail.startswith((";", "&&", "||")):
            continue  # `NAME=x command`: set for that command only
        value: str | None = body
        if ch != "'":
            if "`" in body or "$(" in body or "\\" in body:
                value = None
            else:
                value = _literal(body, _Vars(timeline), k)
        timeline.setdefault(name, []).append((k, value))
    return _Vars(timeline)


def mask_shell(text: str, variables: _Vars | None = None) -> str:
    """`text` with what is not a command blanked, keeping every newline and character position:
    comments, the inside of single quotes, the inside of double quotes (except `$( ... )`), and
    heredoc bodies. What remains is where a command name can stand.

    With `variables`, a `$NAME` / `${NAME}` that has a literal value is replaced by that value (in
    double quotes too): lines are kept, character positions are not."""
    out: list[str] = []
    n = len(text)
    newlines = [i for i, ch in enumerate(text) if ch == "\n"] if variables else []

    def expand(i: int, quoted: bool) -> re.Match[str] | None:
        """Emit the value of the variable at `i`; the match, or None when it is not expanded."""
        assert variables is not None
        m = _VAR.match(text, i)
        if m is None:
            return None
        name = m.group(1) or m.group(2)
        known, value = variables.at(bisect_right(newlines, i - 1) if i else 0, name)
        if value is not None:
            out.append(value)
            return m
        if known:
            before = text[i - 1 : i]
            after = text[m.end() : m.end() + 1]
            if (before == '"' and after == '"') or (
                not quoted and before in ("", " ", "\t", "\n") and after in ("", " ", "\t", "\n")
            ):
                variables.used_unresolved.setdefault(name)
        return None

    i = 0
    state = "n"  # n: command text, s: single quotes, d: double quotes
    depth = 0  # `$(` nesting inside double quotes
    pending: list[tuple[str, bool]] = []  # heredoc delimiters whose bodies start after this line
    while i < n:
        c = text[i]
        if state == "s":
            out.append(c if c in "'\n" else " ")
            if c == "'":
                state = "n"
            i += 1
        elif state == "d":
            if c == "\\" and i + 1 < n:
                out.append(" ")
                out.append("\n" if text[i + 1] == "\n" else " ")
                i += 2
            elif depth == 0 and c == '"':
                out.append(c)
                state = "n"
                i += 1
            elif text.startswith("$(", i):
                depth += 1
                out.append("$(")
                i += 2
            elif depth == 0 and c == "$" and variables is not None and (m := expand(i, True)):
                i = m.end()
            elif depth > 0:
                if c == ")":
                    depth -= 1
                out.append(c)
                i += 1
            else:
                out.append(c if c == "\n" else " ")
                i += 1
        elif c == "\\" and i + 1 < n:
            nxt = text[i + 1]
            out.append("  " if nxt in "'\"#" else c + nxt)
            i += 2
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n;&|("):
            end = text.find("\n", i)
            end = n if end < 0 else end
            out.append(" " * (end - i))
            i = end
        elif c == "'":
            state = "s"
            out.append(c)
            i += 1
        elif c == '"':
            state = "d"
            depth = 0
            out.append(c)
            i += 1
        elif c == "$" and variables is not None and (m := expand(i, False)):
            i = m.end()
        elif c == "<" and text.startswith("<<", i) and not text.startswith("<<<", i):
            m = _HEREDOC.match(text, i)
            if m is None:
                out.append(c)
                i += 1
            else:
                pending.append((m.group(2) or m.group(3) or m.group(4), m.group(1) == "-"))
                out.append(m.group(0))
                i = m.end()
        elif c == "\n":
            out.append(c)
            i += 1
            while pending and i <= n:
                delim, strip_tabs = pending.pop(0)
                while i < n:
                    end = text.find("\n", i)
                    end = n if end < 0 else end
                    line = text[i:end]
                    out.append(" " * len(line))
                    if end < n:
                        out.append("\n")
                    i = end + 1
                    if (line.lstrip("\t") if strip_tabs else line).rstrip() == delim:
                        break
        else:
            out.append(c)
            i += 1
    return "".join(out)


_ASSIGN_KEYWORDS = frozenset({"export", "readonly", "local", "declare", "typeset"})


def _only_assignments(stmt: str) -> bool:
    """`NAME=value` (with `export` and the like) and nothing to run: a value is not a command."""
    words = [t for t in _tokens(stmt) if t not in _ASSIGN_KEYWORDS and not t.startswith("-")]
    return bool(words) and all(_ASSIGNMENT.match(t) for t in words)


def script_statements(text: str) -> tuple[list[ScriptStatement], bool, tuple[str, ...]]:
    """(the statements of a shell script that could run a tool, whether it sets `-e`, the
    variables a command uses whose value could not be resolved).

    Reads text only, with `mask_shell` first, then joins `\\` continuations and splits like
    `statements`. A function a script defines but never calls is still listed. A literal
    `NAME=value` assignment is expanded into later command lines (see `_assignments`); a variable
    set from `$(...)`, a backtick or another expression is not resolved and is named in the third
    item. The order of the text is the order of assignment: a function body is read where it is
    written.
    """
    masked = mask_shell(text)
    errexit = bool(_ERREXIT.search(masked) or _SHEBANG_E.match(text))
    variables = _assignments(text, masked)
    if variables.timeline:
        masked = mask_shell(text, variables)
    lines = masked.split("\n")
    out: list[ScriptStatement] = []
    i = 0
    while i < len(lines):
        start = i + 1
        joined = lines[i]
        while joined.endswith("\\") and i + 1 < len(lines):
            i += 1
            joined = joined[:-1] + " " + lines[i]
        i += 1
        advisory = bool(_ADVISORY_TEXT.search(joined))
        out.extend(
            ScriptStatement(s, start, advisory)
            for s in statements(joined)
            if not _only_assignments(s)
        )
    return out, errexit, tuple(variables.used_unresolved)


def job_of(f: SourceFile, path: tuple[str | int, ...]) -> tuple[str | int, ...]:
    """The job a path belongs to: `jobs.<name>` (GitHub, CircleCI), the top-level key (GitLab),
    else the whole file (empty tuple)."""
    if "gitlab-ci" in f.tags:
        return path[:1]
    if path[:1] == ("jobs",) and len(path) >= 2:
        return path[:2]
    return ()


def _step(e: Entry, names: dict[tuple[str | int, ...], str]) -> str:
    """The step a command sits in: its `name`, else `step N`; "" when it is not in a step list."""
    for i in range(len(e.path) - 1, 0, -1):
        idx = e.path[i]
        if isinstance(idx, int) and e.path[i - 1] in ("steps", "script", "commands"):
            name = names.get(e.path[: i + 1] + ("name",))
            return f'step "{name}"' if name else f"step {idx + 1}"
    return ""


def ci_commands(f: SourceFile) -> list[CiCommand]:
    if f.config is None:
        return []
    entries = f.config.entries
    advisory_prefixes = {
        e.path[:-1] for e in entries if e.path and e.path[-1] in _ADVISORY_KEYS and e.value is True
    }
    names = {e.path: e.value for e in entries if e.key == "name" and isinstance(e.value, str)}
    out: list[CiCommand] = []
    for e in entries:
        if not isinstance(e.value, str) or e.key not in COMMAND_KEYS:
            continue
        advisory = bool(_ADVISORY_TEXT.search(e.value)) or any(
            e.path[:k] in advisory_prefixes for k in range(len(e.path))
        )
        out.append(
            CiCommand(f.path, e.line, e.key, e.value, job_of(f, e.path), advisory, _step(e, names))
        )
    return out


def entries_under(f: SourceFile, job: tuple[str | int, ...]) -> Iterable[Entry]:
    if f.config is None:
        return ()
    return (e for e in f.config.entries if e.path[: len(job)] == job)


def tool_pattern(*names: str) -> re.Pattern[str]:
    """A pattern for command names: `bandit`, `pip-audit`, `npm audit` (a space matches any run of
    blanks). The name must stand alone: `bandit` does not match `bandit-baseline` or `xbandit`."""
    body = "|".join(re.escape(n).replace(r"\ ", r"\s+") for n in names)
    return re.compile(rf"(?<![\w.-])(?:{body})(?![\w-])", re.IGNORECASE)
