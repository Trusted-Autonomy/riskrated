"""The data a monitor rule is made of. Light: standard library only.

A rule is a small, deterministic check over repository files. It reads files of languages it
declares, returns `Finding`s, and declares what it cannot see (`blind_spots`). The collectors
`source_rule`, `config_rule` and `test_rule` run a rule and turn its outcome into evidence; see
docs/adding-a-standard.md ("Writing a monitor").
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .files import FileStore, SourceFile

KIND_SOURCE = "source"
KIND_CONFIG = "config"
KIND_TEST = "test"
KINDS = (KIND_SOURCE, KIND_CONFIG, KIND_TEST)

RULE_ID_RE = re.compile(r"[a-z][a-z0-9]*\.[a-z0-9]+(-[a-z0-9]+)*\Z")
ARG_NAME_RE = re.compile(r"[a-z][a-z0-9_]*\Z")
MAX_TITLE_CHARS = 110
MIN_BLIND_SPOT_WORDS = 8


@dataclass(frozen=True)
class Finding:
    """One violating construct (`file`, `line`) or one missing artefact (`file` empty).

    `line` 0 means the position is unknown (JSON and TOML carry no line numbers here).
    """

    file: str
    line: int
    message: str

    def text(self) -> str:
        if not self.file:
            return self.message
        where = f"{self.file}:{self.line}" if self.line > 0 else self.file
        return f"{where}: {self.message}"

    def sort_key(self) -> tuple[str, int, str]:
        return (self.file, self.line, self.message)


@dataclass(frozen=True)
class Arg:
    """A pack-settable argument of a rule (`args:` under the mapping's params)."""

    name: str
    doc: str
    required: bool = False
    choices: tuple[str, ...] = ()  # when set, every given value must be one of these


class NotApplicable(Exception):  # noqa: N818 - a control-flow signal, not an error
    """Raised by `detect` when the files read give no basis to decide (result: unavailable)."""


@dataclass(frozen=True)
class Scan:
    """What `detect` receives.

    `files` are the parsed files the rule reads, sorted by path. `paths` is every repository file
    the folder policy reads (names only, nothing opened), for existence checks such as a lock file
    beside a manifest. `args` are the pack's arguments for this rule. `store` reads a file the
    rule follows to from one it was given (a script a CI command calls): `store.script(path)`.
    """

    files: tuple[SourceFile, ...]
    paths: frozenset[str]
    args: Mapping[str, Any] = field(default_factory=dict)
    store: FileStore | None = None

    def arg(self, name: str, default: Any = None) -> Any:
        return self.args.get(name, default)

    def list_arg(self, name: str, default: Sequence[Any] = ()) -> list[Any]:
        """An argument as a list: a single value becomes a one-item list."""
        value = self.args.get(name)
        if value is None:
            return list(default)
        return list(value) if isinstance(value, list) else [value]


Detect = Callable[[Scan], Iterable[Finding]]
PathFilter = Callable[[str, Mapping[str, Any]], bool]


@dataclass(frozen=True)
class Rule:
    """One named monitor.

    `id` is `<module>.<name>` (module is the file under `standards/monitors/`). `languages` are
    the language or format tags it reads (see `files.SOURCE_LANGUAGES`, `files.CONFIG_LANGUAGES`);
    a file of any other language is never read. `applies_to` (default: `languages`) names the tags
    of which at least one file must be read, else the result is `unavailable`. `include`, if
    given, limits which paths are opened at all. `presence` says the obligation is that a file of
    these languages exists: none found is then a finding (the rule runs on an empty file list),
    not `unavailable`, unless a file matching a glob in `unreadable` exists (the obligation may live
    in a format this rule cannot read, such as a Jenkinsfile): then it is `unavailable`.
    `remedy` is one sentence on closing a finding. `explain`, if given, returns plain notes on how
    the rule reached its result that the findings do not carry (for example, a tool it found in a
    script the CI file calls); they are shown beside the result, whichever it is.
    """

    id: str
    title: str
    kind: str
    languages: tuple[str, ...]
    detect: Detect
    blind_spots: str
    args: tuple[Arg, ...] = ()
    applies_to: tuple[str, ...] = ()
    include: PathFilter | None = None
    presence: bool = False
    unreadable: tuple[str, ...] = ()
    remedy: str = ""
    explain: Callable[[Scan], Iterable[str]] | None = None

    @property
    def needs(self) -> tuple[str, ...]:
        return self.applies_to or self.languages


@dataclass(frozen=True)
class RuleInfo:
    """The light view the pack validator uses: no `detect`, nothing to run."""

    id: str
    kind: str
    languages: tuple[str, ...]
    args: tuple[Arg, ...]
    title: str


def info(rule: Rule) -> RuleInfo:
    return RuleInfo(rule.id, rule.kind, rule.languages, rule.args, rule.title)


def arg_problems(rule: RuleInfo, args: Mapping[str, Any]) -> list[str]:
    """Why `args` does not fit `rule`: unknown names, missing required ones, bad value types."""
    out: list[str] = []
    known = {a.name for a in rule.args}
    for name in sorted(set(args) - known):
        out.append(f"rule {rule.id} takes no argument {name!r}")
    for a in rule.args:
        if a.required and a.name not in args:
            out.append(f"rule {rule.id} needs argument {a.name!r}")
    by_name = {a.name: a for a in rule.args}
    for name, value in args.items():
        if not _plain(value):
            out.append(
                f"rule {rule.id} argument {name!r} must be text, a number, true/false or a list"
            )
            continue
        arg = by_name.get(name)
        if arg is not None and arg.choices:
            given = value if isinstance(value, list) else [value]
            for item in given:
                if item not in arg.choices:
                    out.append(
                        f"rule {rule.id} argument {name!r}: {item!r} is not one of "
                        f"{', '.join(arg.choices)}"
                    )
    return out


def _plain(value: Any) -> bool:
    if isinstance(value, (str, int, float, bool)):
        return True
    return isinstance(value, list) and all(isinstance(v, (str, int, float, bool)) for v in value)
