"""Parse configuration files into plain data plus a flat list of scalar entries.

`Config.data` is the parsed document (the first one, for multi-document YAML). `Config.entries`
lists every scalar with its key path and, for YAML and dotenv, its line number; JSON, TOML and INI
carry no line numbers here (line 0). A rule that wants a line-numbered finding iterates `entries`;
a rule that wants structure reads `data`. A YAML alias is expanded once: its entries appear where
the anchor is defined.
"""

from __future__ import annotations

import configparser
import json
import re
import tomllib
from dataclasses import dataclass
from typing import Any

import yaml

Scalar = str | int | float | bool | None
MAX_ENTRIES = 50_000
MAX_DEPTH = 60


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Entry:
    path: tuple[str | int, ...]
    value: Scalar
    line: int

    @property
    def key(self) -> str:
        """The nearest enclosing mapping key (list positions are skipped)."""
        for part in reversed(self.path):
            if isinstance(part, str):
                return part
        return ""

    def dotted(self) -> str:
        return ".".join(f"[{p}]" if isinstance(p, int) else p for p in self.path)


@dataclass(frozen=True)
class Config:
    data: Any
    entries: tuple[Entry, ...]


@dataclass(frozen=True)
class Instruction:
    line: int
    name: str  # upper-cased: FROM, RUN, ...
    args: str


def parse_config(kind: str, text: str, *, jsonc: bool = False) -> Config:
    if kind == "yaml":
        return _yaml(text)
    if kind == "toml":
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError("toml") from exc
        return Config(data, _flatten(data))
    if kind == "json":
        try:
            data = json.loads(strip_jsonc(text) if jsonc else text)
        except json.JSONDecodeError as exc:
            raise ConfigError("json") from exc
        return Config(data, _flatten(data))
    if kind == "dotenv":
        return _dotenv(text)
    if kind == "ini":
        return _ini(text)
    raise ConfigError(f"unknown config kind {kind}")


def _flatten(data: Any) -> tuple[Entry, ...]:
    out: list[Entry] = []
    stack: list[tuple[tuple[str | int, ...], Any]] = [((), data)]
    while stack:
        path, value = stack.pop()
        if len(path) > MAX_DEPTH or len(out) > MAX_ENTRIES:
            raise ConfigError("too large")
        if isinstance(value, dict):
            stack.extend((((*path, str(k)), v)) for k, v in reversed(list(value.items())))
        elif isinstance(value, list):
            stack.extend((((*path, i), v)) for i, v in reversed(list(enumerate(value))))
        elif isinstance(value, (str, int, float, bool)) or value is None:
            out.append(Entry(path, value, 0))
        else:  # a TOML date or time
            out.append(Entry(path, str(value), 0))
    return tuple(out)


def _yaml(text: str) -> Config:
    loader = yaml.SafeLoader(text)
    entries: list[Entry] = []
    docs: list[Any] = []
    seen: set[int] = set()
    try:
        while loader.check_node():
            node = loader.get_node()
            if node is None:
                break
            _walk_yaml(loader, node, (), entries, seen)
            docs.append(loader.construct_document(node))
    except yaml.YAMLError as exc:
        raise ConfigError("yaml") from exc
    finally:
        loader.dispose()
    return Config(docs[0] if docs else None, tuple(entries))


def _walk_yaml(
    loader: yaml.SafeLoader,
    root: yaml.Node,
    base: tuple[str | int, ...],
    out: list[Entry],
    seen: set[int],
) -> None:
    stack: list[tuple[tuple[str | int, ...], yaml.Node]] = [(base, root)]
    while stack:
        path, node = stack.pop()
        if len(path) > MAX_DEPTH or len(out) > MAX_ENTRIES:
            raise ConfigError("too large")
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, yaml.MappingNode):
            for key, value in reversed(node.value):
                name = str(key.value) if isinstance(key, yaml.ScalarNode) else "?"
                if name == "<<":  # a merge key: its content is read where the anchor is defined
                    continue
                stack.append(((*path, name), value))
        elif isinstance(node, yaml.SequenceNode):
            for i, item in reversed(list(enumerate(node.value))):
                stack.append(((*path, i), item))
        elif isinstance(node, yaml.ScalarNode):
            try:
                value = loader.construct_object(node, deep=True)
            except yaml.YAMLError as exc:
                raise ConfigError("yaml") from exc
            if not (isinstance(value, (str, int, float, bool)) or value is None):
                value = str(value)
            out.append(Entry(path, value, node.start_mark.line + 1))
    out.sort(key=lambda e: (e.line, e.path.__repr__()))


def _dotenv(text: str) -> Config:
    data: dict[str, str] = {}
    entries: list[Entry] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, sep, value = line.partition("=")
        if not sep or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", key.strip()):
            continue
        value = value.strip()
        if value[:1] in "\"'" and value[-1:] == value[:1] and len(value) >= 2:
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        data[key.strip()] = value
        entries.append(Entry((key.strip(),), value, number))
    return Config(data, tuple(entries))


def _ini(text: str) -> Config:
    parser = configparser.ConfigParser(interpolation=None, strict=False, allow_no_value=True)
    try:
        parser.read_string(text)
    except configparser.Error as exc:
        raise ConfigError("ini") from exc
    data = {s: dict(parser.items(s)) for s in parser.sections()}
    entries = tuple(
        Entry((section, key), value, 0)
        for section, items in data.items()
        for key, value in items.items()
    )
    return Config(data, entries)


def strip_jsonc(text: str) -> str:
    """Remove `//` and `/* */` comments and trailing commas (tsconfig.json allows both)."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i : j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def strip_hash_comments(text: str) -> str:
    """Blank `#` comments (a `#` at the start of a line or after whitespace), keeping lines."""
    out = []
    for line in text.split("\n"):
        m = re.search(r"(^|\s)#", line)
        out.append(line[: m.start() + len(m.group(1))] if m else line)
    return "\n".join(out)


def parse_dockerfile(text: str) -> tuple[Instruction, ...]:
    out: list[Instruction] = []
    pending: list[str] = []
    start = 0
    for number, raw in enumerate(text.split("\n"), 1):
        line = raw.rstrip("\r")
        if not pending and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if pending and line.lstrip().startswith("#"):
            continue
        if not pending:
            start = number
        if line.rstrip().endswith("\\"):
            pending.append(line.rstrip()[:-1])
            continue
        pending.append(line)
        joined = " ".join(p.strip() for p in pending).strip()
        pending = []
        name, _, args = joined.partition(" ")
        out.append(Instruction(start, name.upper(), args.strip()))
    if pending:
        joined = " ".join(p.strip() for p in pending).strip()
        name, _, args = joined.partition(" ")
        out.append(Instruction(start, name.upper(), args.strip()))
    return tuple(out)
