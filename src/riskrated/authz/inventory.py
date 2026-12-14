"""Does a test a table names exist? Static (AST) by default, real collection if asked.

Static: the test files under `[authz].tests` are parsed (never imported); a name resolves when
a `test*` function (or method of a class) of that name exists. A `[param]` suffix is NOT checked
statically (parametrize ids are runtime values); `test_layer` makes the answer come from the
configured pytest layer's real `--collect-only` instead, where `name[param]` must be collected.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from riskrated.authz.settings import AuthzSettings
from riskrated.config import load_config
from riskrated.decisions.scan import iter_python_files
from riskrated.errors import ConfigError
from riskrated.resolvers import build_resolver
from riskrated.resolvers.base import EvidenceResolver, Resolved

_PARAM = re.compile(r"^(?P<base>[^\[]*)(?P<param>\[.*\])?$")


@dataclass(frozen=True)
class Resolution:
    found: bool
    node_id: str | None  # the resolved test, "path::Class::name[param]"
    note: str = ""


def _chains(tree: ast.Module) -> set[str]:
    """`test_x`, `TestC::test_y` ... for every collectible-looking test in a module."""
    found: set[str] = set()

    def walk(body: list[ast.stmt], prefix: str) -> None:
        for node in body:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                if node.name.startswith("test"):
                    found.add(prefix + node.name)
            elif isinstance(node, ast.ClassDef):
                found.add(prefix + node.name)
                walk(node.body, f"{prefix}{node.name}::")

    walk(tree.body, "")
    return found


class TestInventory:
    __test__ = False  # not a pytest class

    def __init__(
        self,
        files: dict[str, set[str]],
        kind: str,
        resolver: EvidenceResolver | None = None,
    ) -> None:
        self.files = files
        self.kind = kind
        self._resolver = resolver
        self._by_chain: dict[str, list[str]] = {}
        for path, chains in sorted(files.items()):
            for chain in chains:
                self._by_chain.setdefault(chain, []).append(path)
                self._by_chain.setdefault(chain.rsplit("::", 1)[-1], []).append(path)

    @property
    def warnings(self) -> list[str]:
        return list(self._resolver.warnings) if self._resolver is not None else []

    def resolve(self, ref: str, home: str | None = None) -> Resolution:
        """Resolve a declared test name. `home` is the test file the table was written in."""
        match = _PARAM.match(ref.strip())
        if match is None or not match["base"]:
            return Resolution(False, None, f"{ref!r} is not a test name")
        base, param = match["base"], match["param"] or ""
        path_part, sep, chain_text = base.partition("::")
        if sep and path_part.endswith(".py"):
            wanted = [p for p in self.files if p == path_part or p.endswith("/" + path_part)]
            chain = chain_text
        else:
            wanted = []
            chain = base
        chain = chain.replace(".", "::")
        if not chain:  # a bare file reference
            ok = any(self.files[p] for p in wanted)
            return Resolution(ok, wanted[0] if ok else None, "" if ok else "no tests in that file")
        pool = wanted or ([home] if home in self.files else []) + [
            p for p in self._by_chain.get(chain, []) if p != home
        ]
        for path in pool:
            if chain not in self.files.get(path, set()):
                continue
            node = f"{path}::{chain}{param}"
            if self._resolver is None:
                return Resolution(True, node, "parametrize id not checked" if param else "")
            verdict = self._resolver.resolve(self._resolver.layer.prefix + node)
            if isinstance(verdict, Resolved):
                return Resolution(True, node)
        if self._resolver is not None and any(chain in self.files.get(p, ()) for p in pool):
            return Resolution(False, None, "not collected by the test layer (renamed or deleted?)")
        return Resolution(False, None, "no such test function in the test files")


def build_inventory(
    project: Path, settings: AuthzSettings, config_path: Path | None
) -> TestInventory:
    files: dict[str, set[str]] = {}
    for entry in settings.tests:
        target = project / entry
        if not target.exists():
            raise ConfigError(
                f"[authz].tests entry {entry!r} does not exist under {project}; "
                f"point it at the directory or file holding the tests"
            )
        for path in iter_python_files(target):
            rel = path.relative_to(project).as_posix()
            try:
                files[rel] = _chains(ast.parse(path.read_text(encoding="utf-8")))
            except (SyntaxError, UnicodeDecodeError, OSError):
                files[rel] = set()  # an unparsable test file simply holds no resolvable test
    if settings.test_layer is None:
        return TestInventory(files, "static (AST)")
    if config_path is None:
        raise ConfigError("[authz].test_layer needs a riskrated.toml with [[layers]] entries")
    config = load_config(config_path, project)
    layer = next((lay for lay in config.layers if lay.name == settings.test_layer), None)
    if layer is None:
        known = ", ".join(lay.name for lay in config.layers) or "none"
        raise ConfigError(
            f"{config_path}: [authz].test_layer {settings.test_layer!r} is not a [[layers]] name "
            f"(layers: {known})"
        )
    if layer.kind != "pytest":
        raise ConfigError(
            f"{config_path}: [authz].test_layer {layer.name!r} has kind {layer.kind!r}; "
            f"only a pytest layer can resolve test names"
        )
    resolver = build_resolver(config, layer)
    resolver.prepare()
    return TestInventory(
        files, f"pytest layer {layer.name!r} ({resolver.known_count()} collected)", resolver
    )
