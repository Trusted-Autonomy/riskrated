"""Rules for ASVS V13.4.1 and V13.4.2: what a deployment ships and how it is switched on.

Languages: Dockerfile and data files (YAML, TOML, JSON, INI, dotenv) for the configuration rules,
Python and JavaScript/TypeScript for the debug-mode rule. Development, test, example and demo
paths are not judged: a debug switch there is how the project is meant to run locally.
"""

from __future__ import annotations

import ast
import json
import re
import shlex
from collections.abc import Iterator, Mapping
from typing import Any

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile, classify
from ..monitorkit.model import KIND_CONFIG, KIND_SOURCE
from ..monitorkit.x_f import (
    config_pairs,
    js_calls,
    js_strings,
    kwarg,
    non_production,
    py_calls,
    py_imports,
    str_value,
    template_file,
)

Hit = tuple[int, str]

# ------------------------------------------------------------------ source control in images

_WHOLE_CONTEXT = {".", "./", "*", "./*", ".*", ".git", "./.git", ".git/", ".svn", ".hg", ".svn/"}
_VCS_DIRS = (".git/", ".svn/", ".hg/", "./.git/", "./.svn/", "./.hg/")


def _copy_sources(args: str) -> list[str]:
    """The source operands of a COPY or ADD, flags removed; empty for `COPY --from`."""
    text = args.strip()
    if text.startswith("["):
        try:
            items = json.loads(text)
        except ValueError:
            return []
        words = [w for w in items if isinstance(w, str)]
    else:
        try:
            words = shlex.split(text)
        except ValueError:
            words = text.split()
    flags = [w for w in words if w.startswith("--")]
    if any(w.startswith("--from") for w in flags):
        return []
    operands = [w for w in words if not w.startswith("--")]
    return operands[:-1]


def _vcs_findings(scan: Scan) -> Iterator[Finding]:
    unreadable_ignore = False
    found: list[Finding] = []
    seen_dockerfile = False
    for f in scan.files:
        if f.instructions is None:
            continue
        seen_dockerfile = True
        last = max((i for i, ins in enumerate(f.instructions) if ins.name == "FROM"), default=0)
        folder = f.path.rsplit("/", 1)[0] + "/" if "/" in f.path else ""
        ignored = f"{folder}.dockerignore" in scan.paths or ".dockerignore" in scan.paths
        for ins in f.instructions[last:]:
            if ins.name not in ("COPY", "ADD"):
                continue
            for src in _copy_sources(ins.args):
                explicit = src.startswith(_VCS_DIRS) or src in (
                    ".git",
                    "./.git",
                    ".svn",
                    ".hg",
                )
                if explicit:
                    found.append(
                        Finding(
                            f.path,
                            ins.line,
                            f"{ins.name} {src} puts source control metadata in the image",
                        )
                    )
                elif src in _WHOLE_CONTEXT:
                    if ignored:
                        unreadable_ignore = True
                    else:
                        found.append(
                            Finding(
                                f.path,
                                ins.line,
                                f"{ins.name} {src} copies the whole build context and there is "
                                "no .dockerignore to leave out .git",
                            )
                        )
    if not seen_dockerfile:
        raise NotApplicable("no Dockerfile was read")
    if not found and unreadable_ignore:
        raise NotApplicable(
            "a Dockerfile copies the whole build context and a .dockerignore exists, but this "
            "rule cannot read its contents"
        )
    yield from found


# ------------------------------------------------------------------ debug mode

_DEBUG_CALLEES = {
    "run", "run_app", "run_simple", "serve", "Flask", "FastAPI", "Starlette", "Sanic", "Quart",
    "Bottle", "Application", "create_app", "Dash", "Eve", "Klein", "make_app", "ApolloServer",
    "fastify", "Fastify",
}  # fmt: skip
_DEBUG_NAMES = {"DEBUG", "TEMPLATE_DEBUG", "FLASK_DEBUG"}
_DEBUG_KEYS = {"debug", "debugmode", "flaskdebug", "djangodebug", "appdebug", "debugenabled"}
_ENV_KEYS = {
    "nodeenv", "flaskenv", "appenv", "railsenv", "rackenv", "djangoenv", "environment", "env",
    "aspnetcoreenvironment", "appenvironment",
}  # fmt: skip
_DEV_VALUES = {"development", "dev", "debug"}
_TRUE = {"true", "1", "yes", "on"}
_STRIP = re.compile(r"[^a-z0-9]")


def _is_true(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _in_main_guard(tree: ast.Module) -> set[int]:
    """Ids of every node under `if __name__ == "__main__":`: a local run, not a deployment."""
    skip: set[int] = set()
    for n in ast.walk(tree):
        if (
            isinstance(n, ast.If)
            and isinstance(n.test, ast.Compare)
            and isinstance(n.test.left, ast.Name)
            and n.test.left.id == "__name__"
            and any(str_value(c) == "__main__" for c in n.test.comparators)
        ):
            for stmt in n.body:
                skip.update(id(x) for x in ast.walk(stmt))
    return skip


def _py_debug(f: SourceFile) -> Iterator[Hit]:
    tree = f.tree
    assert tree is not None
    imports = py_imports(tree)
    skip = _in_main_guard(tree)
    for call, name in py_calls(tree, imports):
        if id(call) in skip:
            continue
        last = name.rsplit(".", 1)[-1]
        if last in _DEBUG_CALLEES and _is_true(kwarg(call, "debug")):
            yield call.lineno, f"{last}(debug=True) turns debug mode on"
        if name.endswith(".config.update") and any(
            k.arg in _DEBUG_NAMES and _is_true(k.value) for k in call.keywords
        ):
            yield call.lineno, "the application config sets DEBUG to true"
    for n in ast.walk(tree):
        if id(n) in skip or not isinstance(n, ast.Assign) or not _is_true(n.value):
            continue
        for t in n.targets:
            if isinstance(t, ast.Name) and t.id in _DEBUG_NAMES:
                yield n.lineno, f"{t.id} is set to True"
            elif isinstance(t, ast.Attribute) and t.attr == "debug":
                yield n.lineno, "the debug attribute is set to True"
            elif (
                isinstance(t, ast.Subscript)
                and str_value(t.slice if isinstance(t.slice, ast.Constant) else None)
                in _DEBUG_NAMES
            ):
                yield n.lineno, "a DEBUG setting is set to True"


_NODE_ENV = re.compile(r"\bprocess\s*\.\s*env\s*\.\s*NODE_ENV\s*=(?![=>])\s*")


def _js_debug(f: SourceFile) -> Iterator[Hit]:
    lexed = f.lexed
    assert lexed is not None
    by_offset = {s.offset: s for s in lexed.strings}
    for m in _NODE_ENV.finditer(lexed.code):
        s = by_offset.get(m.end())
        if s is not None and s.value.lower() in _DEV_VALUES:
            yield lexed.line_of(m.start()), f"NODE_ENV is set to {s.value}"
    for call in js_calls(lexed, frozenset({"set"})):
        values = [s.value for s in js_strings(lexed, call.open, call.close)]
        if values[:2] == ["env", "development"]:
            yield call.line, "the application environment is set to development"
    for call in js_calls(lexed, frozenset({"ApolloServer", "fastify", "Fastify"})):
        if re.search(r"\bdebug\s*:\s*true\b", lexed.code[call.open : call.close]):
            yield call.line, f"{call.name} is created with debug on"


def _source_debug(scan: Scan) -> Iterator[Finding]:
    for f in scan.files:
        if f.tree is not None:
            hits = _py_debug(f)
        elif f.lexed is not None:
            hits = _js_debug(f)
        else:
            continue
        for line, message in sorted(set(hits)):
            yield Finding(f.path, line, message)


def _config_debug(scan: Scan) -> Iterator[Finding]:
    for f in scan.files:
        hits: set[Hit] = set()
        for line, _group, key, value in config_pairs(f):
            k, v = _STRIP.sub("", key.lower()), value.strip().lower()
            if k in _DEBUG_KEYS and v in _TRUE:
                hits.add((line, f"{key} turns debug mode on"))
            elif k in _ENV_KEYS and v in _DEV_VALUES:
                hits.add((line, f"{key} is set to {v}"))
        for line, message in sorted(hits):
            yield Finding(f.path, line, message)


def _included(path: str, _args: Mapping[str, Any]) -> bool:
    return not non_production(path) and not template_file(path) and not classify(path).is_test


RULES: tuple[Rule, ...] = (
    Rule(
        id="asvsfdeploy.no-source-control-metadata-in-image",
        title="A Dockerfile's final image does not copy .git or the whole build context",
        kind=KIND_CONFIG,
        languages=("dockerfile",),
        detect=_vcs_findings,
        blind_spots=(
            "Looks only at COPY and ADD in the last stage of each Dockerfile. Copying the whole "
            "context is a finding unless a .dockerignore sits beside the Dockerfile or at the "
            "root; its contents cannot be read, so with one present the rule says unavailable "
            "rather than guessing that .git is excluded. Files copied from the build context "
            "into a web root by other means, and metadata in artefacts that are not images, "
            "are not seen."
        ),
        remedy="Copy only the paths the image needs, or add a .dockerignore that lists .git.",
    ),
    Rule(
        id="asvsfdeploy.no-debug-mode-source",
        title="Source code does not turn debug mode on outside a local-run block",
        kind=KIND_SOURCE,
        languages=("python", "javascript", "typescript"),
        include=_included,
        detect=_source_debug,
        blind_spots=(
            "Finds debug=True passed to common server and application constructors, a module-level "
            "DEBUG = True, app.debug = True, NODE_ENV set to development and ApolloServer debug. "
            "Code under if __name__ == '__main__' and development, test, example and demo paths "
            "is skipped, and a switch read from the environment is not decided, so a project "
            "that ships with DEBUG = True guarded elsewhere is mis-read either way. Frameworks "
            "and settings not named here are not seen."
        ),
        remedy="Default debug to off, and turn it on only through local configuration.",
    ),
    Rule(
        id="asvsfdeploy.no-debug-mode-config",
        title="Configuration files do not turn debug mode on or select a development environment",
        kind=KIND_CONFIG,
        languages=("yaml", "toml", "json", "ini", "dotenv", "dockerfile"),
        include=_included,
        detect=_config_debug,
        blind_spots=(
            "Reads debug-named keys set to a true value and environment keys (NODE_ENV, "
            "FLASK_ENV, APP_ENV, RAILS_ENV...) set to development in YAML, TOML, JSON, INI, "
            "dotenv and Dockerfile ENV and ARG. Development, test, example and demo paths and "
            "template files are skipped, so a debug flag in a file with a development name is "
            "not seen, and a setting made only by a command-line flag is not either."
        ),
        remedy="Set debug to false and the environment to production in shipped configuration.",
    ),
)
