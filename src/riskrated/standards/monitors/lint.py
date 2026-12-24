"""Rule about security rule sets in linters and static analysers.

Languages: Python (`pyproject.toml`, `ruff.toml`, bandit config) and JavaScript/TypeScript
(`package.json`, ESLint config files), plus Semgrep rule files. Which ecosystems are present is
taken from file names only. The rule reads configuration as data; it does not run a linter and
does not know whether the code passes.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from ..monitorkit import Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_CONFIG

_JS_EXT = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
_ESLINT_PACKAGES = (
    "eslint-plugin-security",
    "eslint-plugin-no-unsanitized",
    "@microsoft/eslint-plugin-sdl",
)
_ESLINT_NAMES = re.compile(
    r"eslint-plugin-security|eslint-plugin-no-unsanitized|@microsoft/eslint-plugin-sdl|"
    r"plugin:security/|plugin:no-unsanitized/|plugin:@microsoft/sdl/|\A(security|no-unsanitized)\Z"
)
_S_RULE = re.compile(r"S\d*\Z")


def _ruff_tables(f: SourceFile) -> list[dict[str, Any]] | None:
    """The tables a ruff lint selection can live in; None when the file configures no ruff."""
    assert f.config is not None
    data = f.config.data
    if not isinstance(data, dict):
        return None
    root: Any = data
    if "pyproject" in f.tags:
        tool = data.get("tool")
        root = tool.get("ruff") if isinstance(tool, dict) else None
    if not isinstance(root, dict):
        return None
    tables = [root]
    if isinstance(root.get("lint"), dict):
        tables.append(root["lint"])
    return tables


def _codes(tables: list[dict[str, Any]], *keys: str) -> list[str]:
    return [str(x) for t in tables for k in keys if isinstance(t.get(k), list) for x in t[k]]


def _ruff_verdict(f: SourceFile) -> tuple[bool, str]:
    """(selects the whole S family, why not). `why` is empty when f configures no ruff."""
    tables = _ruff_tables(f)
    if tables is None:
        return False, ""
    selected = _codes(tables, "select", "extend-select")
    ignored = _codes(tables, "ignore", "extend-ignore")
    if "S" in ignored or "ALL" in ignored:
        return False, f"ruff is configured in {f.path} but ignores the security (S) rules"
    if "S" in selected or "ALL" in selected:
        return True, ""
    some = [c for c in selected if _S_RULE.match(c)]
    if some:
        listed = ", ".join(some[:5])
        return (
            False,
            f"ruff is configured in {f.path} but selects only some security (S) rules ({listed})",
        )
    return False, f"ruff is configured in {f.path} but selects no security (S) rules"


_LINTER_FILES = re.compile(
    r"\A(?:\.pre-commit-config\.yaml|\.flake8|\.pylintrc|pylintrc|\.bandit|\.eslintrc(?:\.[\w]+)?|"
    r"eslint\.config\.[\w]+|\.semgrep[\w.-]*|semgrep\.ya?ml|ruff\.toml|\.ruff\.toml)\Z"
)
_PYPROJECT_LINTERS = ("ruff", "flake8", "pylint", "bandit", "pylama")


def _eslint_security(f: SourceFile) -> bool:
    if f.lexed is not None:
        return any(_ESLINT_NAMES.search(s.value) for s in f.lexed.strings)
    if f.config is not None:
        return any(
            isinstance(e.value, str) and _ESLINT_NAMES.search(e.value) for e in f.config.entries
        )
    return False


def _npm_security(f: SourceFile) -> bool:
    data = f.config.data if f.config is not None else None
    if not isinstance(data, dict):
        return False
    for key in ("dependencies", "devDependencies"):
        block = data.get(key)
        if isinstance(block, dict) and any(str(n).startswith(_ESLINT_PACKAGES) for n in block):
            return True
    return False


def _security_rules(scan: Scan) -> Iterable[Finding]:
    has_py = any(p.endswith((".py", ".pyi")) for p in scan.paths)
    has_js = any(p.endswith(_JS_EXT) for p in scan.paths)
    if not has_py and not has_js:
        raise NotApplicable("no Python or JavaScript/TypeScript source file was found")
    if any("semgrep-config" in f.tags for f in scan.files):
        return
    py_ok = js_ok = False
    py_why: list[str] = []
    for f in scan.files:
        if "bandit-config" in f.tags:
            py_ok = True
        if "pyproject" in f.tags or "ruff-config" in f.tags:
            data = f.config.data if f.config is not None else None
            tool = data.get("tool") if isinstance(data, dict) else None
            if isinstance(tool, dict) and "bandit" in tool:
                py_ok = True
            ok, why = _ruff_verdict(f)
            py_ok = py_ok or ok
            if why:
                py_why.append(why)
        if "package-json" in f.tags and _npm_security(f):
            js_ok = True
        if "eslint-config" in f.tags and _eslint_security(f):
            js_ok = True
    if has_py and not py_ok:
        detail = f": {'; '.join(py_why[:3])}" if py_why else ""
        yield Finding(
            "",
            0,
            "Python source found, but no security rule set is configured (ruff S rules, a bandit "
            f"configuration or a Semgrep rule file){detail}",
        )
    if has_js and not js_ok:
        yield Finding(
            "",
            0,
            "JavaScript/TypeScript source found, but no ESLint security plugin "
            "(eslint-plugin-security, eslint-plugin-no-unsanitized) or Semgrep rule file is "
            "configured",
        )


def _linter_config(scan: Scan) -> Iterable[Finding]:
    """A linter or hook configuration file anywhere in the project: ruff, flake8, pylint, bandit,
    ESLint, Semgrep or pre-commit by file name at any depth, or a `[tool.ruff]`-style table in any
    `pyproject.toml`."""
    for path in scan.paths:
        if _LINTER_FILES.match(path.rsplit("/", 1)[-1]):
            return
    for f in scan.files:
        data = f.config.data if f.config is not None else None
        tool = data.get("tool") if isinstance(data, dict) else None
        if (
            "pyproject" in f.tags
            and isinstance(tool, dict)
            and any(n in tool for n in _PYPROJECT_LINTERS)
        ):
            return
    yield Finding(
        "",
        0,
        "no linter or hook configuration found at any depth (ruff.toml, .ruff.toml, "
        "[tool.ruff] in a pyproject.toml, .flake8, .pre-commit-config.yaml, an ESLint or Semgrep "
        "file)",
    )


RULES: tuple[Rule, ...] = (
    Rule(
        id="lint.security-rules",
        title="Security rule sets are configured in the linter or static analyser",
        kind=KIND_CONFIG,
        languages=(
            "pyproject",
            "ruff-config",
            "bandit-config",
            "semgrep-config",
            "eslint-config",
            "package-json",
        ),
        presence=True,
        detect=_security_rules,
        blind_spots=(
            "Reads ruff, bandit, Semgrep and ESLint configuration for Python and JavaScript or "
            "TypeScript sources only; other languages are not checked. It sees that a rule set is "
            "selected, not that it is run, that the code passes, or what a rule file contains."
        ),
        remedy="Select a security rule set: ruff S rules, bandit, Semgrep or an ESLint plugin.",
    ),
    Rule(
        id="lint.linter-config",
        title="A linter or hook configuration exists",
        kind=KIND_CONFIG,
        languages=("pyproject", "ruff-config", "bandit-config", "semgrep-config", "eslint-config"),
        presence=True,
        unreadable=("setup.cfg", "tox.ini"),
        detect=_linter_config,
        blind_spots=(
            "Looks for a file name (ruff.toml, .ruff.toml, .flake8, .pylintrc, .bandit, "
            ".pre-commit-config.yaml, an ESLint or Semgrep file) at any depth, or a ruff, flake8, "
            "pylint, bandit or pylama table in a pyproject.toml. It does not read what the "
            "configuration selects (see lint.security-rules) or run the linter or a hook. A "
            "project with setup.cfg or tox.ini and none of those is unavailable, not a finding."
        ),
        remedy="Add a linter or pre-commit configuration for the project.",
    ),
)
