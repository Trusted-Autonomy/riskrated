"""Monitor rules. Every module here that does not start with an underscore is a rule module.

Adding a rule is adding one file: `monitors/<theme>.py` with a module-level `RULES` tuple of
`Rule` objects whose ids start `<theme>.`. Nothing here, in the pack validator or in the
collectors lists rules; they are discovered by importing every rule module the first time any of
`rules()`, `get()` or `index()` is called. Importing this package itself imports no rule module and
does nothing else. A module whose name starts with an underscore is a helper for rule modules and
is not scanned.

Discovery fails closed: a module that does not import, defines no `RULES`, declares a malformed
rule, or reuses an id raises `StandardError` naming the module.
"""

from __future__ import annotations

import importlib
import pkgutil
from collections.abc import Mapping

from riskrated.standards.model import StandardError

from ..monitorkit.files import CONFIG_LANGUAGES, SOURCE_LANGUAGES
from ..monitorkit.model import (
    ARG_NAME_RE,
    KIND_CONFIG,
    KINDS,
    MAX_TITLE_CHARS,
    MIN_BLIND_SPOT_WORDS,
    RULE_ID_RE,
    Rule,
    RuleInfo,
    info,
)

_RULES: dict[str, Rule] | None = None


def _problems(module: str, rule: Rule) -> list[str]:
    out: list[str] = []
    where = f"monitors/{module}.py rule {rule.id!r}"
    if not RULE_ID_RE.match(rule.id):
        out.append(f"{where}: the id must look like '<module>.<name-with-dashes>'")
    if rule.id.split(".", 1)[0] != module:
        out.append(f"{where}: the id must start with the module name '{module}.'")
    if not rule.title.strip() or len(rule.title) > MAX_TITLE_CHARS:
        out.append(f"{where}: the title is empty or over {MAX_TITLE_CHARS} characters")
    if rule.kind not in KINDS:
        out.append(f"{where}: kind {rule.kind!r} is not one of {', '.join(KINDS)}")
    allowed = CONFIG_LANGUAGES if rule.kind == KIND_CONFIG else SOURCE_LANGUAGES
    if not rule.languages:
        out.append(f"{where}: declares no language")
    for lang in rule.languages:
        if lang not in allowed:
            out.append(
                f"{where}: language {lang!r} cannot be read by a {rule.kind} rule "
                f"(readable: {', '.join(allowed)})"
            )
    for lang in rule.applies_to:
        if lang not in rule.languages:
            out.append(f"{where}: applies_to {lang!r} is not one of the rule's languages")
    if len(rule.blind_spots.split()) < MIN_BLIND_SPOT_WORDS:
        out.append(
            f"{where}: blind_spots must say what the rule cannot see "
            f"(at least {MIN_BLIND_SPOT_WORDS} words)"
        )
    names = [a.name for a in rule.args]
    if len(set(names)) != len(names) or any(not ARG_NAME_RE.match(n) for n in names):
        out.append(f"{where}: argument names must be unique lower-case identifiers")
    return out


def _load() -> dict[str, Rule]:
    found: dict[str, Rule] = {}
    owner: dict[str, str] = {}
    problems: list[str] = []
    for mod in sorted(pkgutil.iter_modules(__path__), key=lambda m: m.name):
        if mod.name.startswith("_"):
            continue
        try:
            module = importlib.import_module(f"{__name__}.{mod.name}")
        except Exception as exc:  # a broken rule module must stop the load, not vanish
            problems.append(f"monitors/{mod.name}.py does not import: {type(exc).__name__}: {exc}")
            continue
        declared = getattr(module, "RULES", None)
        if not isinstance(declared, (tuple, list)) or not declared:
            problems.append(f"monitors/{mod.name}.py defines no RULES tuple")
            continue
        for rule in declared:
            if not isinstance(rule, Rule):
                problems.append(f"monitors/{mod.name}.py RULES holds a non-Rule: {rule!r}")
                continue
            problems.extend(_problems(mod.name, rule))
            if rule.id in found:
                problems.append(
                    f"rule id {rule.id!r} is in both monitors/{owner[rule.id]}.py "
                    f"and monitors/{mod.name}.py"
                )
                continue
            found[rule.id] = rule
            owner[rule.id] = mod.name
    if problems:
        raise StandardError("monitor rules are invalid: " + "; ".join(problems))
    return dict(sorted(found.items()))


def rules() -> Mapping[str, Rule]:
    """Every rule, by id. Imports every rule module on the first call."""
    global _RULES
    if _RULES is None:
        _RULES = _load()
    return _RULES


def get(rule_id: str) -> Rule | None:
    return rules().get(rule_id)


def index() -> dict[str, RuleInfo]:
    """Rule ids with kind, languages and arguments: what the pack validator needs."""
    return {rule_id: info(rule) for rule_id, rule in rules().items()}
