"""`[routes]` settings (provisional v1). Read at config load; strict, like the rest of config.

    [routes]
    globs = ["server/**/routes/*.py"]    # REQUIRED: which files are route files (`**` allowed)
    exclude = ["**/__init__.py"]         # files the globs match that are not routes (default shown)
    security_domains = ["SEC"]           # rows whose `domain` is one of these are security rows
    security_row_pattern = "^SEC-"       # regex searched in the row id
    security_tags = ["security"]         # rows whose `tags:` list holds one of these
    baseline = ".riskrated/routes.json"  # accepted route files and recorded low-score reasons

At least one of `security_domains`, `security_row_pattern`, `security_tags` is required: without
a definition of "security row" the gate would have nothing to check against. The table is absent
by default and then nothing in this package runs.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from ..errors import ConfigError
from ..pathglob import validate
from ..settings_util import non_empty_str, rel_path, str_list, table

DEFAULT_BASELINE = ".riskrated/routes.json"
DEFAULT_EXCLUDE = ("**/__init__.py",)

_TABLE_KEYS = {
    "globs", "exclude", "security_domains", "security_row_pattern", "security_tags", "baseline",
}


@dataclass(frozen=True)
class RoutesSettings:
    globs: tuple[str, ...]
    exclude: tuple[str, ...] = DEFAULT_EXCLUDE
    security_domains: tuple[str, ...] = ()
    security_row_pattern: str | None = None
    security_tags: tuple[str, ...] = ()
    baseline: str = DEFAULT_BASELINE
    baseline_explicit: bool = False

    def is_security_row(self, row_id: str, domain: str | None, tags: tuple[str, ...]) -> bool:
        if domain is not None and domain in self.security_domains:
            return True
        if self.security_row_pattern and re.search(self.security_row_pattern, row_id):
            return True
        return any(tag in self.security_tags for tag in tags)


def _globs(value: object, where: str) -> tuple[str, ...]:
    patterns = str_list(value, where, rel=True)
    for pattern in patterns:
        problem = validate(pattern)
        if problem:
            raise ConfigError(f"{where}: bad glob {pattern!r}: {problem}")
    return patterns


def parse_routes(raw: Mapping[str, Any]) -> RoutesSettings | None:
    """None when `[routes]` is absent (the feature is off); strict errors otherwise."""
    section = table(raw, "routes", _TABLE_KEYS)
    if section is None:
        return None
    if "globs" not in section:
        raise ConfigError("[routes] needs `globs` (e.g. globs = [\"server/**/routes/*.py\"])")
    pattern = section.get("security_row_pattern")
    if pattern is not None:
        pattern = non_empty_str(pattern, "[routes].security_row_pattern")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ConfigError(
                f"[routes].security_row_pattern {pattern!r} is not a valid regex: {exc}"
            ) from exc
    domains = str_list(section["security_domains"], "[routes].security_domains") \
        if "security_domains" in section else ()
    tags = str_list(section["security_tags"], "[routes].security_tags") \
        if "security_tags" in section else ()
    if not (domains or pattern or tags):
        raise ConfigError(
            "[routes] needs a definition of a security row: set at least one of "
            "security_domains (e.g. [\"SEC\"]), security_row_pattern (e.g. \"^SEC-\") or "
            "security_tags"
        )
    return RoutesSettings(
        globs=_globs(section["globs"], "[routes].globs"),
        exclude=_globs(section["exclude"], "[routes].exclude") if "exclude" in section
        else DEFAULT_EXCLUDE,
        security_domains=domains,
        security_row_pattern=pattern,
        security_tags=tags,
        baseline=rel_path(section.get("baseline", DEFAULT_BASELINE), "[routes].baseline"),
        baseline_explicit="baseline" in section,
    )
