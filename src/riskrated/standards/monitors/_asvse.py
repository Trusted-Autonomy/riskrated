"""Shared helpers for the ASVS rules of module family `asvse*` (not a rule module).

`pair` builds the two rules (configuration files, source) that judge named settings with literal
values; see `asvsegrants.py`.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable

from ..monitorkit import Arg, Finding, NotApplicable, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_CONFIG, KIND_SOURCE
from ..monitorkit.x_e import Setting, settings, strings

CONFIG_LANGS = ("yaml", "toml", "json", "ini", "dotenv")
SOURCE_LANGS = ("python", "javascript", "typescript")
_SPLIT = re.compile(r"[,\s]+")

Judge = Callable[[Setting, Scan], tuple[bool, str | None]]
StringJudge = Callable[[str], str | None]
Extra = Callable[[SourceFile], Iterable[tuple[int, str]]]


def words(values: Iterable[object]) -> list[str]:
    out: list[str] = []
    for v in values:
        if isinstance(v, str):
            out.extend(w.lower() for w in _SPLIT.split(v.strip()) if w)
    return out


def is_true(v: object) -> bool:
    return v is True or (isinstance(v, str) and v.strip().lower() in ("true", "1", "yes", "on"))


def is_false(v: object) -> bool:
    return v is False or (isinstance(v, str) and v.strip().lower() in ("false", "0", "no", "off"))


def pair(
    module: str,
    name: str,
    title: str,
    judge: Judge,
    missing: str,
    blind: str,
    remedy: str,
    *,
    args: tuple[Arg, ...] = (),
    string_judge: StringJudge | None = None,
    extra: Extra | None = None,
) -> tuple[Rule, Rule]:
    def detect(scan: Scan, *, source: bool) -> Iterable[Finding]:
        seen = False
        for f in scan.files:
            for s in settings(f):
                relevant, why = judge(s, scan)
                seen = seen or relevant
                if why:
                    yield Finding(f.path, s.line, why)
            if string_judge is not None:
                for line, text in strings(f):
                    why = string_judge(text)
                    if why is not None:
                        seen = True
                        if why:
                            yield Finding(f.path, line, why)
            if source and extra is not None:
                for line, why in extra(f):
                    seen = True
                    yield Finding(f.path, line, why)
        if not seen:
            raise NotApplicable(missing)

    return (
        Rule(
            id=f"{module}.{name}-in-config",
            title=title + " (configuration files)",
            kind=KIND_CONFIG,
            languages=CONFIG_LANGS,
            args=args,
            detect=lambda scan: detect(scan, source=False),
            blind_spots=blind,
            remedy=remedy,
        ),
        Rule(
            id=f"{module}.{name}-in-source",
            title=title + " (source)",
            kind=KIND_SOURCE,
            languages=SOURCE_LANGS,
            args=args,
            detect=lambda scan: detect(scan, source=True),
            blind_spots=blind,
            remedy=remedy,
        ),
    )
