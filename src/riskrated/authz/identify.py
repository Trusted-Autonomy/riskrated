"""Which decisions are authorization-gate decisions: explicit config rules, never a guess.

A decision is identified when any configured rule matches (`decisions`, `functions`,
`decision_globs`, `name_regex`, or a `# rr: authz` marker on its function). Rules that name
something specific (`decisions`, `functions`, `decision_globs`) and match nothing are reported:
a renamed function must not silently leave the gate.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from riskrated.authz.settings import AuthzSettings
from riskrated.decisions.ir import Decision
from riskrated.decisions.scan import ScanResult, scan_path
from riskrated.decisions.scope import glob_match
from riskrated.errors import ConfigError
from riskrated.scan_settings import policy_for_config

MARKER_RE = re.compile(r"#\s*rr:\s*authz\b")


@dataclass(frozen=True)
class Identified:
    decision: Decision
    reasons: tuple[str, ...]


@dataclass
class Identification:
    root: Path
    scan: ScanResult
    items: list[Identified] = field(default_factory=list)
    not_found: list[str] = field(default_factory=list)  # rules that matched nothing

    @property
    def by_id(self) -> dict[str, Identified]:
        return {i.decision.id: i for i in self.items}


def _glob(pattern: str, candidates: list[str]) -> bool:
    if pattern.startswith("*/"):  # `*/session.py` also matches `session.py`
        pattern = "**/" + pattern[2:]
    return any(glob_match(pattern, c) for c in candidates)


def marked_ranges(source: str) -> list[tuple[int, int]]:
    """(first line, last line) of every function carrying a `# rr: authz` marker.

    The marker is a comment on the `def` line(s), in the unbroken comment block directly above
    the first decorator/`def`, or in the comments between the signature and the first statement.
    """
    if "rr" not in source or not MARKER_RE.search(source):
        return []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    lines = source.splitlines()
    found: list[tuple[int, int]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        first = min([node.lineno, *(d.lineno for d in node.decorator_list)])
        header = lines[node.lineno - 1 : max(node.body[0].lineno - 1, node.lineno)]
        above: list[str] = []
        i = first - 2
        while i >= 0 and lines[i].lstrip().startswith("#"):
            above.append(lines[i])
            i -= 1
        if any(MARKER_RE.search(text) for text in [*header, *above]):
            found.append((first, node.end_lineno or node.lineno))
    return found


def identify(
    project: Path,
    settings: AuthzSettings,
    *,
    cap: int = 12,
    config_path: Path | None = None,
) -> Identification:
    root = (project / settings.source_root).resolve()
    if not root.is_dir():
        raise ConfigError(
            f"[authz].source_root {settings.source_root!r} is not a directory under {project}; "
            f"set it to the directory decision ids are relative to"
        )
    policy = policy_for_config(config_path, root) if config_path is not None else None
    scan = scan_path(root, root, cap, policy=policy)
    ident = Identification(root=root, scan=scan)
    regex = re.compile(settings.name_regex) if settings.name_regex else None
    prefix = "" if settings.source_root in (".", "") else settings.source_root.rstrip("/") + "/"
    ranges: dict[str, list[tuple[int, int]]] = {}
    if settings.marker:
        for rel in scan.files:
            try:
                ranges[rel] = marked_ranges((root / rel).read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError):
                ranges[rel] = []

    why: dict[str, list[str]] = {}
    by_id = {d.id: d for d in scan.decisions}
    for wanted in settings.decisions:
        if wanted in by_id:
            why.setdefault(wanted, []).append("decisions")
        else:
            ident.not_found.append(f"[authz].decisions entry {wanted!r} matches no decision")
    for path, func in settings.functions:
        hits = [
            d for d in scan.decisions if d.path == path.removeprefix(prefix) and d.function == func
        ]
        for d in hits:
            why.setdefault(d.id, []).append(f"functions: {path}::{func}")
        if not hits:
            ident.not_found.append(f"[authz].functions entry {path}::{func} matches no decision")
    for path_glob, func_glob in settings.decision_globs:
        hits = [
            d
            for d in scan.decisions
            if _glob(path_glob, [d.path, prefix + d.path])
            and (
                glob_match(func_glob, d.function)
                or glob_match(func_glob, d.function.rsplit(".", 1)[-1])
            )
        ]
        for d in hits:
            why.setdefault(d.id, []).append(f"decision_globs: {path_glob}:{func_glob}")
        if not hits:
            ident.not_found.append(
                f"[authz].decision_globs entry {path_glob}:{func_glob} matches no decision"
            )
    for d in scan.decisions:
        if regex is not None and regex.search(d.id):
            why.setdefault(d.id, []).append(f"name_regex: {settings.name_regex}")
        if any(a <= d.span.start_line <= b for a, b in ranges.get(d.path, ())):
            why.setdefault(d.id, []).append("marker: # rr: authz")
    ident.items = [Identified(by_id[i], tuple(dict.fromkeys(r))) for i, r in sorted(why.items())]
    return ident
