"""Run one rule over a project's files and say exactly what was and was not read.

The result is one of three, never more:

* `finding`: a violating construct was found, or a required artefact is missing.
* `evidence`: nothing violating was found (or the required artefact is present) in files of a
  language the rule reads, and at least one such file was read.
* `unavailable`: no file of a language the rule reads exists (or none could be read), or the rule
  says it cannot decide on what it read. Never `evidence`.

Deterministic: files are processed in sorted order, nothing is executed, nothing touches the
network, and the work is bounded by `MAX_FILE_BYTES` per file and `MAX_TOTAL_BYTES` per rule.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from riskrated.pathglob import matches

from .files import (
    MAX_TOTAL_BYTES,
    FileClass,
    FileStore,
    SourceFile,
    Unreadable,
    classify,
)
from .model import KIND_CONFIG, KIND_SOURCE, KIND_TEST, Finding, NotApplicable, Rule, Scan

EVIDENCE = "evidence"
FINDING = "finding"
UNAVAILABLE = "unavailable"
FINDINGS_CAP = 50
NOT_READ_CAP = 20


@dataclass(frozen=True)
class Outcome:
    rule: Rule
    result: str
    reason: str  # why unavailable, else ""
    findings: tuple[Finding, ...]  # all of them, sorted; the collector caps what it prints
    read: tuple[tuple[str, int], ...]  # (language tag, files read), only the rule's languages
    present_unread: tuple[tuple[str, int], ...]  # source languages present that it cannot read
    not_read: tuple[tuple[str, str], ...]  # (path, reason) among files it would have read
    files_read: tuple[str, ...]
    notes: tuple[str, ...] = ()  # how the rule reached the result (`Rule.explain`)


def _matches(rule: Rule, klass: FileClass) -> bool:
    if rule.kind == KIND_CONFIG:
        return bool(klass.tags & set(rule.languages))
    if rule.kind == KIND_TEST and not klass.is_test:
        return False
    if rule.kind == KIND_SOURCE and klass.is_test:
        return False
    return bool(klass.tags & set(rule.languages))


def scan_rule(
    rule: Rule,
    args: Mapping[str, Any],
    root: Path,
    paths: Sequence[str],
    store: FileStore | None = None,
) -> Outcome:
    """Run `rule` over `paths` (repository-relative POSIX paths the folder policy reads)."""
    store = store or FileStore(root)
    classes = {p: classify(p) for p in paths}
    present_unread: dict[str, int] = {}
    if rule.kind != KIND_CONFIG:
        for k in classes.values():
            lang = k.source_language
            if lang and lang not in rule.languages and k.is_test == (rule.kind == KIND_TEST):
                present_unread[lang] = present_unread.get(lang, 0) + 1
    chosen = [
        p
        for p in sorted(paths)
        if _matches(rule, classes[p]) and (rule.include is None or rule.include(p, args))
    ]
    files: list[SourceFile] = []
    not_read: list[tuple[str, str]] = []
    budget = MAX_TOTAL_BYTES
    for p in chosen:
        if budget <= 0:
            not_read.append((p, "read budget used up"))
            continue
        try:
            sf = store.open(p, classes[p])
        except Unreadable as exc:
            not_read.append((p, exc.reason))
            continue
        budget -= len(sf.text)
        files.append(sf)
    read_count: dict[str, int] = {}
    for sf in files:
        for tag in sf.tags & set(rule.languages):
            read_count[tag] = read_count.get(tag, 0) + 1
    read = tuple(sorted(read_count.items()))
    unread = tuple(sorted(present_unread.items()))

    def done(
        result: str,
        reason: str = "",
        findings: Sequence[Finding] = (),
        notes: Sequence[str] = (),
    ) -> Outcome:
        return Outcome(
            rule,
            result,
            reason,
            tuple(sorted(findings, key=Finding.sort_key)),
            read,
            unread,
            tuple(not_read),
            tuple(sf.path for sf in files),
            tuple(notes),
        )

    applicable = any(sf.tags & set(rule.needs) for sf in files)
    if rule.presence and not applicable and not not_read:
        hit = next((p for p in sorted(paths) if any(matches(p, g) for g in rule.unreadable)), None)
        if hit:
            return done(
                UNAVAILABLE, f"{hit} is present, but this rule cannot read that kind of file"
            )
    if not applicable and not (rule.presence and not not_read):
        what = {KIND_SOURCE: "non-test source file", KIND_TEST: "test file"}.get(rule.kind, "file")
        wanted = f"{what} of a language this rule reads ({', '.join(rule.needs)})"
        if not_read and not files:
            return done(UNAVAILABLE, f"every {wanted} failed to read")
        return done(UNAVAILABLE, f"no {wanted} was found")
    scan = Scan(tuple(files), frozenset(paths), dict(args), store)
    try:
        findings = list(rule.detect(scan))
        notes = list(rule.explain(scan)) if rule.explain else []
    except NotApplicable as exc:
        return done(UNAVAILABLE, str(exc))
    return done(FINDING if findings else EVIDENCE, "", findings, notes)
