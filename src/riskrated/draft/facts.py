"""Build the deterministic facts a drafting model is shown.

Everything here comes from the project's files, its register, the standard packs and the outcome
profile. No model text goes in, so the same tree always gives the same `Facts`. Files are read only
from under the project root.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from pathlib import Path, PurePosixPath

from riskrated import __version__
from riskrated.config import Config
from riskrated.decisions import languages as decision_languages
from riskrated.decisions.ir import Decision
from riskrated.decisions.scan import scan_path
from riskrated.decisions.suffixes import cpp_project, language_of
from riskrated.plan.facts import guard_kind
from riskrated.register import PROVISIONAL, load_register
from riskrated.skipdirs import FolderPolicy
from riskrated.standards.loader import load_pack
from riskrated.standards.model import OUT_OF_SCOPE
from riskrated.standards.registry import resolve_pack_dir

from .context import CONTEXT_FILE, load_brief, load_profile, merge_outcomes, profile_note
from .domains import resolve_vocabulary
from .languages import (
    count_lines,
    decisions_ready,
    detect,
    discover_files,
    is_test_path,
)
from .model import (
    ClauseFact,
    Component,
    ContextBrief,
    DomainVocabulary,
    DraftError,
    ExistingRow,
    Facts,
    FileFact,
    GuardFact,
)

ROOT_COMPONENT = "(root)"
_CONTAINER_DIRS = ("src", "lib", "packages", "crates", "apps", "services", "plugins")
_MAX_LISTED_FAILURES = 5


def component_of(rel_path: str) -> str:
    """The component a source file belongs to: its first directory, after one optional leading
    container directory (`src`, `lib`, `packages`, `crates`, `apps`, `services`, `plugins`). A
    file with no directory above it is in `(root)`."""
    parts = PurePosixPath(rel_path).parts
    if len(parts) > 1 and parts[0] in _CONTAINER_DIRS:
        parts = parts[1:]
    return parts[0] if len(parts) > 1 else ROOT_COMPONENT


def _decision_files(sources: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """(path, language) pairs the decision engine will read. The engine dispatches by file suffix,
    so a file goes to the analyzer that owns its suffix: a `.h` header in a C++ project is a `cpp`
    file for the facts but is read by the C analyzer."""
    out: list[tuple[str, str]] = []
    for rel, lang in sources:
        owner = decision_languages.get_by_path(rel)
        analyzer = owner.language if owner is not None else lang
        if decisions_ready(analyzer):
            out.append((rel, analyzer))
    return out


def _scan_decisions(
    root: Path, files: list[tuple[str, str]]
) -> tuple[dict[str, int], dict[str, tuple[int, ...]], list[Decision], list[str]]:
    """Decision counts per file, the 1-based first line of each decision, the decisions found, and
    notes about files the scan could not read. `files` are (path, language) pairs for languages
    the decision engine analyzes. A scan problem never raises: the file counts zero decisions and
    a note says so."""
    counts: dict[str, int] = {}
    lines_of: dict[str, tuple[int, ...]] = {}
    decisions: list[Decision] = []
    failed: list[str] = []
    for rel, lang in files:
        counts[rel] = 0
        try:
            result = scan_path(root / rel, root=root, languages=[lang])
        except Exception:  # noqa: BLE001 - a scan bug must not stop drafting
            failed.append(rel)
            continue
        if result.failures:
            failed.append(rel)
            continue
        counts[rel] = len(result.decisions)
        lines_of[rel] = tuple(sorted(d.span.start_line for d in result.decisions))
        decisions.extend(result.decisions)
    notes = []
    if failed:
        shown = ", ".join(failed[:_MAX_LISTED_FAILURES])
        more = len(failed) - _MAX_LISTED_FAILURES
        suffix = f" and {more} more" if more > 0 else ""
        notes.append(
            f"The decision scan could not read {len(failed)} source file(s): {shown}{suffix}. "
            "Their decision counts are 0 and no guards are listed for them."
        )
    return counts, lines_of, decisions, notes


def _existing_rows(
    root: Path, config: Config | None, register_path: Path | None
) -> tuple[ExistingRow, ...]:
    if register_path is not None:
        path, fmt = register_path, config.register_format if config else "legacy-v0"
    elif config is not None:
        path, fmt = config.resolve(config.register_path), config.register_format
        if not path.exists():
            return ()  # a new project: the configured register is what `rr draft apply` creates
    else:
        return ()
    register = load_register(path, fmt)  # unreadable or malformed: raise, never swallow
    return tuple(
        sorted(
            (
                ExistingRow(
                    id=row.id,
                    description=row.description,
                    implementation=row.implementation,
                    score=row.score if row.status != PROVISIONAL else None,
                    domain=row.domain,
                )
                # provisional ids are taken too, so a later draft never reuses one applied earlier
                for row in (*register.rows, *register.provisional)
            ),
            key=lambda r: r.id,
        )
    )


def load_project_brief(root: Path, brief_path: Path | None) -> ContextBrief:
    """The context brief: the named file (which must exist) or `<root>/riskrated.context.yaml`."""
    if brief_path is not None and not brief_path.is_file():
        raise DraftError(f"{brief_path}: context brief not found")
    return load_brief(brief_path if brief_path is not None else root / CONTEXT_FILE)


def project_domains(
    root: Path, config: Config | None, register_path: Path | None, brief: ContextBrief
) -> tuple[tuple[ExistingRow, ...], DomainVocabulary, list[str]]:
    """The register's rows, the effective domain vocabulary and the notes on how it was decided.
    `build_facts` and `rr draft domains` both call this, so they cannot disagree."""
    rows = _existing_rows(root, config, register_path)
    vocabulary, notes = resolve_vocabulary(
        rows, brief.domains, config.domains if config else None,
        config.draft if config else None,
    )
    return rows, vocabulary, notes


def _clauses(standards: Sequence[str]) -> tuple[ClauseFact, ...]:
    out: list[ClauseFact] = []
    for ref in dict.fromkeys(standards):
        pack = load_pack(resolve_pack_dir(ref))
        out.extend(
            ClauseFact(standard=pack.id, id=c.id, title=c.title, summary=c.paraphrase)
            for c in pack.clauses
            if c.disposition != OUT_OF_SCOPE
        )
    return tuple(sorted(out, key=lambda c: (c.standard, c.id)))


def build_facts(
    root: Path,
    *,
    config: Config | None = None,
    register_path: Path | None = None,
    standards: Sequence[str] = (),
    profile: str = "generic-software",
    brief_path: Path | None = None,
) -> Facts:
    root = root.resolve()
    if not root.is_dir():
        raise DraftError(f"{root}: not a directory")
    notes: list[str] = []

    policy = FolderPolicy.for_settings(root, config.scan if config else None)
    discovered = discover_files(root, policy)
    notes.extend(discovered.notes)
    languages = detect(root, discovered.paths)

    cpp_headers = cpp_project(discovered.paths)
    sources = [
        (rel, lang)
        for rel in discovered.paths
        if (lang := language_of(rel, cpp_headers=cpp_headers)) is not None
    ]
    decision_files = _decision_files(sources)
    counts, lines_of, decisions, scan_notes = _scan_decisions(root, decision_files)
    notes.extend(scan_notes)

    files: list[FileFact] = []
    for rel, lang in sources:
        try:
            raw = (root / rel).read_bytes()
        except OSError:
            notes.append(f"{rel}: could not be read and is left out")
            continue
        files.append(
            FileFact(
                path=rel,
                language=lang,
                sha256=hashlib.sha256(raw).hexdigest(),
                lines=count_lines(raw),
                size=len(raw),
                is_test=is_test_path(rel, lang),
                decisions=counts.get(rel, 0),
                decision_lines=lines_of.get(rel, ()),
            )
        )
    files.sort(key=lambda f: f.path)

    grouped: dict[str, list[FileFact]] = {}
    for item in files:
        if not item.is_test:
            grouped.setdefault(component_of(item.path), []).append(item)
    # Every component is kept: what a run reads is decided by its limits, not by this list.
    components = tuple(
        Component(name=n, files=tuple(f.path for f in grouped[n])) for n in sorted(grouped)
    )

    test_paths = {f.path for f in files if f.is_test}
    guards = tuple(
        sorted(
            (
                GuardFact(id=d.id, file=d.path, function=d.function, kind=kind)
                for d in decisions
                if d.path not in test_paths
                and (kind := guard_kind(d)) is not None
            ),
            key=lambda g: (g.file, g.id),
        )
    )

    profile_id, profile_status, profile_outcomes = load_profile(profile)
    brief = load_project_brief(root, brief_path)
    outcomes = merge_outcomes(profile_outcomes, brief.extra_outcomes)

    existing_rows, vocabulary, domain_notes = project_domains(root, config, register_path, brief)
    notes.extend(domain_notes)

    if brief.empty:
        notes.append(
            "The context brief is empty: no person has said what this system does or what a bad "
            "day looks like, so drafts are lower confidence."
        )
    elif not brief.confirmed_by:
        notes.append(
            "The context brief is not confirmed by a person (confirmed_by is empty), so drafts "
            "are lower confidence."
        )
    notes.append(
        f"Outcome profile {profile_id!r} has status {profile_status!r}: an unaudited estimate. "
        f"{profile_note(profile_id)}"
    )

    return Facts(
        root=str(root),
        tool_version=__version__,
        languages=tuple(languages),
        files=tuple(files),
        components=components,
        guards=guards,
        tests=tuple(sorted(test_paths)),
        existing_rows=existing_rows,
        clauses=_clauses(standards),
        outcomes=outcomes,
        profile_id=profile_id,
        profile_status=profile_status,
        brief=brief,
        notes=tuple(notes),
        domains=vocabulary,
        skipped_files=tuple(sorted(discovered.skipped, key=lambda s: s.path)),
    )
