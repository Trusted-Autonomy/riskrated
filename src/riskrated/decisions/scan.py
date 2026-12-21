"""Scan orchestration: file discovery, summaries, drift check, and the miss-rate sampler.

Everything here is deterministic and offline. The sampler's candidate pool is built from the
*token stream* (`tokenize`), never from the analyzer's own output, so it can disagree with the
analyzer; that independence is what makes a miss rate measurable.
"""

from __future__ import annotations

import io
import json
import random
import re
import tokenize
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from riskrated.decisions import languages as langs
from riskrated.decisions import parsegaps
from riskrated.decisions.engine import Config, DecisionAnalysis, analyze_decision
from riskrated.decisions.fold import is_swallowed
from riskrated.decisions.ir import COUPLING_UNKNOWN, Decision, render
from riskrated.decisions.lockfile import Lock, build_entry
from riskrated.decisions.parsegaps import ParserGap
from riskrated.decisions.scope import ScopeSelection, glob_match, select_scope
from riskrated.decisions.suffixes import cpp_project, language_of
from riskrated.skipdirs import FolderPolicy


@dataclass(slots=True)
class ScanResult:
    root: Path
    files: list[str] = field(default_factory=list)
    decisions: list[Decision] = field(default_factory=list)
    failures: list[tuple[str, str]] = field(default_factory=list)
    # Languages this scan was allowed to read, sorted by name. Python-only by default.
    languages: list[str] = field(default_factory=lambda: list(langs.DEFAULT_LANGUAGES))
    # Source files seen in a language that has an analyzer but was not enabled: (path, language).
    skipped: list[tuple[str, str]] = field(default_factory=list)
    # Source files in a language no analyzer exists for (for example Java): (path, language).
    unsupported: list[tuple[str, str]] = field(default_factory=list)
    # Files in an enabled language that are deliberately out of scope (for example TypeScript
    # declaration files): one explanatory note each. Not failures; not in `files`.
    notes: list[str] = field(default_factory=list)
    # One line naming the folders the folder policy skipped (None when it skipped none).
    skipped_folders: str | None = None
    # The `[scan] include` / `exclude` entries this scan ran under, as the folder policy holds
    # them (normalized, in config order). The lock records them and `--check` compares them.
    scan_include: tuple[str, ...] = ()
    scan_exclude: tuple[str, ...] = ()
    # One line per `[scan] exclude` entry that removed no file (a typo shows up here).
    exclude_notes: list[str] = field(default_factory=list)
    # Places an analyzer changed the text it parsed so the file could be read (`parsegaps.py`).
    parser_gaps: list[ParserGap] = field(default_factory=list)


def _walk_files(target: Path, policy: FolderPolicy | None = None) -> list[Path]:
    """Every file under `target` the folder policy reads, sorted. A file is itself."""
    if target.is_file():
        return [target]
    return (policy or FolderPolicy(target)).walk()


def _by_suffix(files: Iterable[Path], supports: Sequence[langs.LanguageSupport]) -> list[Path]:
    suffixes = {ext for s in supports for ext in s.extensions}
    return [p for p in files if p.suffix.lower() in suffixes]


def iter_source_files(
    target: Path,
    supports: Sequence[langs.LanguageSupport] | None = None,
    policy: FolderPolicy | None = None,
) -> list[Path]:
    """Files whose suffix belongs to one of the enabled languages (default: Python only)."""
    chosen = langs.enabled(None) if supports is None else list(supports)
    if target.is_file():
        return [target]
    return _by_suffix(_walk_files(target, policy), chosen)


def iter_python_files(target: Path, policy: FolderPolicy | None = None) -> list[Path]:
    return iter_source_files(target, [langs.get("python")], policy)


def scan_path(
    target: Path,
    root: Path | None = None,
    condition_cap: int = 12,
    languages: Sequence[str] | None = None,
    policy: FolderPolicy | None = None,
) -> ScanResult:
    """`policy` decides which folders are read; it defaults to the built-in skip table over
    `target` with no allow-list. Its include/exclude paths are relative to `target`."""
    target = target.resolve()
    base = (root or (target if target.is_dir() else target.parent)).resolve()
    supports = langs.enabled(languages)
    result = ScanResult(root=base, languages=langs.names_of(supports))
    if policy is None and target.is_dir():
        policy = FolderPolicy(target)
    everything = _walk_files(target, policy)
    if policy is not None:
        result.skipped_folders = policy.skipped_line()
        result.scan_include = policy.include
        result.scan_exclude = policy.exclude
        result.exclude_notes = policy.exclude_notes()
    with parsegaps.collect() as gaps:
        _read_files(result, target, base, everything, supports, condition_cap)
    result.parser_gaps = gaps
    _note_unscanned(result, everything, base, supports)
    return result


def _read_files(
    result: ScanResult,
    target: Path,
    base: Path,
    everything: Sequence[Path],
    supports: Sequence[langs.LanguageSupport],
    condition_cap: int,
) -> None:
    for path in _by_suffix(everything, supports) if target.is_dir() else everything:
        rel = path.relative_to(base).as_posix()
        support = langs.get_by_path(rel)
        if support is None or support not in supports:
            # An explicitly named file in a language that is not enabled: never analyze it.
            if support is not None:
                result.skipped.append((rel, support.language))
            continue
        note = support.scope_note(rel) if support.scope_note is not None else None
        if note is not None:
            result.notes.append(note)
            continue
        result.files.append(rel)
        try:
            source = path.read_text(encoding="utf-8")
            result.decisions.extend(support.extract(source, rel, condition_cap=condition_cap))
        except support.parse_failure as exc:
            result.failures.append((rel, str(exc)))
        except (UnicodeDecodeError, OSError) as exc:
            result.failures.append((rel, f"{rel}: cannot read ({exc})"))


def _note_unscanned(
    result: ScanResult,
    files: Sequence[Path],
    base: Path,
    supports: Sequence[langs.LanguageSupport],
) -> None:
    """Record source files this scan did not read, by language: those with an analyzer that was
    not enabled (`skipped`) and those no analyzer exists for (`unsupported`). Languages are told
    apart by extension with `decisions/suffixes.py`, the table `rr draft` uses."""

    enabled_suffixes = {ext for s in supports for ext in s.extensions}
    rels = [p.relative_to(base).as_posix() for p in files]
    cpp_headers = cpp_project(rels)
    seen = {p for p, _ in result.skipped}
    for rel in rels:
        suffix = PurePosixPath(rel).suffix.lower()
        if suffix in enabled_suffixes or rel in seen:
            continue
        support = langs.get_by_path(rel)
        if support is not None:
            result.skipped.append((rel, support.language))
            continue
        name = language_of(rel, cpp_headers=cpp_headers)
        if name is not None:
            result.unsupported.append((rel, name))


NOT_ENABLED_REASON = "language not enabled (add to --languages)"
NO_ANALYZER_REASON = "no analyzer exists"


def _count_by_language(pairs: Sequence[tuple[str, str]]) -> list[tuple[str, int]]:
    return sorted(Counter(lang for _, lang in pairs).items())


def not_analysed(scan: ScanResult) -> list[tuple[str, list[tuple[str, int]]]]:
    """(reason, [(language, file count)]) for each kind of source file the scan did not read."""
    out = []
    if scan.skipped:
        out.append((NOT_ENABLED_REASON, _count_by_language(scan.skipped)))
    if scan.unsupported:
        out.append((NO_ANALYZER_REASON, _count_by_language(scan.unsupported)))
    return out


def render_not_analysed(scan: ScanResult) -> list[str]:
    """One line per reason: `N source files not analysed: go (2), c (3): <reason>`."""
    return [
        f"{sum(n for _, n in counts)} source files not analysed: "
        f"{', '.join(f'{lang} ({n})' for lang, n in counts)}: {reason}"
        for reason, counts in not_analysed(scan)
    ]


def not_analysed_json(scan: ScanResult) -> list[dict[str, Any]]:
    return [
        {"language": lang, "files": n, "reason": reason}
        for reason, counts in not_analysed(scan)
        for lang, n in counts
    ]


# --------------------------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------------------------


def decision_to_json(analysis: DecisionAnalysis) -> dict[str, Any]:
    d = analysis.decision
    entry = build_entry(analysis)
    entry["span"] = d.span.to_json()
    entry["merged_from"] = [s.to_json() for s in d.merged_from]
    entry["coupling_details"] = [
        {"kind": c.kind, "conditions": list(c.conditions), "note": c.note}
        for c in analysis.coupling.details
    ]
    if analysis.result is None:
        entry["unanalyzable_reason"] = analysis.skipped_reason
    return entry


def _folded_literals(d: Decision) -> int:
    """Literal operands folded out of `d`; a swallowed (dead) operand is not a literal."""
    return sum(1 for item in d.folded if not is_swallowed(item))


def scan_notes(decisions: Sequence[Decision], verbose: bool = False) -> list[str]:
    """Footer lines after a scan: decisions whose coupling is unknown, and literal operands folded
    out of decisions (`verbose` adds the decision ids). Empty when there is nothing to say."""
    unknown = [d for d in decisions if d.coupling_class == COUPLING_UNKNOWN]
    folded = [d for d in decisions if d.folded]
    lines: list[str] = []
    if unknown:
        lines.append(f"{len(unknown)} decisions have unknown coupling")
        if verbose:
            lines += [f"  unknown coupling: {d.id}" for d in unknown]
    if folded:
        lines.append(
            f"{sum(_folded_literals(d) for d in folded)} constant operands folded in "
            f"{len(folded)} decisions"
        )
        if verbose:
            lines += [f"  folded: {d.id}  ({'; '.join(d.folded)})" for d in folded]
    return lines


def render_decision_text(analysis: DecisionAnalysis, show_vectors: bool) -> str:
    d = analysis.decision
    lines = [
        f"{d.id}  [{d.form}] L{d.span.start_line}-{d.span.end_line}  hash {d.source_hash[:12]}",
        f"  expression: {render(d.expression, {c.id: c.id for c in d.conditions})}"
        + ("   (value-select)" if d.value_select else ""),
    ]
    lines += [f"    {c.id} = {c.normalized}" for c in d.conditions]
    lines.append(f"  consequence: {d.consequence}")
    lines.append(f"  coupling: {analysis.coupling.coupling_class}")
    lines += [
        f"    {det.note}" for det in analysis.coupling.details if det.kind == COUPLING_UNKNOWN
    ]
    if d.folded:
        lines.append(f"  folded literal operands: {'; '.join(d.folded)}")
    if analysis.result is None:
        lines.append(f"  UNANALYZABLE: {analysis.skipped_reason}")
        return "\n".join(lines)
    result = analysis.result
    lines.append(
        f"  criterion: {result.criterion_applied} ({result.minimality} set of "
        f"{len(result.selected)} vectors)"
    )
    for note in result.notes:
        lines.append(f"  note: {note}")
    if show_vectors:
        ids = result.condition_ids
        header = "    vec  " + "  ".join(ids) + "  -> decision   feasibility"
        lines.append(header)
        for rank, idx in enumerate(result.selected, start=1):
            info = result.universe[idx]
            row = "  ".join(v.ljust(len(i)) for v, i in zip(info.vector.values, ids, strict=True))
            lines.append(
                f"    v{rank:<3} {row}  -> {str(info.vector.outcome):<8}  {info.feasibility}"
                + (f"  ({info.note})" if info.note else "")
            )
        for p in result.pairs:
            lines.append(
                f"    pair {p.condition}: {result.vector_label(p.true_vector)} vs "
                f"{result.vector_label(p.false_vector)}"
                + ("  [uses vector of unknown feasibility]" if p.uses_unknown else "")
            )
        for u in result.uncovered:
            lines.append(f"    NO PAIR for {u.condition}: {u.reason}")
    elif result.uncovered:
        for u in result.uncovered:
            lines.append(f"  NO PAIR for {u.condition}: {u.reason}")
    return "\n".join(lines)


# --------------------------------------------------------------------------------------------
# Summary (with optional validation profile)
# --------------------------------------------------------------------------------------------

BRANCH_FORMS = ("if", "while", "ternary", "assert", "comprehension-filter", "match-guard")


def expression_text(d: Decision) -> str:
    return render(d.expression, d.texts)


def _reason_class(reason: str) -> str:
    """Group unanalyzable reasons by kind: variable names and counts replaced by placeholders."""
    return re.sub(r"\d+", "N", re.sub(r"`[^`]*`", "`X`", reason))


def summarize(
    scan: ScanResult,
    analyses: Sequence[DecisionAnalysis],
    profile: Mapping[str, Any] | None,
    *,
    verbose: bool = False,
) -> dict[str, Any]:
    decisions = [a.decision for a in analyses]
    unknown = [d for d in decisions if d.coupling_class == COUPLING_UNKNOWN]
    folded = [d for d in decisions if d.folded]
    summary: dict[str, Any] = {
        "files_scanned": len(scan.files),
        "files_failed_to_parse": len(scan.failures),
        "files_with_decisions": len({d.path for d in decisions}),
        "compound_decisions": len(decisions),
        "by_form": dict(sorted(Counter(d.form for d in decisions).items())),
        "branch_decisions": sum(1 for d in decisions if d.form in BRANCH_FORMS),
        "value_select_decisions": sum(1 for d in decisions if d.value_select),
        "by_coupling_class": dict(
            sorted(Counter(a.coupling.coupling_class for a in analyses).items())
        ),
        "unknown_coupling_decisions": len(unknown),
        "constant_operands_folded": sum(_folded_literals(d) for d in folded),
        "decisions_with_folded_operands": len(folded),
        "analyzable": sum(1 for a in analyses if a.result is not None),
        "unanalyzable": sum(1 for a in analyses if a.result is None),
        "unanalyzable_reasons": dict(
            sorted(
                Counter(
                    _reason_class(a.skipped_reason or "") for a in analyses if a.result is None
                ).items()
            )
        ),
        "decisions_with_uncovered_conditions": sum(
            1 for a in analyses if a.result is not None and a.result.uncovered
        ),
        "total_required_vectors": sum(
            len(a.result.selected) for a in analyses if a.result is not None
        ),
        "minimality": dict(
            sorted(Counter(a.result.minimality for a in analyses if a.result is not None).items())
        ),
    }
    if verbose:
        summary["unknown_coupling_ids"] = [d.id for d in unknown]
        summary["folded_operand_decision_ids"] = [d.id for d in folded]
    if profile:
        auth_globs = [str(g) for g in profile.get("authorization_modules", [])]
        auth = [a for a in analyses if any(glob_match(g, a.decision.path) for g in auth_globs)]
        tables = list(profile.get("hand_tables", []))
        covered: list[dict[str, Any]] = []
        covered_ids: set[str] = set()
        for table in tables:
            hits = [
                a.decision
                for a in analyses
                if glob_match(str(table["path"]), a.decision.path)
                and expression_text(a.decision) == table["expression"]
                and (
                    "function" not in table
                    or glob_match(str(table["function"]), a.decision.function)
                )
            ]
            covered.append(
                {
                    "table": table["label"],
                    "matched_decisions": [d.id for d in hits],
                }
            )
            covered_ids.update(d.id for d in hits)
        same_shape: list[str] = []
        for table in tables:
            for a in analyses:
                d = a.decision
                if expression_text(d) == table["expression"] and d.id not in covered_ids:
                    same_shape.append(d.id)
        summary["profile"] = {
            "authorization_modules": auth_globs,
            "authorization_modules_with_decisions": len({a.decision.path for a in auth}),
            "decisions_in_authorization_modules": len(auth),
            "branch_decisions_in_authorization_modules": sum(
                1 for a in auth if a.decision.form in BRANCH_FORMS
            ),
            "http_error_gates_in_authorization_modules": sum(
                1 for a in auth if "raise HTTPException" in a.decision.consequence
            ),
            "http_error_gates_not_covered_by_hand_tables": sum(
                1
                for a in auth
                if "raise HTTPException" in a.decision.consequence
                and a.decision.id not in covered_ids
            ),
            "analyzable_in_authorization_modules": sum(1 for a in auth if a.result is not None),
            "hand_tables": covered,
            "authorization_decisions_covered_by_hand_tables": len(
                [a for a in auth if a.decision.id in covered_ids]
            ),
            "authorization_decisions_not_covered": len(
                [a for a in auth if a.decision.id not in covered_ids]
            ),
            "same_expression_as_a_hand_table_but_not_the_tested_site": sorted(set(same_shape)),
        }
    return summary


# --------------------------------------------------------------------------------------------
# Drift check (--check), first wave: new / changed / removed / stale / config / unanalyzable
# --------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Finding:
    kind: str
    decision_id: str
    message: str
    downstream: tuple[str, ...] = ()


def _analyzer_findings(lock: Lock, run_languages: Sequence[str]) -> list[Finding]:
    """Per-language `config-changed` findings: analyzer id, grammar version, language set."""
    from riskrated.decisions.lockfile import lock_analyzers, lock_grammars

    locked_ids = lock_analyzers(lock.config)
    locked_grammars = lock_grammars(lock.config)
    out: list[Finding] = []
    for name in sorted(set(locked_ids) | set(run_languages)):
        was = locked_ids.get(name)
        support = langs.get(name) if name in run_languages else None
        now = support.analyzer_id if support else None
        if was != now:
            if name == "python" and was is not None and now is not None:
                text = (
                    f"lock was built by analyzer {was} but this run uses {now}; decisions may "
                    "have been added or re-derived, so re-run `rr scan --update` and review "
                    "the difference"
                )
            elif was is None:
                text = (
                    f"language {name} is enabled for this run (analyzer {now}) but the lock was "
                    "built without it; re-run `rr scan --update` to lock its decisions"
                )
            elif now is None:
                text = (
                    f"the lock was built with language {name} (analyzer {was}) but it is not "
                    "enabled for this run; enable it with --languages or [scan] languages, "
                    "or re-run `rr scan --update` to drop it"
                )
            else:
                text = (
                    f"lock was built by {name} analyzer {was} but this run uses {now}; "
                    "decisions may have been added or re-derived, so re-run "
                    "`rr scan --update` and review the difference"
                )
            out.append(Finding("config-changed", "-", text))
            continue
        if support is not None and support.grammar != locked_grammars.get(name):
            out.append(
                Finding(
                    "config-changed",
                    "-",
                    f"lock was built with grammar {locked_grammars.get(name) or 'none'} for "
                    f"{name} but this run uses {support.grammar or 'none'}; a different grammar "
                    "can parse the same source into different decisions, so re-run "
                    "`rr scan --update` and review the difference",
                )
            )
    return out


def _scan_scope_findings(lock: Lock, scan: ScanResult) -> list[Finding]:
    """`config-changed` when this run's `[scan] include` / `exclude` differ from the lock's.

    Without it a pull request could hide a new file's decisions by adding an `exclude` entry:
    nothing in the lock changes, the file is simply never read. A lock that records neither list
    (built before they were recorded, or with none) equals an empty list, so it flags a project
    that has any entry until `rr scan --update --reviewer NAME` records them."""
    from riskrated.decisions.lockfile import lock_scan_lists

    was_include, was_exclude = lock_scan_lists(lock.config)
    now = {"include": tuple(sorted(scan.scan_include)), "exclude": tuple(sorted(scan.scan_exclude))}
    was = {"include": was_include, "exclude": was_exclude}
    if now == was:
        return []
    parts = []
    for key in ("include", "exclude"):
        if now[key] != was[key]:
            parts.append(f"{key} {list(was[key])} -> {list(now[key])}")
    unrecorded = "scan" not in lock.config
    origin = (
        "the lock records no [scan] include/exclude (it predates recording them, or had none)"
        if unrecorded
        else "the lock records a different [scan] include/exclude"
    )
    return [
        Finding(
            "config-changed",
            "-",
            f"{origin}; this run's [scan] differs: {'; '.join(parts)}. An added exclude or a "
            "removed include hides files from this check, so a human must review it: run "
            "`rr scan --update --reviewer NAME` to record it",
        )
    ]


def compute_drift(
    lock: Lock,
    config: Config,
    scan: ScanResult,
    scope: Sequence[Mapping[str, Any]],
) -> tuple[list[Finding], ScopeSelection]:
    selection = select_scope(scan.decisions, scope)
    findings: list[Finding] = []
    if (
        lock.config.get("criterion") != str(config.criterion)
        or lock.config.get("condition_cap") != config.cap
    ):
        findings.append(
            Finding(
                "config-changed",
                "-",
                f"lock was built with criterion={lock.config.get('criterion')} "
                f"cap={lock.config.get('condition_cap')} but this run uses "
                f"criterion={config.criterion} cap={config.cap}; a weakened criterion or scope is "
                "a loosening and needs review",
            )
        )
    findings.extend(_scan_scope_findings(lock, scan))
    findings.extend(_analyzer_findings(lock, scan.languages))
    locked = lock.by_id()
    current = {d.id: d for d in selection.in_scope}
    for path, message in scan.failures:
        findings.append(Finding("parse-failure", path, f"unparseable in-scope file: {message}"))
    for d in selection.unanalyzable_in_scope:
        findings.append(
            Finding(
                "unanalyzable-in-scope",
                d.id,
                f"in-scope decision cannot be analyzed ({d.unanalyzable_reason}); fails closed",
            )
        )
    for decision_id, d in sorted(current.items()):
        entry = locked.get(decision_id)
        if entry is None:
            findings.append(
                Finding(
                    "new-decision",
                    decision_id,
                    f"new in-scope decision not in the lock (hash {d.source_hash[:12]}): "
                    f"{expression_text(d)}",
                )
            )
            continue
        if entry["source_hash"] != d.source_hash:
            findings.append(
                Finding(
                    "changed-hash",
                    decision_id,
                    f"expression changed: lock {entry['source_hash'][:12]} -> now "
                    f"{d.source_hash[:12]} ({expression_text(d)}); vectors must be re-reviewed",
                )
            )
            continue
        fresh = build_entry(analyze_decision(d, config), selection.requirement_ids.get(d.id, ()))
        if _strip_volatile(fresh) != _strip_volatile(entry):
            findings.append(
                Finding(
                    "stale-lock",
                    decision_id,
                    "lock entry differs from a fresh derivation although the expression hash is "
                    "unchanged (hand-edited lock, solver change, or changed requirement links)",
                )
            )
    for decision_id in sorted(set(locked) - set(current)):
        findings.append(
            Finding(
                "removed-decision",
                decision_id,
                "decision in the lock no longer exists in scope (removed, renamed, or its "
                "ordinal shifted)",
            )
        )
    return findings, selection


def _strip_volatile(entry: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in entry.items() if k not in {"consequence", "form", "ordinal"}}


# --------------------------------------------------------------------------------------------
# Miss-rate sampler
# --------------------------------------------------------------------------------------------

_COMPARISON_OPS = {"<", ">", "<=", ">=", "==", "!="}
_CHAIN_BREAKERS = {",", ":", "=", ":=", "->"}
_CHAIN_BREAK_NAMES = {"and", "or", "if", "else", "for", "lambda", "in", "return", "while"}


@dataclass(frozen=True, slots=True)
class Candidate:
    path: str
    start_line: int
    end_line: int
    text: str
    reason: str


def lexical_candidates(source: str, path: str) -> list[Candidate]:
    """Logical lines that *may* contain a compound decision, found without parsing: a keyword
    ``and`` / ``or`` token, a SQL / bitwise / any-all form hint (``or_(``, a multi-argument
    ``.where(``, ``~``, ``)&(``, ``any([``), or two comparison operators in one bracket level
    with nothing but operands between them (a possible chained comparison)."""
    candidates: list[Candidate] = []
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return candidates
    lines = source.splitlines()
    group: list[tokenize.TokenInfo] = []
    skip = {
        tokenize.COMMENT,
        tokenize.NL,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENCODING,
    }
    for tok in tokens:
        if tok.type in skip:
            continue
        if tok.type in (tokenize.NEWLINE, tokenize.ENDMARKER):
            if group:
                reason = _classify_group(group)
                if reason:
                    start, end = group[0].start[0], group[-1].end[0]
                    text = "\n".join(lines[start - 1 : end])
                    candidates.append(Candidate(path, start, end, text, reason))
            group = []
            continue
        group.append(tok)
    return candidates


def _classify_group(group: Sequence[tokenize.TokenInfo]) -> str:
    if any(t.type == tokenize.NAME and t.string in ("and", "or") for t in group):
        return "boolean-operator-keyword"
    form = _boolean_form_reason(group)
    if form:
        return form
    return _classify_comparison_chain(group)


def _boolean_form_reason(group: Sequence[tokenize.TokenInfo]) -> str:
    """Lexical hints for the non-keyword forms (SQLAlchemy / bitwise / any-all). Deliberately
    over-inclusive: a hit only puts the line in the sampling pool; a human labels it."""
    wheres = 0
    for i, tok in enumerate(group):
        nxt = group[i + 1] if i + 1 < len(group) else None
        prev = group[i - 1] if i else None
        is_op = tok.type == tokenize.OP
        if tok.type == tokenize.NAME and nxt is not None and nxt.string == "(":
            if tok.string in ("or_", "and_", "not_"):
                return "sql-boolean-function"
            if (
                tok.string in ("where", "filter", "having")
                and prev is not None
                and prev.string == "."
            ):
                wheres += 1
                if _has_top_level_comma(group, i + 1):
                    return "multi-argument-where"
            if tok.string in ("any", "all"):
                after = group[i + 2] if i + 2 < len(group) else None
                if after is not None and after.string in ("[", "(", "{"):
                    return "any-all-over-literal"
        elif is_op and tok.string == "~":
            return "bitwise-not"
        elif is_op and tok.string in ("&", "|"):
            if (prev is not None and prev.string == ")") or (nxt is not None and nxt.string == "("):
                return "bitwise-boolean-operator"
    return "chained-where" if wheres >= 2 else ""


def _has_top_level_comma(group: Sequence[tokenize.TokenInfo], open_index: int) -> bool:
    depth = 0
    for tok in group[open_index:]:
        if tok.type != tokenize.OP:
            continue
        if tok.string in "([{":
            depth += 1
        elif tok.string in ")]}":
            depth -= 1
            if depth == 0:
                return False
        elif tok.string == "," and depth == 1:
            return True
    return False


def _classify_comparison_chain(group: Sequence[tokenize.TokenInfo]) -> str:
    depth = 0
    pending: dict[int, bool] = {0: False}
    for tok in group:
        s = tok.string
        if tok.type == tokenize.OP and s in "([{":
            depth += 1
            pending[depth] = False
        elif tok.type == tokenize.OP and s in ")]}":
            pending.pop(depth, None)
            depth = max(0, depth - 1)
        elif tok.type == tokenize.OP and s in _COMPARISON_OPS:
            if pending.get(depth):
                return "possible-chained-comparison"
            pending[depth] = True
        elif (tok.type == tokenize.OP and s in _CHAIN_BREAKERS) or (
            tok.type == tokenize.NAME and s in _CHAIN_BREAK_NAMES
        ):
            pending[depth] = False
    return ""


def draw_sample(scan_root: Path, scan: ScanResult, n: int, seed: int) -> list[dict[str, Any]]:
    pool: list[Candidate] = []
    for rel in scan.files:
        source = (scan_root / rel).read_text(encoding="utf-8")
        pool.extend(lexical_candidates(source, rel))
    rng = random.Random(seed)
    chosen = sorted(rng.sample(pool, min(n, len(pool))), key=lambda c: (c.path, c.start_line))
    by_path: dict[str, list[Decision]] = {}
    for d in scan.decisions:
        by_path.setdefault(d.path, []).append(d)
    sample: list[dict[str, Any]] = []
    for k, cand in enumerate(chosen, start=1):
        found = [
            d.id
            for d in by_path.get(cand.path, [])
            if any(
                cand.start_line <= s.start_line <= cand.end_line for s in (d.span, *d.merged_from)
            )
        ]
        sample.append(
            {
                "n": k,
                "path": cand.path,
                "start_line": cand.start_line,
                "end_line": cand.end_line,
                "candidate_reason": cand.reason,
                "text": cand.text,
                "analyzer_decisions": found,
                "labeled_decisions": None,
                "label_note": "",
            }
        )
    meta = {"pool_size": len(pool), "seed": seed, "requested": n}
    sample.insert(0, {"meta": meta})
    return sample


def score_sample(sample: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    rows = [r for r in sample if "meta" not in r]
    unlabeled = [r["n"] for r in rows if r["labeled_decisions"] is None]
    if unlabeled:
        raise ValueError(f"sample rows not labeled yet: {unlabeled}")
    labeled = sum(int(r["labeled_decisions"]) for r in rows)
    matched = sum(min(int(r["labeled_decisions"]), len(r["analyzer_decisions"])) for r in rows)
    missed_rows = [
        r["n"] for r in rows if len(r["analyzer_decisions"]) < int(r["labeled_decisions"])
    ]
    extra_rows = [
        r["n"] for r in rows if len(r["analyzer_decisions"]) > int(r["labeled_decisions"])
    ]
    meta: Mapping[str, Any] = next((r["meta"] for r in sample if "meta" in r), {})
    return {
        "lines_sampled": len(rows),
        "pool_size": meta.get("pool_size"),
        "seed": meta.get("seed"),
        "decisions_labeled_by_hand": labeled,
        "decisions_found_by_analyzer_among_those": matched,
        "decisions_missed": labeled - matched,
        "miss_rate": (labeled - matched) / labeled if labeled else None,
        "rows_with_a_miss": missed_rows,
        "rows_where_analyzer_found_more_than_labeled": extra_rows,
    }


def census(scan_root: Path, scan: ScanResult) -> dict[str, Any]:
    """Whole-population cross-check (no sampling): every lexical candidate line should have at
    least one analyzer decision on it, and every decision should sit on a candidate line. This sees
    "at least one per line" only, not under-counting inside a line that holds several decisions."""
    pool: dict[str, list[Candidate]] = {}
    for rel in scan.files:
        source = (scan_root / rel).read_text(encoding="utf-8")
        pool[rel] = lexical_candidates(source, rel)
    by_path: dict[str, list[Decision]] = {}
    for d in scan.decisions:
        by_path.setdefault(d.path, []).append(d)

    def on_line(c: Candidate, d: Decision) -> bool:
        return any(c.start_line <= s.start_line <= c.end_line for s in (d.span, *d.merged_from))

    without = [
        {"path": c.path, "start_line": c.start_line, "end_line": c.end_line, "text": c.text}
        for cands in pool.values()
        for c in cands
        if not any(on_line(c, d) for d in by_path.get(c.path, []))
    ]
    outside = [d.id for d in scan.decisions if not any(on_line(c, d) for c in pool.get(d.path, []))]
    return {
        "candidate_lines": sum(len(v) for v in pool.values()),
        "analyzer_decisions": len(scan.decisions),
        "candidate_lines_without_a_decision": without,
        "decisions_outside_every_candidate_line": outside,
    }


def dump_json(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
