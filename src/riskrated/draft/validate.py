"""Deterministic validators for model drafts (plan 11, stage A).

No model, no network, no randomness. A rejected draft is never repaired and never silently
dropped: it comes back as a `Rejection` carrying every reason found. An accepted draft carries the
line numbers the tool found for its quotes; the model never supplies a line number.
"""

from __future__ import annotations

import bisect
import hashlib
import re
from collections.abc import Callable, Collection
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from riskrated.draft.model import (
    CONFIDENCES,
    IMPACT_CLASSES,
    LIKELIHOODS,
    MAX_DOMAIN_REASON,
    MAX_DRAFTS_PER_BATCH,
    MAX_LIST,
    MAX_QUOTE,
    MAX_TEXT,
    MAX_TITLE,
    CodeRef,
    DraftBatch,
    EnrichRequest,
    Facts,
    RiskDraft,
)
from riskrated.llm.egress import scrub, withheld_reason

MIN_QUOTE = 8
COMPLIANCE_REASON = "compliance claim: riskrated drafts are proposals, never claims"

_COMPLIANCE = re.compile(
    r"complies with|is compliant with|are compliant with|fully compliant|"
    r"meets the requirements of|is certified|are certified|certified by|guarantees compliance",
    re.IGNORECASE,
)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_SPACE = re.compile(r"\s+")


@dataclass(frozen=True)
class LocatedQuote:
    path: str
    line: int  # 1-based line where the quote starts, found by the tool
    text: str


@dataclass(frozen=True)
class Accepted:
    id: str
    draft: RiskDraft
    quotes: tuple[LocatedQuote, ...]
    warnings: tuple[str, ...]


@dataclass(frozen=True)
class Rejection:
    index: int
    title: str
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class ValidationResult:
    accepted: tuple[Accepted, ...]
    rejected: tuple[Rejection, ...]


def normalize_text(s: str) -> str:
    """Strip each line, collapse whitespace runs to one space, drop empty lines."""
    lines = (_SPACE.sub(" ", line.strip()) for line in s.splitlines())
    return " ".join(line for line in lines if line)


def assign_id(draft: RiskDraft) -> str:
    primary = draft.implementation[0] if draft.implementation else None
    path = primary.path if primary else ""
    symbol = (primary.symbol or "") if primary else ""
    raw = "|".join(
        normalize_text(str(part)).lower() for part in (draft.outcome, path, symbol, draft.title)
    )
    return "DR-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10]


def _whole_word(word: str, text: str) -> bool:
    return re.search(rf"(?<!\w){re.escape(word)}(?!\w)", text) is not None


def _symbol_present(symbol: str, text: str) -> bool:
    """A bare name must appear as a whole word. A qualified name (`Type::method`, `Class.method`,
    `mod.func`) is real when every part appears as a whole word: Rust and others put the type and
    the method in different places, so the joined text is not in the file."""
    parts = [p for p in re.split(r"::|\.|#|->", symbol) if p]
    return bool(parts) and all(_whole_word(p, text) for p in parts)


class _Files:
    """Reads project files once per validation run, refusing anything outside the root.

    `text` is what the model was shown: the file with likely secrets scrubbed (`scrub`, line
    numbers kept), so a quote of a redacted line (`key = "[REDACTED:credential]"`) is found and a
    quote of the real secret is not. `withheld` says why a file was never shown at all."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self._texts: dict[str, tuple[str, str | None] | None] = {}

    def text(self, rel: str) -> str | None:
        entry = self._entry(rel)
        return entry[0] if entry else None

    def withheld(self, rel: str) -> str | None:
        entry = self._entry(rel)
        return entry[1] if entry else None

    def _entry(self, rel: str) -> tuple[str, str | None] | None:
        if rel not in self._texts:
            raw = self._read(rel)
            self._texts[rel] = (
                None if raw is None
                else (scrub(raw, keep_lines=True)[0], withheld_reason(raw))
            )
        return self._texts[rel]

    def _read(self, rel: str) -> str | None:
        try:
            target = (self.root / rel).resolve()
            target.relative_to(self.root)
            if not target.is_file():
                return None
            return target.read_text(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            return None


def _path_problem(path: object) -> str | None:
    if not isinstance(path, str) or not path:
        return "must be a non-empty string"
    if "\\" in path:
        return "must not contain a backslash"
    if path.startswith("/") or re.match(r"^[A-Za-z]:", path):
        return "must be relative, not absolute"
    parts = PurePosixPath(path).parts
    if ".." in parts:
        return "must not contain '..'"
    if "." in parts or path != PurePosixPath(path).as_posix():
        return "must be a normalized relative posix path"
    return None


def _check_strings(i: int, draft: RiskDraft, reasons: list[str]) -> None:
    def text_field(name: str, value: object, limit: int, required: bool) -> None:
        if not isinstance(value, str):
            reasons.append(f"draft {i}: {name} must be a string")
            return
        if required and not value.strip():
            reasons.append(f"draft {i}: {name} must not be empty")
        if len(value) > limit:
            reasons.append(f"draft {i}: {name} is {len(value)} characters, over the {limit} limit")
        if _CONTROL.search(value):
            reasons.append(f"draft {i}: {name} contains a control character")

    text_field("title", draft.title, MAX_TITLE, True)
    text_field("mechanism", draft.mechanism, MAX_TEXT, True)
    text_field("damage", draft.damage, MAX_TEXT, True)
    text_field("suggested.rationale", draft.suggested.rationale, MAX_TEXT, True)
    text_field("domain_reason", draft.domain_reason, MAX_DOMAIN_REASON, True)
    if isinstance(draft.domain_reason, str) and "\n" in draft.domain_reason.strip():
        reasons.append(f"draft {i}: domain_reason must be one line")
    if draft.secondary_reason is not None:
        text_field("secondary_reason", draft.secondary_reason, MAX_DOMAIN_REASON, False)
        if isinstance(draft.secondary_reason, str) and "\n" in draft.secondary_reason.strip():
            reasons.append(f"draft {i}: secondary_reason must be one line")
    for name, items in (
        ("assumptions", draft.assumptions),
        ("open_questions", draft.open_questions),
        ("clause_keys", draft.clause_keys),
        ("covering_tests", draft.covering_tests),
    ):
        if len(items) > MAX_LIST:
            reasons.append(f"draft {i}: {name} has {len(items)} items, over the {MAX_LIST} limit")
        for n, item in enumerate(items):
            text_field(f"{name}[{n}]", item, MAX_TEXT, True)
    for n, ref in enumerate(draft.implementation):
        if ref.symbol is not None:
            text_field(f"implementation[{n}].symbol", ref.symbol, MAX_TITLE, True)
    if len(draft.implementation) > MAX_LIST:
        reasons.append(f"draft {i}: implementation has {len(draft.implementation)} items, "
                       f"over the {MAX_LIST} limit")
    if len(draft.quotes) > MAX_LIST:
        reasons.append(
            f"draft {i}: quotes has {len(draft.quotes)} items, over the {MAX_LIST} limit"
        )
    for n, quote in enumerate(draft.quotes):
        if not isinstance(quote.text, str):
            reasons.append(f"draft {i}: quotes[{n}].text must be a string")
        elif _CONTROL.search(quote.text):
            reasons.append(f"draft {i}: quotes[{n}].text contains a control character")


def _check_path(
    i: int,
    field: str,
    path: object,
    facts: Facts,
    files: _Files,
    allowed: Callable[[str], bool] | None,
    reasons: list[str],
) -> str | None:
    """The file's text when the path is citable; otherwise a reason is appended."""
    problem = _path_problem(path)
    if problem is not None:
        reasons.append(f"draft {i}: {field} {path!r} {problem}")
        return None
    assert isinstance(path, str)
    ok = True
    if facts.file(path) is None:
        reasons.append(f"draft {i}: {field} {path!r} is not in the facts file list")
        ok = False
    if allowed is not None and not allowed(path):
        reasons.append(f"draft {i}: {field} {path!r} is denied by the consent rules")
        ok = False
    text = files.text(path)
    if text is None:
        reasons.append(
            f"draft {i}: {field} {path!r} does not exist as a regular file in the project"
        )
        return None
    why = files.withheld(path)
    if why is not None:
        reasons.append(f"draft {i}: {field} {path!r} was withheld from the model "
                       f"(secret-content: {why})")
        ok = False
    return text if ok else None


def _check_symbol(i: int, field: str, ref: CodeRef, text: str | None, reasons: list[str]) -> None:
    if ref.symbol is not None and text is not None and not _symbol_present(ref.symbol, text):
        reasons.append(
            f"draft {i}: {field}.symbol {ref.symbol!r} symbol not found as a whole word in "
            f"{ref.path}"
        )


def _locate(quote_norm: str, text: str) -> int | None:
    """1-based line where the normalized quote starts in `text`, or None."""
    offsets: list[int] = []
    numbers: list[int] = []
    parts: list[str] = []
    pos = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        line = _SPACE.sub(" ", raw.strip())
        if not line:
            continue
        offsets.append(pos)
        numbers.append(number)
        parts.append(line)
        pos += len(line) + 1
    found = " ".join(parts).find(quote_norm)
    if found < 0:
        return None
    return numbers[bisect.bisect_right(offsets, found) - 1]


def _check_test(
    i: int, n: int, entry: str, facts: Facts, files: _Files, reasons: list[str]
) -> None:
    field = f"covering_tests[{n}]"
    spec = entry[len("pytest:"):] if entry.startswith("pytest:") else entry
    path, sep, name = spec.partition("::")
    problem = _path_problem(path)
    if problem is not None or (sep and not name):
        reasons.append(f"draft {i}: {field} {entry!r} is not pytest:<path>::<name>, <path>::<name> "
                       f"or <path>")
        return
    if path not in facts.tests:
        reasons.append(f"draft {i}: {field} {entry!r} is not a test file listed in the facts "
                       f"(the model may not invent tests)")
        return
    text = files.text(path)
    if text is None:
        reasons.append(f"draft {i}: {field} {entry!r} test file does not exist in the project")
        return
    for segment in name.split("::") if sep else ():
        if not _whole_word(segment, text):
            reasons.append(f"draft {i}: {field} {entry!r} name {segment!r} not found as a whole "
                           f"word in {path}")


def _check_compliance(i: int, draft: RiskDraft, reasons: list[str]) -> None:
    fields: list[tuple[str, str]] = [
        ("title", draft.title), ("mechanism", draft.mechanism), ("damage", draft.damage),
        ("suggested.rationale", draft.suggested.rationale),
        ("domain_reason", draft.domain_reason),
        ("secondary_reason", draft.secondary_reason or ""),
    ]
    fields += [(f"assumptions[{n}]", s) for n, s in enumerate(draft.assumptions)]
    fields += [(f"open_questions[{n}]", s) for n, s in enumerate(draft.open_questions)]
    for name, value in fields:
        if isinstance(value, str) and _COMPLIANCE.search(value):
            reasons.append(f"draft {i}: {name}: {COMPLIANCE_REASON}")


def _check_secondary(i: int, draft: RiskDraft, facts: Facts, reasons: list[str]) -> None:
    """A secondary domain is optional. When given it comes from the same closed set, differs from
    the primary and says why, in one line. A reason with no secondary is a mistake, not noise."""
    second, reason = draft.secondary_domain, draft.secondary_reason
    if second is None:
        if reason is not None and reason.strip():
            reasons.append(f"draft {i}: secondary_reason given without a secondary_domain")
        return
    if second not in facts.domain_ids():
        reasons.append(
            f"draft {i}: secondary_domain {second!r} is not in the domain vocabulary "
            f"({', '.join(facts.domains.ids())}); the model may not coin a domain"
        )
    elif second == draft.domain:
        reasons.append(f"draft {i}: secondary_domain must differ from domain ({second!r})")
    if reason is None or not reason.strip():
        reasons.append(f"draft {i}: secondary_reason is required when secondary_domain is set")


def _check_draft(
    i: int,
    draft: RiskDraft,
    facts: Facts,
    files: _Files,
    allowed: Callable[[str], bool] | None,
) -> tuple[list[str], list[str], tuple[LocatedQuote, ...]]:
    reasons: list[str] = []
    warnings: list[str] = []
    _check_strings(i, draft, reasons)

    if draft.outcome not in facts.outcome_ids():
        reasons.append(f"draft {i}: outcome {draft.outcome!r} is not in the outcome catalogue")
    if draft.domain not in facts.domain_ids():
        reasons.append(
            f"draft {i}: domain {draft.domain!r} is not in the domain vocabulary "
            f"({', '.join(facts.domains.ids())}); the model may not coin a domain"
        )
    _check_secondary(i, draft, facts, reasons)
    s = draft.suggested
    if s.impact_class not in IMPACT_CLASSES:
        reasons.append(f"draft {i}: suggested.impact_class {s.impact_class!r} is not one of "
                       f"{', '.join(IMPACT_CLASSES)}")
    if isinstance(s.likelihood, bool) or s.likelihood not in LIKELIHOODS:
        reasons.append(f"draft {i}: suggested.likelihood {s.likelihood!r} is not one of "
                       f"{', '.join(map(str, LIKELIHOODS))}")
    if draft.confidence not in CONFIDENCES:
        reasons.append(f"draft {i}: confidence {draft.confidence!r} is not one of "
                       f"{', '.join(CONFIDENCES)}")

    impl_paths = {ref.path for ref in draft.implementation}
    if not draft.implementation:
        reasons.append(f"draft {i}: implementation must name at least one file")
    for n, ref in enumerate(draft.implementation):
        text = _check_path(i, f"implementation[{n}].path", ref.path, facts, files, allowed, reasons)
        _check_symbol(i, f"implementation[{n}]", ref, text, reasons)

    located: list[LocatedQuote] = []
    if not draft.quotes:
        reasons.append(f"draft {i}: quotes must contain at least one verbatim quote")
    for n, quote in enumerate(draft.quotes):
        field = f"quotes[{n}]"
        text = _check_path(i, f"{field}.path", quote.path, facts, files, allowed, reasons)
        if not isinstance(quote.text, str):
            continue
        if len(quote.text) > MAX_QUOTE:
            reasons.append(f"draft {i}: {field}.text is {len(quote.text)} characters, over the "
                           f"{MAX_QUOTE} limit")
            continue
        norm = normalize_text(quote.text)
        if len(norm) < MIN_QUOTE:
            reasons.append(f"draft {i}: {field}.text is shorter than {MIN_QUOTE} characters "
                           f"after whitespace normalization")
            continue
        if text is None:
            continue
        line = _locate(norm, text)
        if line is None:
            reasons.append(f"draft {i}: {field}.text not found in {quote.path} "
                           f"(invented or altered quote)")
            continue
        located.append(LocatedQuote(path=quote.path, line=line, text=quote.text))
        if quote.path not in impl_paths:
            warnings.append(f"draft {i}: {field}.path {quote.path} is not an implementation path "
                            f"of this draft")

    known_clauses = facts.clause_keys()
    for n, key in enumerate(draft.clause_keys):
        if key not in known_clauses:
            reasons.append(f"draft {i}: clause_keys[{n}] {key!r} is not a known clause key")
    for n, entry in enumerate(draft.covering_tests):
        _check_test(i, n, entry, facts, files, reasons)

    _check_compliance(i, draft, reasons)
    return reasons, warnings, tuple(located)


def _addresses(draft: RiskDraft, enrich: EnrichRequest) -> bool:
    wanted = set()
    for entry in enrich.implementation:
        path, _, function = entry.partition("::")
        wanted.add((path, function))
    return any(
        (ref.path, ref.symbol or "") in wanted for ref in draft.implementation
    )


def validate_batch(
    batch: DraftBatch,
    facts: Facts,
    root: Path,
    *,
    allowed: Callable[[str], bool] | None = None,
    existing_ids: Collection[str] = (),
    enrich: EnrichRequest | None = None,
) -> ValidationResult:
    files = _Files(root)
    existing = set(existing_ids)
    seen: set[str] = set()
    accepted: list[Accepted] = []
    rejected: list[Rejection] = []
    row_paths: list[tuple[str, str]] = []
    for row in facts.existing_rows:
        for entry in row.implementation:
            row_paths.append((entry.partition("::")[0], row.id))

    for i, draft in enumerate(batch.drafts):
        reasons, warnings, located = _check_draft(i, draft, facts, files, allowed)
        if i >= MAX_DRAFTS_PER_BATCH:
            reasons.append(f"draft {i}: batch has more than {MAX_DRAFTS_PER_BATCH} drafts; "
                           f"extra drafts are rejected")
        draft_id = assign_id(draft)
        if enrich is not None:
            if not _addresses(draft, enrich):
                reasons.append(f"draft {i}: implementation does not address the requested "
                               f"proposal {enrich.proposal_id}")
            elif not reasons and accepted:
                reasons.append(f"draft {i}: at most one draft is accepted per enrich request")
        if not reasons:
            if draft_id in existing:
                reasons.append(f"draft {i}: id {draft_id} equals an existing id")
            elif draft_id in seen:
                reasons.append(
                    f"draft {i}: id {draft_id} duplicates an earlier draft in this batch"
                )
        if reasons:
            rejected.append(Rejection(index=i, title=str(draft.title), reasons=tuple(reasons)))
            continue
        seen.add(draft_id)
        primary = draft.implementation[0].path
        for path, row_id in row_paths:
            if path == primary:
                warnings.append(f"possible duplicate of row {row_id}")
                break
        accepted.append(
            Accepted(id=draft_id, draft=draft, quotes=located, warnings=tuple(warnings))
        )
    return ValidationResult(accepted=tuple(accepted), rejected=tuple(rejected))
