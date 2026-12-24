"""Rule about the project's vulnerability disclosure policy file.

Language: documentation files (Markdown, reStructuredText, text). Only wording patterns are
checked; nothing is sent to an address and no link is followed.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable

from ..monitorkit import Finding, Rule, Scan, SourceFile
from ..monitorkit.model import KIND_CONFIG

_LOCATIONS = ("", ".github", "docs")
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}")
_PLACEHOLDER = re.compile(
    r"@(example\.(com|org|net)|domain\.|yourdomain|your-domain|email\.com)", re.I
)
_CHANNEL = re.compile(
    r"mailto:|/security/advisories|private vulnerability reporting|security advisor(y|ies)|"
    r"hackerone\.com|bugcrowd\.com|huntr\.(dev|com)|security\.txt|intigriti\.com",
    re.I,
)
_TIME = re.compile(
    r"\b\d+\s*(?:-|to)?\s*(?:\d+\s*)?(?:business\s+|working\s+|calendar\s+)?"
    r"(hours?|days?|weeks?|months?)\b",
    re.I,
)
_RESPONSE_WORD = re.compile(
    r"respon|acknowledg|reply|triage|fix|patch|disclos|resolv|update|remediat|release", re.I
)


def _contact(text: str) -> bool:
    for m in _EMAIL.finditer(text):
        if not _PLACEHOLDER.search(m.group(0)):
            return True
    return bool(_CHANNEL.search(text))


def _timeline(text: str) -> bool:
    for m in _TIME.finditer(text):
        window = text[max(0, m.start() - 120) : m.end() + 120]
        if _RESPONSE_WORD.search(window):
            return True
    return False


def _candidates(scan: Scan) -> list[SourceFile]:
    out = []
    for f in scan.files:
        if posixpath.basename(f.path).lower().split(".")[0] == "security" and (
            f.directory in _LOCATIONS
        ):
            out.append(f)
    return sorted(out, key=lambda f: (_LOCATIONS.index(f.directory), f.path))


def _policy(scan: Scan) -> Iterable[Finding]:
    files = _candidates(scan)
    if not files:
        yield Finding(
            "", 0, "no SECURITY.md (or .rst, .txt) was found at the root, in .github/ or in docs/"
        )
        return
    problems: list[Finding] = []
    for f in files:
        text = _HTML_COMMENT.sub(" ", f.text)
        missing = []
        if not _contact(text):
            missing.append(
                "a reporting contact (an email address that is not a placeholder, or a "
                "private reporting or advisory link)"
            )
        if not _timeline(text):
            missing.append("a response or fix timeline (a number of hours, days or weeks)")
        if not missing:
            return
        problems.append(Finding(f.path, 1, "does not state " + " or ".join(missing)))
    yield from problems[:1]


RULES: tuple[Rule, ...] = (
    Rule(
        id="docs.disclosure-policy",
        title="A security policy file gives a reporting contact and a response timeline",
        kind=KIND_CONFIG,
        languages=("docs",),
        presence=True,
        unreadable=("**/SECURITY.adoc", "**/SECURITY.html", "**/SECURITY.pdf"),
        detect=_policy,
        blind_spots=(
            "Looks for a SECURITY file at the root, in .github/ or in docs/, an email address or "
            "reporting link, and a number of hours, days or weeks near a response word. It does "
            "not check that the address works, that the timeline is realistic or kept, or what "
            "else the policy says (scope, safe harbour, supported versions)."
        ),
        remedy="Add a SECURITY.md with a reporting contact and a response timeline.",
    ),
)
