#!/usr/bin/env python3
"""Print the CHANGELOG.md section for one version (the text of its GitHub Release).

    python scripts/release_notes.py 0.1.0a2

Exit 1 with a message if the section is missing or empty, or if its review line does not match
its text. `release.yml` calls this before publishing, so a tag cannot be released without notes.
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")

# Release notes are public text drafted with AI. Until a named person has reviewed a version's
# notes and says so, the published text says it was AI-generated and not reviewed by a person
# (RELEASING.md, "AI-drafted release notes"). The review is two lines inside the CHANGELOG section,
# written by `scripts/release.py approve`:
#
#     Human-reviewed-by: NAME
#     Reviewed-text-sha256: <hash of the section without those two lines>
#
# The notice is dropped only when both lines are present and the hash matches the current text, so
# an edit after the review (or a hand-typed review line) fails closed.
AI_NOTICE = (
    "> **AI-generated text.** These release notes were drafted by an AI model and have not been "
    "reviewed by a person. riskrated itself has been reviewed by AI only."
)
_REVIEWED = re.compile(r"^Human-reviewed-by: \S.*$", re.MULTILINE)
_REVIEWED_LINE = re.compile(r"^Human-reviewed-by:")
_HASH_LINE = re.compile(r"^Reviewed-text-sha256:")
_HASH_VALUE = re.compile(r"^Reviewed-text-sha256: ([0-9a-f]{64})$", re.MULTILINE)


def strip_review(text: str) -> str:
    """The section text without its review lines (every line starting with either key)."""
    kept = [
        ln for ln in text.splitlines() if not (_REVIEWED_LINE.match(ln) or _HASH_LINE.match(ln))
    ]
    return "\n".join(kept)


def text_hash(text: str) -> str:
    """SHA-256 of the section text without its review lines, trailing whitespace normalised."""
    body = "\n".join(ln.rstrip() for ln in strip_review(text).splitlines()).strip()
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def review_problem(text: str) -> str | None:
    """None when the section has no review line, or a review line with a matching hash; else a
    message saying why the review does not hold."""
    if not _REVIEWED.search(text):
        return None
    found = _HASH_VALUE.search(text)
    if not found:
        return (
            "the section has a 'Human-reviewed-by:' line but no valid "
            "'Reviewed-text-sha256:' line; "
            "run `python scripts/release.py approve VERSION --by NAME` after reading the notes"
        )
    if found.group(1) != text_hash(text):
        return (
            "the section changed after it was reviewed (Reviewed-text-sha256 does not match); "
            "read it again with `python scripts/release.py notes VERSION`, then run "
            "`python scripts/release.py approve VERSION --by NAME`"
        )
    return None


def published(text: str) -> str:
    """The text of the GitHub Release: the notes, with the AI notice above them unless the section
    carries a review line whose hash matches the text. A review line with a missing or stale hash
    exits with a message."""
    problem = review_problem(text)
    if problem:
        raise SystemExit(f"CHANGELOG.md: {problem}")
    return text if _REVIEWED.search(text) else f"{AI_NOTICE}\n\n{text}"


def find(changelog: str, name: str) -> tuple[int, int] | None:
    """Line indexes (start, end) of the body under `## <name>`: start is the line after the
    heading, end is the next `## ` heading (or the end). A `## ` line inside a fenced code block
    is text, not a heading. None when there is no such heading."""
    head = re.compile(rf"^## {re.escape(name)}(?:[ \t].*)?$")
    start: int | None = None
    fence = ""
    for i, line in enumerate(changelog.splitlines()):
        marker = _FENCE.match(line)
        if marker:
            if not fence:
                fence = marker.group(1)
            elif marker.group(1).startswith(fence[0]) and len(marker.group(1)) >= len(fence):
                fence = ""
        if fence or marker:
            continue
        if start is not None and line.startswith("## "):
            return start, i
        if start is None and head.match(line):
            start = i + 1
    return None if start is None else (start, len(changelog.splitlines()))


def section(changelog: str, version: str) -> str:
    """The lines under `## <version>` up to the next `## ` heading; the heading line itself (with
    or without a date) is not part of the notes."""
    span = find(changelog, version)
    if span is None:
        raise SystemExit(f"CHANGELOG.md has no '## {version}' section")
    text = "\n".join(changelog.splitlines()[span[0] : span[1]]).strip()
    if not text:
        raise SystemExit(f"CHANGELOG.md section '## {version}' is empty")
    return text


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    path = Path(__file__).resolve().parent.parent / "CHANGELOG.md"
    print(published(section(path.read_text(encoding="utf-8"), argv[1])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
