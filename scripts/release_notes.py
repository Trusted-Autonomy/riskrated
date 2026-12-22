#!/usr/bin/env python3
"""Print the CHANGELOG.md section for one version (the text of its GitHub Release).

    python scripts/release_notes.py 0.1.0a2

Exit 1 with a message if the section is missing or empty. `release.yml` calls this before
publishing, so a tag cannot be released without notes.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")

# Release notes are public text drafted with AI. Until a named person has reviewed a version's
# notes and says so with a `Human-reviewed-by: NAME` line in its CHANGELOG section, the published
# text says it was AI-generated and not reviewed by a person (RELEASING.md, "AI-drafted notes").
AI_NOTICE = (
    "> **AI-generated text.** These release notes were drafted by an AI model and have not been "
    "reviewed by a person. riskrated itself has been reviewed by AI only."
)
_REVIEWED = re.compile(r"^Human-reviewed-by: \S.*$", re.MULTILINE)


def published(text: str) -> str:
    """The text of the GitHub Release: the notes, with the AI notice above them unless the section
    carries a `Human-reviewed-by:` line."""
    return text if _REVIEWED.search(text) else f"{AI_NOTICE}\n\n{text}"


def section(changelog: str, version: str) -> str:
    """The lines under `## <version>` up to the next `## ` heading. A `## ` line inside a fenced
    code block is text, not a heading; the heading line itself (with or without a date) is not
    part of the notes."""
    head = re.compile(rf"^## {re.escape(version)}(?:[ \t].*)?$")
    body: list[str] = []
    found = False
    fence = ""
    for line in changelog.splitlines():
        marker = _FENCE.match(line)
        if marker:
            if not fence:
                fence = marker.group(1)
            elif marker.group(1).startswith(fence[0]) and len(marker.group(1)) >= len(fence):
                fence = ""
        if not fence and not marker:
            if found and line.startswith("## "):
                break
            if not found and head.match(line):
                found = True
                continue
        if found:
            body.append(line)
    if not found:
        raise SystemExit(f"CHANGELOG.md has no '## {version}' section")
    text = "\n".join(body).strip()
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
