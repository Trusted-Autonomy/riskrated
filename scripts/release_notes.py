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


def section(changelog: str, version: str) -> str:
    head = re.compile(rf"^## {re.escape(version)}(?:\s|$)", re.MULTILINE)
    m = head.search(changelog)
    if not m:
        raise SystemExit(f"CHANGELOG.md has no '## {version}' section")
    rest = changelog[m.end():]
    nxt = re.search(r"^## ", rest, re.MULTILINE)
    body = rest[: nxt.start()] if nxt else rest
    # drop the heading's own line remainder (the date) and surrounding blank lines
    body = body.split("\n", 1)[1] if "\n" in body else ""
    body = body.strip()
    if not body:
        raise SystemExit(f"CHANGELOG.md section '## {version}' is empty")
    return body


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    path = Path(__file__).resolve().parent.parent / "CHANGELOG.md"
    print(section(path.read_text(encoding="utf-8"), argv[1]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
