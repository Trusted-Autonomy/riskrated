#!/usr/bin/env python3
"""Fail when a commit in a range has no Developer Certificate of Origin sign-off.

    python scripts/check_dco.py BASE..HEAD

A commit passes when its message has a `Signed-off-by: Name <email>` line whose email is the
commit's author or committer email (case-insensitive). Merge commits are skipped. Standard library
only, so it runs before anything is installed.
"""

from __future__ import annotations

import re
import subprocess
import sys
from dataclasses import dataclass

SIGNOFF = re.compile(r"^Signed-off-by:\s*.+?<([^<>\s]+)>\s*$", re.IGNORECASE | re.MULTILINE)
_SEP = "\x1e"  # record separator between commits
_FIELD = "\x1f"  # field separator inside one commit


@dataclass(frozen=True)
class Commit:
    sha: str
    author_email: str
    committer_email: str
    body: str
    parents: int


def signed_off(commit: Commit) -> bool:
    emails = {e.lower() for e in SIGNOFF.findall(commit.body)}
    return bool(emails & {commit.author_email.lower(), commit.committer_email.lower()})


def read_commits(rev_range: str, cwd: str | None = None) -> list[Commit]:
    fmt = _FIELD.join(["%H", "%ae", "%ce", "%P", "%B"]) + _SEP
    out = subprocess.run(
        ["git", "log", f"--format={fmt}", rev_range],
        capture_output=True, text=True, check=True, cwd=cwd,
    ).stdout
    commits: list[Commit] = []
    for record in out.split(_SEP):
        record = record.strip("\n")
        if not record:
            continue
        sha, author, committer, parents, body = record.split(_FIELD, 4)
        commits.append(Commit(sha, author, committer, body, len(parents.split())))
    return commits


def missing(commits: list[Commit]) -> list[Commit]:
    return [c for c in commits if c.parents < 2 and not signed_off(c)]


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: check_dco.py BASE..HEAD", file=sys.stderr)
        return 2
    bad = missing(read_commits(argv[1]))
    if not bad:
        print("DCO: every commit in the range is signed off.")
        return 0
    print("DCO: these commits have no Signed-off-by line from their author or committer:")
    for c in bad:
        print(f"  {c.sha[:10]}  (author {c.author_email})")
    print("Fix: git commit --amend -s --no-edit (or git rebase --signoff <base>), then force-push.")
    print("What this means: see CONTRIBUTING.md and the DCO file.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
