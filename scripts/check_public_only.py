#!/usr/bin/env python3
"""Fail when the repository holds something that must never be public.

    python scripts/check_public_only.py [--require-denylist] [BASE..HEAD]

Four rules. Rules 1 to 3 run over `git ls-files` (and, with a range, the commit messages in it):

1. Links to the organisation's GitHub repositories may name only the repositories listed in
   `.github/public-repos.txt`. A new link needs a new line in that file, which a reviewer sees.
2. No absolute home-directory path (`/Users/<name>/...`, `/home/<name>/...`).
3. No match of the private pattern list. The list is NOT in this repository, because it would name
   the private things. It arrives in the environment variable `PRIVATE_DENYLIST` (a Python
   regular expression, set from a repository secret). Without `--require-denylist` a missing list is
   a warning; with it, a missing list fails the check.

4. With a range: every commit's author, committer and `Signed-off-by` address must be a GitHub
   no-reply address (`<id>+<login>@users.noreply.github.com`, `<login>@users.noreply.github.com`, or
   `noreply@github.com`), so no contributor's personal email enters the public history. Set it with
   `git config user.email "<login>@users.noreply.github.com"` (see CONTRIBUTING.md). Only the
   address and the short commit id are printed.

A rule-3 hit prints the file and line only, never the matched text: the output lands in public logs.
Standard library only.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ORG = "Trusted-Autonomy"
ALLOWLIST = ".github/public-repos.txt"
LINK = re.compile(rf"github\.com[:/]{re.escape(ORG)}/([A-Za-z0-9_.-]+)", re.IGNORECASE)
# `/home/u/` is the fake user name one tracer test uses.
HOME_PATH = re.compile(r"(?<![A-Za-z0-9_.-])/(?:Users|home)/(?!u/)[A-Za-z0-9._-]+/[A-Za-z0-9._-]")
# The lock file is generated; its contents are package names and URLs from the public index.
SKIP_PATHS = ("uv.lock",)
NOREPLY = re.compile(
    r"^(?:\d+\+)?[A-Za-z0-9-]+@users\.noreply\.github\.com$|^noreply@github\.com$", re.IGNORECASE
)
SIGNOFF = re.compile(r"^Signed-off-by:\s*.*?<([^<>\s]+)>", re.IGNORECASE | re.MULTILINE)


def git(*args: str, cwd: str | None = None) -> str:
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, text=True, cwd=cwd
    ).stdout


def tracked_text_files(root: str) -> list[tuple[str, str]]:
    files = []
    for rel in git("ls-files", "-z", cwd=root).split("\0"):
        if not rel or rel in SKIP_PATHS:
            continue
        try:
            files.append((rel, (Path(root) / rel).read_text(encoding="utf-8")))
        except (UnicodeDecodeError, OSError):
            continue  # binary, a symlink to nowhere, or a deleted file
    return files


def allowed_repos(root: str) -> set[str]:
    path = Path(root) / ALLOWLIST
    if not path.is_file():
        return set()
    lines = path.read_text(encoding="utf-8").splitlines()
    return {ln.strip().lower() for ln in lines if ln.strip() and not ln.startswith("#")}


def repo_name(raw: str) -> str:
    name = raw.rstrip(".")  # a link at the end of a sentence
    return name.removesuffix(".git").lower()


def check(root: str, denylist: str | None, commit_range: str | None) -> list[str]:
    problems: list[str] = []
    allowed = allowed_repos(root)
    pattern = re.compile(denylist, re.IGNORECASE) if denylist else None
    for rel, text in tracked_text_files(root):
        for number, line in enumerate(text.splitlines(), 1):
            for match in LINK.finditer(line):
                name = repo_name(match.group(1))
                if name not in allowed:
                    problems.append(
                        f"{rel}:{number}: link to {ORG}/{name}, which is not in {ALLOWLIST}"
                    )
            if HOME_PATH.search(line):
                problems.append(f"{rel}:{number}: absolute home-directory path")
            if pattern and pattern.search(line):
                problems.append(f"{rel}:{number}: matches the private pattern list")
    if commit_range:
        log = git("log", "--format=%H%x1f%ae%x1f%ce%x1f%B%x1e", commit_range, cwd=root)
        for record in log.split("\x1e"):
            if not record.strip():
                continue
            sha, author, committer, body = record.strip().split("\x1f", 3)
            if pattern and pattern.search(record):
                problems.append(f"commit {sha[:12]}: matches the private pattern list")
            for role, email in (
                ("author", author),
                ("committer", committer),
                *(("sign-off", e) for e in SIGNOFF.findall(body)),
            ):
                if not NOREPLY.match(email):
                    problems.append(
                        f"commit {sha[:12]}: {role} address {email} is not a no-reply address"
                    )
    return problems


def main(argv: list[str]) -> int:
    require = "--require-denylist" in argv
    rest = [a for a in argv if not a.startswith("--")]
    denylist = os.environ.get("PRIVATE_DENYLIST", "").strip() or None
    if denylist is None:
        if require:
            print("PRIVATE_DENYLIST is not set; this check cannot pass without it.")
            return 2
        print("warning: PRIVATE_DENYLIST is not set; rule 3 (private pattern list) was skipped.")
    root = git("rev-parse", "--show-toplevel").strip()
    problems = check(root, denylist, rest[0] if rest else None)
    for problem in problems:
        print(problem)
    if problems:
        print(f"{len(problems)} problem(s). Nothing private may enter this repository.")
        return 1
    print("public-only check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
