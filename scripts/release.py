#!/usr/bin/env python3
"""Prepare, read, approve and check a release. Nothing here commits, tags or pushes.

    python scripts/release.py prepare X [--date YYYY-MM-DD]
        rename `## Unreleased` to `## X (date)`, bump versions, rebuild the PDF, run uv lock
    python scripts/release.py notes X
        print the published notes and the commits since the last tag
    python scripts/release.py approve X --by "NAME"
        record that NAME read exactly this text
    python scripts/release.py check X
        exit 1 unless the tree is ready to tag as vX

`--root PATH` (before the command) works on another checkout. Flow: RELEASING.md, "Each release".
"""
from __future__ import annotations

import argparse
import datetime
import importlib.util
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parent.parent

# Files that carry the version, relative to the root. The first three hold it as a `version`
# assignment; the rest quote it in text, pins and status lines.
VERSION_FILES = (
    "pyproject.toml",
    "packages/riskrated-owasp/pyproject.toml",
    "src/riskrated/__init__.py",
)
TEXT_FILES = (
    "README.md",
    "docs/ci/github-actions-drift-scan.md",
    "docs/ci/riskrated-drift.yml",
    "docs/ci/riskrated-scanners.yml",
    "docs/ci/rr-ci.md",
    "docs/start-here.md",
    "docs/usage-guide.md",
    "docs/what-is-riskrated.md",
)
_ASSIGN = re.compile(r'^(__version__|version)\s*=\s*"([^"]+)"', re.MULTILINE)
# Where the text files name the released version (pins, status lines, `rr --version` output). A
# version in backticks after `riskrated` is an example about an older install, not a pin.
_MENTION = re.compile(
    r'(?:riskrated==|(?<!`)riskrated |"riskrated": "|pre-release \(|alpha pre-release \()'
    r"(\d+\.\d+\.\d+(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?)"
)
_VERSION = re.compile(r"^\d+\.\d+\.\d+(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?$")


def _notes_module() -> ModuleType:
    path = Path(__file__).with_name("release_notes.py")
    spec = importlib.util.spec_from_file_location("release_notes", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rn = _notes_module()


def run_tool(cmd: list[str], cwd: Path) -> None:
    """Run a helper command (PDF build, `uv lock`); tests replace this."""
    subprocess.run(cmd, cwd=cwd, check=True)


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)


def _changelog(root: Path) -> str:
    return (root / "CHANGELOG.md").read_text(encoding="utf-8")


def current_version(root: Path) -> str:
    found = _ASSIGN.search((root / "src/riskrated/__init__.py").read_text(encoding="utf-8"))
    if not found:
        raise SystemExit("src/riskrated/__init__.py has no __version__")
    return found.group(2)


def _check_version(version: str) -> None:
    if not _VERSION.match(version):
        raise SystemExit(f"'{version}' is not a version like 0.1.0a7 or 0.2.0")


def prepare(root: Path, version: str, date: str) -> None:
    _check_version(version)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        raise SystemExit(f"--date '{date}' is not YYYY-MM-DD")
    status = _git(root, "status", "--porcelain")
    if status.returncode != 0:
        raise SystemExit(f"git status failed: {status.stderr.strip()}")
    if status.stdout.strip():
        raise SystemExit("the working tree is not clean; commit or stash first")
    text = _changelog(root)
    unreleased = rn.find(text, "Unreleased")
    lines = text.split("\n")
    if unreleased is None or not "\n".join(lines[unreleased[0] : unreleased[1]]).strip():
        raise SystemExit("CHANGELOG.md has no '## Unreleased' section with notes in it")
    if rn.find(text, version) is not None:
        raise SystemExit(f"CHANGELOG.md already has a '## {version}' section")
    old = current_version(root)
    if old == version:
        raise SystemExit(f"the version is already {version}")
    heading = next(i for i in range(unreleased[0] - 1, -1, -1) if lines[i].startswith("## "))
    lines[heading] = f"## {version} ({date})"
    (root / "CHANGELOG.md").write_text("\n".join(lines), encoding="utf-8")
    pattern = re.compile(rf"(?<![\w.]){re.escape(old)}(?!\w|\.\d)")
    for rel in (*VERSION_FILES, *TEXT_FILES):
        path = root / rel
        path.write_text(pattern.sub(version, path.read_text(encoding="utf-8")), encoding="utf-8")
    run_tool([sys.executable, "scripts/build_explainer_pdf.py"], root)
    run_tool(["uv", "lock"], root)
    print(f"prepared {version} ({date}), was {old}. Next: release.py notes {version}")


def notes(root: Path, version: str) -> str:
    """What `release_notes.py` publishes for `version`, then the commits since the previous tag."""
    out = rn.published(rn.section(_changelog(root), version))
    tag = _git(
        root, "describe", "--tags", "--abbrev=0", "--match", "v*",
        "--exclude", f"v{version}", "HEAD",
    )
    if tag.returncode == 0:
        base = tag.stdout.strip()
        log = _git(root, "log", "--oneline", f"{base}..HEAD")
        title = f"Commits since {base}:"
    else:
        log = _git(root, "log", "--oneline")
        title = "Commits (no earlier tag found):"
    body = log.stdout.rstrip() if log.returncode == 0 else f"(git log failed: {log.stderr.strip()})"
    return f"{out}\n\n--- {title} ---\n{body or '(none)'}"


def approve(root: Path, version: str, by: str) -> None:
    if not by.strip():
        raise SystemExit("--by needs a name")
    if "\n" in by:
        raise SystemExit("--by must be one line")
    text = _changelog(root)
    body = rn.section(text, version)  # exits if the section is missing or empty
    if not rn.strip_review(body).strip():
        raise SystemExit(f"CHANGELOG.md section '## {version}' is empty")
    span = rn.find(text, version)
    assert span is not None
    lines = text.split("\n")
    inner = rn.strip_review("\n".join(lines[span[0] : span[1]])).split("\n")
    while inner and not inner[-1].strip():
        inner.pop()
    digest = rn.text_hash("\n".join(inner))
    inner += ["", f"Human-reviewed-by: {by.strip()}", f"Reviewed-text-sha256: {digest}"]
    if span[1] < len(text.splitlines()):
        inner.append("")
    new = lines[: span[0]] + inner + lines[span[1] :]
    (root / "CHANGELOG.md").write_text("\n".join(new), encoding="utf-8")
    print(f"approved {version} by {by.strip()} (sha256 {digest})")


def check(root: Path, version: str) -> list[str]:
    problems: list[str] = []
    text = _changelog(root)
    if rn.find(text, "Unreleased") is not None:
        problems.append("CHANGELOG.md still has a '## Unreleased' heading")
    try:
        body = rn.section(text, version)
    except SystemExit as exc:
        problems.append(str(exc))
    else:
        problem = rn.review_problem(body)
        if problem:
            problems.append(f"CHANGELOG.md: {problem}")
    for rel in VERSION_FILES:
        found = _ASSIGN.search((root / rel).read_text(encoding="utf-8"))
        if not found or found.group(2) != version:
            got = found.group(2) if found else "missing"
            problems.append(f"{rel}: version is {got}, not {version}")
    for rel in TEXT_FILES:
        mentions = {m.group(1) for m in _MENTION.finditer((root / rel).read_text(encoding="utf-8"))}
        if version not in mentions:
            problems.append(f"{rel}: does not name {version}")
        for other in sorted(mentions - {version}):
            problems.append(f"{rel}: still names {other}")
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--root", type=Path, default=ROOT)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("version")
    p.add_argument("--date", default=None)
    sub.add_parser("notes").add_argument("version")
    a = sub.add_parser("approve")
    a.add_argument("version")
    a.add_argument("--by", required=True)
    sub.add_parser("check").add_argument("version")
    args = parser.parse_args(argv)
    root: Path = args.root
    if args.command == "prepare":
        prepare(root, args.version, args.date or datetime.date.today().isoformat())
    elif args.command == "notes":
        print(notes(root, args.version))
    elif args.command == "approve":
        approve(root, args.version, args.by)
    else:
        problems = check(root, args.version)
        for line in problems:
            print(line, file=sys.stderr)
        if problems:
            return 1
        print(f"{args.version}: ready to tag")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
