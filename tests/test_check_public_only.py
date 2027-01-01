"""scripts/check_public_only.py: the rules that keep private material out of the repository."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_public_only.py"
spec = importlib.util.spec_from_file_location("check_public_only", SCRIPT)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
sys.modules["check_public_only"] = mod
spec.loader.exec_module(mod)

ORG = mod.ORG
NOREPLY_EMAIL = "octocat@users.noreply.github.com"
HOME = "/" + "Users"  # built here so this file does not trip the rule it tests


def make_repo(tmp_path: Path, files: dict[str, str]) -> str:
    mod.git("init", "-q", "-b", "main", cwd=str(tmp_path))
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    mod.git("add", "-A", cwd=str(tmp_path))
    return str(tmp_path)


ALLOW = {".github/public-repos.txt": "# comment\nriskrated\ntyped-ask\n"}


def test_clean_tree_passes(tmp_path: Path) -> None:
    root = make_repo(tmp_path, {**ALLOW, "a.md": f"see https://github.com/{ORG}/riskrated.\n"})
    assert mod.check(root, None, None) == []


def test_link_to_an_unlisted_organisation_repository_fails(tmp_path: Path) -> None:
    root = make_repo(tmp_path, {**ALLOW, "a.md": f"x\nhttps://github.com/{ORG}/hidden-thing\n"})
    problems = mod.check(root, None, None)
    assert problems == [
        f"a.md:2: link to {ORG}/hidden-thing, which is not in .github/public-repos.txt"
    ]


def test_ssh_and_dot_git_forms_are_caught(tmp_path: Path) -> None:
    root = make_repo(tmp_path, {**ALLOW, "a.md": f"git@github.com:{ORG}/other.git\n"})
    assert len(mod.check(root, None, None)) == 1


def test_a_home_directory_path_fails_but_a_bare_directory_name_does_not(tmp_path: Path) -> None:
    root = make_repo(
        tmp_path,
        {**ALLOW, "a.md": f"cd {HOME}/someone/work\n", "b.py": f'assert "{HOME}/" not in text\n'},
    )
    problems = mod.check(root, None, None)
    assert problems == ["a.md:1: absolute home-directory path"]


def test_denylist_hit_names_the_place_and_never_the_text(tmp_path: Path) -> None:
    root = make_repo(tmp_path, {**ALLOW, "a.md": "fine\nthe codename zebrafish here\n"})
    problems = mod.check(root, "zebrafish", None)
    assert problems == ["a.md:2: matches the private pattern list"]
    assert "zebrafish" not in "".join(problems)


def test_denylist_covers_commit_messages(tmp_path: Path) -> None:
    root = make_repo(tmp_path, {**ALLOW, "a.md": "fine\n"})
    env = ["-c", "user.name=A", "-c", f"user.email={NOREPLY_EMAIL}", "-c", "commit.gpgsign=false"]
    mod.git(*env, "commit", "-q", "-m", "base", cwd=root)
    (Path(root) / "a.md").write_text("fine again\n", encoding="utf-8")
    mod.git("add", "-A", cwd=root)
    mod.git(*env, "commit", "-q", "-m", "mentions zebrafish", cwd=root)
    problems = mod.check(root, "zebrafish", "HEAD~1..HEAD")
    assert len(problems) == 1 and problems[0].startswith("commit ")
    assert "zebrafish" not in problems[0]


def _commit_with(root: str, email: str, message: str) -> None:
    env = ["-c", "user.name=A", "-c", f"user.email={email}", "-c", "commit.gpgsign=false"]
    (Path(root) / "a.md").write_text(message, encoding="utf-8")
    mod.git("add", "-A", cwd=root)
    mod.git(*env, "commit", "-q", "-m", message, cwd=root)


def test_a_personal_author_or_signoff_address_fails_and_a_noreply_one_passes(
    tmp_path: Path,
) -> None:
    root = make_repo(tmp_path, {**ALLOW, "a.md": "fine\n"})
    _commit_with(root, NOREPLY_EMAIL, "base")
    _commit_with(
        root,
        "12345+octocat@users.noreply.github.com",
        "ok\n\nSigned-off-by: A <12345+octocat@users.noreply.github.com>",
    )
    assert mod.check(root, None, "HEAD~1..HEAD") == []
    _commit_with(root, "someone@example.com", "personal\n\nSigned-off-by: A <someone@example.com>")
    problems = mod.check(root, None, "HEAD~1..HEAD")
    assert [p.split(": ", 1)[1].split(" address")[0] for p in problems] == [
        "author",
        "committer",
        "sign-off",
    ]
    assert all("someone@example.com" in p for p in problems)


def test_missing_list_fails_only_when_required(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root = make_repo(tmp_path, {**ALLOW, "a.md": "fine\n"})
    monkeypatch.chdir(root)
    monkeypatch.delenv("PRIVATE_DENYLIST", raising=False)
    assert mod.main(["--require-denylist"]) == 2
    assert mod.main([]) == 0
    assert "skipped" in capsys.readouterr().out


def test_this_repository_passes_its_own_rules() -> None:
    root = mod.git("rev-parse", "--show-toplevel", cwd=str(SCRIPT.parent)).strip()
    assert mod.check(root, None, None) == []
