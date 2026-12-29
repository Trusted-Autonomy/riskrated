"""scripts/release.py and the review hash in scripts/release_notes.py, on invented fixture trees."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path
from types import ModuleType

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rel = _load("release")
rn = rel.rn

OLD, NEW = "0.1.0a6", "0.1.0a7"
CALLS: list[list[str]] = []
CHANGELOG = """# Changelog

## Unreleased

- added a thing
- fixed another

## 0.1.0a6 (2026-12-24)

- older notes
"""


def _git(root: Path, *args: str) -> str:
    out = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        cwd=root, capture_output=True, text=True, check=True,
    )
    return out.stdout


def _tree(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    files = {
        "CHANGELOG.md": CHANGELOG,
        "pyproject.toml": f'[project]\nname = "x"\nversion = "{OLD}"\n',
        "packages/riskrated-owasp/pyproject.toml": f'[project]\nversion = "{OLD}"\n',
        "src/riskrated/__init__.py": f'__version__ = "{OLD}"\n',
    }
    for name in rel.TEXT_FILES:
        files[name] = (
            f'Status: pre-release ({OLD}). pip install "riskrated=={OLD}"; pin semgrep==1.190.0\n'
        )
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    _git(root, "tag", f"v{OLD}")
    return root


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    CALLS.clear()
    monkeypatch.setattr(rel, "run_tool", lambda cmd, cwd: CALLS.append(cmd))
    return _tree(tmp_path)


def _prepare(root: Path) -> None:
    rel.prepare(root, NEW, "2026-12-30")


def test_prepare_renames_unreleased_and_bumps_every_file(root: Path) -> None:
    _prepare(root)
    changelog = (root / "CHANGELOG.md").read_text("utf-8")
    assert "## Unreleased" not in changelog
    assert f"## {NEW} (2026-12-30)\n\n- added a thing" in changelog
    assert "## 0.1.0a6 (2026-12-24)" in changelog  # history is not rewritten
    for name in (*rel.VERSION_FILES, *rel.TEXT_FILES):
        text = (root / name).read_text("utf-8")
        assert NEW in text and OLD not in text, name
    assert "semgrep==1.190.0" in (root / "README.md").read_text("utf-8")
    assert [c[-1] for c in CALLS] == ["scripts/build_explainer_pdf.py", "lock"]
    assert rel.check(root, NEW) == []


def test_prepare_refuses_dirty_tree_and_missing_or_empty_unreleased(root: Path) -> None:
    (root / "README.md").write_text("changed", encoding="utf-8")
    with pytest.raises(SystemExit, match="not clean"):
        _prepare(root)
    _git(root, "checkout", "README.md")
    (root / "CHANGELOG.md").write_text("## Unreleased\n\n## 0.1.0a6\n- x\n", encoding="utf-8")
    _git(root, "commit", "-qam", "empty")
    with pytest.raises(SystemExit, match="Unreleased"):
        _prepare(root)
    (root / "CHANGELOG.md").write_text("## 0.1.0a6\n- x\n", encoding="utf-8")
    _git(root, "commit", "-qam", "none")
    with pytest.raises(SystemExit, match="Unreleased"):
        _prepare(root)


def test_notes_print_exactly_the_published_text_and_the_commits_since_the_tag(root: Path) -> None:
    _prepare(root)
    (root / "x.txt").write_text("x", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "a change after the tag")
    out = rel.notes(root, NEW)
    expected = rn.published(rn.section((root / "CHANGELOG.md").read_text("utf-8"), NEW))
    assert out.startswith(expected + "\n\n")
    tail = out[len(expected):]
    assert f"Commits since v{OLD}" in tail and "a change after the tag" in tail
    assert "base" not in tail


def test_approve_appends_both_lines_and_the_ai_notice_goes(root: Path) -> None:
    _prepare(root)
    rel.approve(root, NEW, "A. Reviewer")
    text = (root / "CHANGELOG.md").read_text("utf-8")
    assert "Human-reviewed-by: A. Reviewer\nReviewed-text-sha256: " in text
    assert "\n\n## 0.1.0a6" in text
    body = rn.section(text, NEW)
    assert rn.published(body) == body and rel.check(root, NEW) == []
    rel.approve(root, NEW, "B. Again")  # approving again replaces, never stacks
    assert (root / "CHANGELOG.md").read_text("utf-8").count("Human-reviewed-by:") == 1


def test_one_character_edit_after_approval_fails_check_and_notes(root: Path) -> None:
    _prepare(root)
    rel.approve(root, NEW, "A. Reviewer")
    path = root / "CHANGELOG.md"
    edited = path.read_text("utf-8").replace("added a thing", "added a thinG")
    path.write_text(edited, encoding="utf-8")
    assert any("changed after it was reviewed" in p for p in rel.check(root, NEW))
    with pytest.raises(SystemExit, match="changed after it was reviewed"):
        rn.published(rn.section(path.read_text("utf-8"), NEW))
    with pytest.raises(SystemExit, match="changed after"):
        rel.notes(root, NEW)


def test_trailing_whitespace_does_not_invalidate_a_review(root: Path) -> None:
    _prepare(root)
    rel.approve(root, NEW, "A. Reviewer")
    path = root / "CHANGELOG.md"
    edited = path.read_text("utf-8").replace("- fixed another", "- fixed another   ")
    path.write_text(edited, encoding="utf-8")
    assert rel.check(root, NEW) == []


def test_unreviewed_keeps_the_notice_and_a_hashless_review_line_fails_closed(root: Path) -> None:
    _prepare(root)
    assert rel.check(root, NEW) == []  # no review line is allowed
    assert rel.notes(root, NEW).startswith(rn.AI_NOTICE)
    path = root / "CHANGELOG.md"
    typed = "- fixed another\n\nHuman-reviewed-by: Typed By Hand\n"
    path.write_text(path.read_text("utf-8").replace("- fixed another\n", typed), encoding="utf-8")
    assert any("no valid 'Reviewed-text-sha256:'" in p for p in rel.check(root, NEW))
    with pytest.raises(SystemExit, match="no valid 'Reviewed-text-sha256:'"):
        rn.published(rn.section(path.read_text("utf-8"), NEW))


def test_check_names_leftover_unreleased_and_stale_files(root: Path) -> None:
    _prepare(root)
    (root / "README.md").write_text(f'pre-release ({OLD})\n', encoding="utf-8")
    path = root / "CHANGELOG.md"
    path.write_text(path.read_text("utf-8") + "\n## Unreleased\n\n- more\n", encoding="utf-8")
    problems = "\n".join(rel.check(root, NEW))
    assert "Unreleased" in problems and f"README.md: still names {OLD}" in problems
    assert f"README.md: does not name {NEW}" in problems


def test_approve_refuses_an_empty_section(root: Path) -> None:
    (root / "CHANGELOG.md").write_text("## 0.1.0a7\n\n## 0.1.0a6\n- x\n", encoding="utf-8")
    with pytest.raises(SystemExit, match="empty"):
        rel.approve(root, NEW, "A")
    only_review = "## 0.1.0a7\n\nHuman-reviewed-by: A\n\n## 0.1.0a6\n- x\n"
    (root / "CHANGELOG.md").write_text(only_review, encoding="utf-8")
    with pytest.raises(SystemExit, match="empty"):
        rel.approve(root, NEW, "A")
