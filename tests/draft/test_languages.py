"""Language discovery: what counts as source, which files are listed, how tests are told apart."""

from __future__ import annotations

import shutil
import subprocess
from importlib.util import find_spec
from pathlib import Path

import pytest

from riskrated.draft.languages import (
    detect,
    discover_files,
    is_test_path,
    language_of,
    list_project_files,
)
from riskrated.draft.model import SUPPORT_DECISIONS, SUPPORT_OUTLINE


def _put(root: Path, rel: str, content: str | bytes = "x = 1\n") -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")


def _mixed(root: Path) -> None:
    _put(root, "app/main.py", "a = 1\nb = 2\n")
    _put(root, "app/util.py", "c = 3\n")
    _put(root, "web/src/index.ts", "export const a = 1;\n")
    _put(root, "web/src/view.tsx", "export const V = () => null;\n")
    _put(root, "web/src/old.js", "var a;\n")
    _put(root, "web/package.json", "{}\n")
    _put(root, "native/a.cpp", "int main() { return 0; }\n")
    _put(root, "native/a.h", "int f();\n")
    _put(root, "core/lib.rs", "fn main() {}\n")
    _put(root, "core/Cargo.toml", "[package]\n")
    _put(root, "blob/data.py", b"x = 1\n\0\0binary")
    _put(root, "legacy/latin.py", b"x = '\xe9'\n")
    _put(root, "node_modules/pkg/index.js", "module.exports = 1;\n")
    _put(root, "conf/settings.yaml", "a: 1\n")
    _put(root, "conf/data.json", "{}\n")
    _put(root, "README.md", "# hi\n")
    _put(root, "logo.png", b"\x89PNG\r\n\x1a\n\0\0")


def test_extension_mapping() -> None:
    assert language_of("a/b.ts") == "typescript"
    assert language_of("a/b.tsx") == "typescript"
    assert language_of("a/b.mts") == "typescript"
    assert language_of("a/b.cts") == "typescript"
    assert language_of("a/b.jsx") == "javascript"
    assert language_of("a/b.mjs") == "javascript"
    assert language_of("a/b.cjs") == "javascript"
    assert language_of("a/b.py") == "python"
    for ignored in ("a.yaml", "a.json", "a.md", "a.toml", "a.lock", "a.txt", "a.png", "Makefile"):
        assert language_of(ignored) is None


def test_header_is_c_unless_the_project_is_cpp() -> None:
    assert language_of("inc/a.h") == "c"
    assert language_of("inc/a.h", cpp_headers=True) == "cpp"
    assert language_of("a.c", cpp_headers=True) == "c"  # only headers are ambiguous


def test_discovery_on_a_mixed_project(tmp_path: Path) -> None:
    _mixed(tmp_path)
    found = discover_files(tmp_path)
    assert found.paths == sorted(found.paths)
    assert "node_modules/pkg/index.js" not in found.paths
    assert "blob/data.py" not in found.paths  # NUL byte: binary
    assert "logo.png" not in found.paths
    assert "legacy/latin.py" not in found.paths
    assert any("legacy/latin.py" in n and "UTF-8" in n for n in found.notes)
    assert "conf/settings.yaml" in found.paths  # listed, but not source

    langs = {f.name: f for f in detect(tmp_path, found.paths)}
    assert set(langs) == {"python", "typescript", "javascript", "cpp", "rust"}
    assert "c" not in langs  # the header followed the .cpp next to it
    assert langs["python"].files == 2 and langs["python"].lines == 3
    assert langs["typescript"].files == 2
    assert langs["cpp"].files == 2  # a.cpp and a.h
    # Support follows the decision engine: Python always; Rust, TypeScript and C++ only when their
    # optional tree-sitter grammar is installed, otherwise the model reads text (outline).
    assert langs["python"].support == SUPPORT_DECISIONS
    for name, grammar in (
        ("typescript", "tree_sitter_typescript"),
        ("rust", "tree_sitter_rust"),
        ("cpp", "tree_sitter_cpp"),
    ):
        installed = find_spec("tree_sitter") is not None and find_spec(grammar) is not None
        assert langs[name].support == (SUPPORT_DECISIONS if installed else SUPPORT_OUTLINE)
        assert ("compound decisions" in langs[name].notes) == installed
    assert langs["javascript"].support == SUPPORT_OUTLINE
    assert "MC/DC" in langs["javascript"].notes
    if find_spec("tree_sitter") is not None and find_spec("tree_sitter_cpp") is not None:
        assert "MC/DC" in langs["cpp"].notes
    assert "web/package.json" in langs["typescript"].notes
    assert "core/Cargo.toml" in langs["rust"].notes
    assert "#[cfg(test)]" in langs["rust"].notes


def test_detect_orders_by_lines_then_name(tmp_path: Path) -> None:
    _put(tmp_path, "a.py", "1\n2\n3\n")
    _put(tmp_path, "b.go", "1\n")
    _put(tmp_path, "c.rb", "1\n")
    result = detect(tmp_path, list_project_files(tmp_path))
    assert [f.name for f in result] == ["python", "go", "ruby"]


def test_headers_alone_are_c(tmp_path: Path) -> None:
    _put(tmp_path, "src/a.c", "int a;\n")
    _put(tmp_path, "src/a.h", "int a;\n")
    (fact,) = detect(tmp_path, list_project_files(tmp_path))
    assert (fact.name, fact.files) == ("c", 2)


def test_manifests_only_at_root_or_one_level_down(tmp_path: Path) -> None:
    _put(tmp_path, "pyproject.toml", "")
    _put(tmp_path, "a/b/c/setup.py", "")
    _put(tmp_path, "svc/go.mod", "module x\n")
    _put(tmp_path, "main.py", "x = 1\n")
    _put(tmp_path, "svc/main.go", "package main\n")
    langs = {f.name: f for f in detect(tmp_path, list_project_files(tmp_path))}
    assert "pyproject.toml" in langs["python"].notes
    assert "setup.py" not in langs["python"].notes
    assert "svc/go.mod" in langs["go"].notes


def test_large_files_and_symlinks_are_skipped(tmp_path: Path) -> None:
    _put(tmp_path, "big.py", "x = 1\n" * 200_000)
    _put(tmp_path, "ok.py")
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    (outside / "secret.py").write_text("secret = 1\n")
    (tmp_path / "link.py").symlink_to(outside / "secret.py")
    (tmp_path / "linkdir").symlink_to(outside, target_is_directory=True)
    assert list_project_files(tmp_path) == ["ok.py"]


@pytest.mark.parametrize(
    ("path", "language", "expected"),
    [
        ("tests/helpers.py", "python", True),
        ("pkg/test/util.py", "python", True),
        ("pkg/test_a.py", "python", True),
        ("pkg/a_test.py", "python", True),
        ("pkg/conftest.py", "python", True),
        ("pkg/latest.py", "python", False),
        ("pkg/contest.py", "python", False),
        ("web/a.test.ts", "typescript", True),
        ("web/a.spec.tsx", "typescript", True),
        ("web/__tests__/a.ts", "typescript", True),
        ("web/a.ts", "typescript", False),
        ("web/testing.js", "javascript", False),
        ("n/a_test.cpp", "cpp", True),
        ("n/ParserTest.cpp", "cpp", True),
        ("n/test_a.c", "c", True),
        ("n/tests/x.h", "c", True),
        ("n/parser.cpp", "cpp", False),
        ("core/tests/it.rs", "rust", True),
        ("core/src/lib.rs", "rust", False),
        ("pkg/a_test.go", "go", True),
        ("pkg/a.go", "go", False),
        ("app/src/test/java/A.java", "java", True),
        ("app/src/main/java/ATest.java", "java", True),
        ("app/src/main/java/A.java", "java", False),
        ("app/src/test/kotlin/A.kt", "kotlin", True),
    ],
)
def test_is_test_path(path: str, language: str, expected: bool) -> None:
    assert is_test_path(path, language) is expected


def _git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.email=a@b.c", "-c", "user.name=t", *args],
        cwd=root, check=True, capture_output=True,
    )


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_gitignore_is_respected_and_untracked_files_are_listed(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-q")
    _put(tmp_path, ".gitignore", "generated/\n*.secret.py\n")
    _put(tmp_path, "tracked.py")
    _put(tmp_path, "generated/out.py")
    _put(tmp_path, "keys.secret.py")
    _git(tmp_path, "add", ".gitignore", "tracked.py")
    _put(tmp_path, "untracked.py")  # not added, not ignored
    files = list_project_files(tmp_path)
    assert "tracked.py" in files and "untracked.py" in files
    assert "generated/out.py" not in files and "keys.secret.py" not in files


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_git_listing_from_a_subdirectory_is_relative_to_it(tmp_path: Path) -> None:
    _git(tmp_path, "init", "-q")
    _put(tmp_path, "top.py")
    _put(tmp_path, "sub/inner.py")
    assert list_project_files(tmp_path / "sub") == ["inner.py"]
