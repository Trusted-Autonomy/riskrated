"""The shared folder policy: the skip table, markers, `[scan] include` / `exclude`, strictness."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from riskrated import skipdirs
from riskrated.errors import ConfigError
from riskrated.llm.egress import DEFAULT_DENY, path_allowed
from riskrated.scan_settings import ScanSettings, parse_scan_settings
from riskrated.skipdirs import FolderPolicy


def put(root: Path, *rels: str) -> None:
    for rel in rels:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x = 1\n", encoding="utf-8")


def read(root: Path, **kw: tuple[str, ...]) -> list[str]:
    return [p.relative_to(root).as_posix() for p in FolderPolicy(root, **kw).walk()]


@pytest.mark.parametrize("name", sorted(skipdirs.ALWAYS))
def test_always_names_are_skipped_without_any_marker(tmp_path: Path, name: str) -> None:
    put(tmp_path, f"{name}/a.py", f"pkg/{name}/b.py", "keep.py")
    assert read(tmp_path) == ["keep.py"]


@pytest.mark.parametrize(
    ("name", "marker"),
    [(n, m) for n, markers in sorted(skipdirs.BESIDE.items()) for m in markers if "*" not in m]
    + [("obj", "App.csproj"), ("bin", "App.sln"), ("out", "x.fsproj")],
)
def test_conditional_name_is_skipped_only_with_its_marker_beside_it(
    tmp_path: Path, name: str, marker: str
) -> None:
    put(tmp_path, "with/keep.py", f"with/{name}/gen.py", f"with/{marker}")
    put(tmp_path, f"without/{name}/real.py")
    found = read(tmp_path)
    assert f"with/{name}/gen.py" not in found
    assert f"without/{name}/real.py" in found  # no marker: it is source


def test_marker_must_be_beside_not_elsewhere(tmp_path: Path) -> None:
    put(tmp_path, "Cargo.toml", "sub/target/x.py", "target/y.py")
    assert read(tmp_path) == ["Cargo.toml", "sub/target/x.py"]


def test_venv_needs_pyvenv_cfg_inside(tmp_path: Path) -> None:
    put(tmp_path, "venv/lib/a.py", "env/b.py", "real/venv/c.py", "real/venv/pyvenv.cfg")
    found = read(tmp_path)
    assert "venv/lib/a.py" in found and "env/b.py" in found
    assert not any(f.startswith("real/venv/") and f.endswith(".py") for f in found)


def test_rust_target_and_riskrated_are_skipped_plain_target_is_read(tmp_path: Path) -> None:
    put(tmp_path, "rs/Cargo.toml", "rs/target/debug/a.rs", ".riskrated/run.json")
    put(tmp_path, "plain/target/m.py")
    assert read(tmp_path) == ["plain/target/m.py", "rs/Cargo.toml"]
    policy = FolderPolicy(tmp_path)
    policy.walk()
    line = policy.skipped_line()
    assert line is not None
    assert "target (Cargo.toml beside it)" in line and ".riskrated" in line


def test_no_skipped_line_when_nothing_was_skipped(tmp_path: Path) -> None:
    put(tmp_path, "a.py")
    policy = FolderPolicy(tmp_path)
    policy.walk()
    assert policy.skipped_line() is None


def test_include_limits_reading_with_globs_and_keeps_the_table_inside(tmp_path: Path) -> None:
    put(tmp_path, "src/a.py", "src/node_modules/n.py", "src/build/b.py", "src/build.gradle")
    put(tmp_path, "crates/one/src/c.py", "crates/one/tests/t.py", "crates/two/src/d.py")
    put(tmp_path, "other/e.py", "top.py")
    found = read(tmp_path, include=("src", "crates/*/src"))
    assert found == ["crates/one/src/c.py", "crates/two/src/d.py", "src/a.py", "src/build.gradle"]


def test_a_skipped_name_is_read_when_the_include_names_it(tmp_path: Path) -> None:
    put(tmp_path, "Cargo.toml", "target/gen/a.rs", "vendor/go.mod", "vendor/x/b.go")
    assert read(tmp_path, include=("target/gen",)) == ["target/gen/a.rs"]
    assert read(tmp_path, include=("vendor/x",)) == ["vendor/x/b.go"]
    assert read(tmp_path, include=("*/gen",)) == ["target/gen/a.rs"]
    # inside a named folder the table still applies
    put(tmp_path, "src/node_modules/z.py")
    assert read(tmp_path, include=("src",)) == []


def test_exclude_adds_names_and_anchored_globs_and_beats_include(tmp_path: Path) -> None:
    put(tmp_path, "a/generated/x.py", "generated/y.py", "docs/api/z.py", "docs/guide/w.py")
    assert read(tmp_path, exclude=("generated",)) == ["docs/api/z.py", "docs/guide/w.py"]
    assert read(tmp_path, exclude=("docs/api",)) == [
        "a/generated/x.py", "docs/guide/w.py", "generated/y.py"
    ]
    assert read(tmp_path, exclude=("docs/*",)) == ["a/generated/x.py", "generated/y.py"]
    assert read(tmp_path, include=("docs",), exclude=("docs/api",)) == ["docs/guide/w.py"]
    policy = FolderPolicy(tmp_path, exclude=("generated",))
    policy.walk()
    assert "skipped by [scan] exclude: " in (policy.skipped_line() or "")


def test_keeps_agrees_with_walk_for_listed_paths(tmp_path: Path) -> None:
    put(tmp_path, "Cargo.toml", "target/a.rs", "src/b.rs", "src/node_modules/c.js", "x/gen/d.py")
    for kw in ({}, {"include": ("src", "x")}, {"exclude": ("gen",)}):
        policy = FolderPolicy(tmp_path, **kw)
        walked = {p.relative_to(tmp_path).as_posix() for p in policy.walk()}
        every = [p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file()]
        assert {f for f in every if FolderPolicy(tmp_path, **kw).keeps(f)} == walked


# --- settings ------------------------------------------------------------------------------------


def test_scan_include_and_exclude_parse() -> None:
    got = parse_scan_settings({"scan": {"include": ["src", "crates/*/src/"], "exclude": ["gen"]}})
    assert got == ScanSettings(languages=None, include=("src", "crates/*/src"), exclude=("gen",))


@pytest.mark.parametrize(
    ("table", "needle"),
    [
        ({"include": []}, "non-empty list"),
        ({"include": "src"}, "non-empty list"),
        ({"include": [1]}, "non-empty list"),
        ({"exclude": ["/abs"]}, "relative"),
        ({"exclude": ["C:/x"]}, "relative"),
        ({"include": ["../up"]}, "inside the project"),
        ({"exclude": ["a/../b"]}, "inside the project"),
        ({"exclude": ["."]}, "whole root"),
        ({"exclude": ["a", "a"]}, "twice"),
        ({"include": ["src"], "inclde": ["x"]}, "unknown key"),
    ],
)
def test_scan_folder_keys_are_strict(table: dict[str, object], needle: str) -> None:
    with pytest.raises(ConfigError, match=needle):
        parse_scan_settings({"scan": table})


# --- draft is stricter, from the same table ----------------------------------------------------


def test_draft_deny_list_is_built_from_the_table() -> None:
    folders = {g[3:-3] for g in DEFAULT_DENY if g.startswith("**/") and g.endswith("/**")}
    assert folders == set(skipdirs.draft_names())
    assert {"target", "vendor", "third_party", "build", "dist", "out", "bin", "obj", "Library",
            ".next", "__pycache__", ".git", ".riskrated", "node_modules", ".venv"} <= folders


@pytest.mark.parametrize("name", sorted(skipdirs.draft_names()))
def test_draft_never_sends_a_listed_folder_even_with_no_marker(name: str) -> None:
    ok, why = path_allowed(f"pkg/{name}/x.py", ("**",))
    assert not ok and "built-in" in why


def test_plan_file_listing_uses_the_policy(tmp_path: Path) -> None:
    from riskrated.plan.collectors import _repo_files

    put(tmp_path, "Cargo.toml", "target/a.rs", "src/b.rs", "docs/c.md", ".riskrated/r.json")
    settings = ScanSettings(exclude=("docs",))
    facts = SimpleNamespace(root=tmp_path, config=SimpleNamespace(scan=settings), repo_files=None)
    assert _repo_files(facts) == ["Cargo.toml", "src/b.rs"]  # type: ignore[arg-type]
