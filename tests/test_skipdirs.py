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


# --- `[scan] exclude` with file globs (docs/folders.md, "Your own list") ----------------------


FILES = (
    "build.rs",
    "crates/a/build.rs",
    "crates/a/src/lib.rs",
    "crates/b/build.rs",
    "crates/b/src/lib.rs",
    "src/gen/schema.rs",
    "src/gen/model.py",
    "src/gen/deep/more.rs",
    "src/main.rs",
    "generated/x.py",
    "a/generated/y.py",
)


def _policy(root: Path, **kw: tuple[str, ...]) -> FolderPolicy:
    put(root, *FILES)
    return FolderPolicy(root, **kw)


def _names(policy: FolderPolicy) -> list[str]:
    return [p.relative_to(policy.root).as_posix() for p in policy.walk()]


def test_example_one_generated_file_by_its_path(tmp_path: Path) -> None:
    policy = _policy(tmp_path, exclude=("src/gen/schema.rs",))
    found = _names(policy)
    assert "src/gen/schema.rs" not in found
    assert {"src/gen/model.py", "src/gen/deep/more.rs", "src/main.rs"} <= set(found)
    assert policy.removed == {"src/gen/schema.rs": 1}


def test_example_two_a_build_script_in_every_crate(tmp_path: Path) -> None:
    policy = _policy(tmp_path, exclude=("**/build.rs",))
    found = _names(policy)
    assert not [f for f in found if f.endswith("build.rs")]  # root one too: `**/` is zero or more
    assert "crates/a/src/lib.rs" in found and "crates/b/src/lib.rs" in found
    assert policy.removed == {"**/build.rs": 3}
    only_crates = _names(_policy(tmp_path, exclude=("crates/*/build.rs",)))
    assert "build.rs" in only_crates  # `*` stays inside one segment; the root script is kept
    assert not [f for f in only_crates if f.startswith("crates/") and f.endswith("build.rs")]


def test_example_three_a_folder_name_means_what_it_always_did(tmp_path: Path) -> None:
    policy = _policy(tmp_path, exclude=("generated",))
    found = _names(policy)
    assert "generated/x.py" not in found and "a/generated/y.py" not in found
    assert "src/gen/schema.rs" in found
    assert policy.removed == {"generated": 2}  # files below the two folders, counted
    assert policy.skipped_line() == "skipped by [scan] exclude: generated (2 files)"


def test_a_name_without_a_slash_never_names_a_file(tmp_path: Path) -> None:
    policy = _policy(tmp_path, exclude=("build.rs", "*.rs"))
    assert _names(policy) == sorted(FILES)  # nothing removed: both entries only look at folders
    notes = policy.exclude_notes()
    assert len(notes) == 2
    assert notes[0].startswith("note: exclude build.rs matched no files")
    assert '"**/build.rs"' in notes[0]


def test_example_four_a_typo_matches_nothing_and_says_so(tmp_path: Path) -> None:
    policy = _policy(tmp_path, exclude=("src/gen/*.rs", "src/gne/*.rs"))
    _names(policy)
    assert policy.exclude_notes() == ["note: exclude src/gne/*.rs matched no files"]
    assert policy.skipped_line() == "skipped by [scan] exclude: src/gen/*.rs (1 file)"


def test_star_does_not_cross_a_slash_and_double_star_does(tmp_path: Path) -> None:
    assert "src/gen/deep/more.rs" in _names(_policy(tmp_path, exclude=("src/gen/*.rs",)))
    assert "src/gen/deep/more.rs" not in _names(_policy(tmp_path, exclude=("src/gen/**/*.rs",)))
    assert "src/gen/deep/more.rs" not in _names(_policy(tmp_path, exclude=("src/**/more.rs",)))


def test_a_file_pattern_also_removes_a_folder_it_names_with_everything_inside(
    tmp_path: Path,
) -> None:
    found = _names(_policy(tmp_path, exclude=("src/gen",)))
    assert not [f for f in found if f.startswith("src/gen/")]


def test_exclude_wins_over_include_for_files_and_folders(tmp_path: Path) -> None:
    put(tmp_path, *FILES)
    both = FolderPolicy(tmp_path, include=("src",), exclude=("src/gen/*.rs",))
    assert _names(both) == ["src/gen/deep/more.rs", "src/gen/model.py", "src/main.rs"]
    assert both.removed == {"src/gen/*.rs": 1}
    folder = FolderPolicy(tmp_path, include=("src/gen",), exclude=("src/gen/deep",))
    assert _names(folder) == ["src/gen/model.py", "src/gen/schema.rs"]
    # include limits what an exclude can remove: build.rs files outside `src` are not read anyway
    outside = FolderPolicy(tmp_path, include=("src",), exclude=("**/build.rs",))
    assert "build.rs" not in _names(outside) and outside.removed == {"**/build.rs": 0}
    assert outside.exclude_notes() == ["note: exclude **/build.rs matched no files"]


def test_keeps_agrees_with_walk_for_file_globs(tmp_path: Path) -> None:
    put(tmp_path, *FILES)
    for kw in (
        {"exclude": ("**/build.rs",)},
        {"exclude": ("src/gen/*.rs", "generated")},
        {"include": ("src", "crates"), "exclude": ("crates/*/build.rs", "src/gen/deep")},
    ):
        walked = {p.relative_to(tmp_path).as_posix() for p in FolderPolicy(tmp_path, **kw).walk()}
        policy = FolderPolicy(tmp_path, **kw)
        assert {f for f in FILES if policy.keeps(f)} == walked
        if "include" not in kw:  # both ways count the same files per entry
            counted = FolderPolicy(tmp_path, **kw)
            counted.walk()
            assert policy.removed == counted.removed


def test_the_count_ignores_files_the_default_table_already_skips(tmp_path: Path) -> None:
    put(tmp_path, "gen/a.py", "gen/node_modules/b.js", "gen/sub/c.py")
    policy = FolderPolicy(tmp_path, exclude=("gen",))
    assert policy.walk() == []
    assert policy.removed == {"gen": 2}


def test_file_globs_in_the_scan_table_parse_and_bad_ones_are_still_errors() -> None:
    got = parse_scan_settings({"scan": {"exclude": ["**/build.rs", "src/gen/*.rs"]}})
    assert got is not None and got.exclude == ("**/build.rs", "src/gen/*.rs")
    with pytest.raises(ConfigError, match="twice"):
        parse_scan_settings({"scan": {"exclude": ["**/build.rs", "**/build.rs"]}})
    with pytest.raises(ConfigError, match="relative"):
        parse_scan_settings({"scan": {"exclude": ["/abs/build.rs"]}})


def test_draft_and_plan_readers_apply_the_same_file_globs(tmp_path: Path) -> None:
    from riskrated.draft.languages import discover_files

    put(tmp_path, *FILES)
    settings = ScanSettings(exclude=("**/build.rs", "src/gne/*.rs"))
    found = discover_files(tmp_path, FolderPolicy.for_settings(tmp_path, settings))
    assert not [p for p in found.paths if p.endswith("build.rs")]
    assert "crates/a/src/lib.rs" in found.paths
    assert found.notes == ["note: exclude src/gne/*.rs matched no files"]
