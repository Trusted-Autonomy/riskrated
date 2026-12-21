"""`pathglob` matches in time bounded by pattern x path length, however many `**` are stacked."""

from __future__ import annotations

import time

import pytest

from riskrated import pathglob


def timed(path: str, pattern: str) -> tuple[bool, float]:
    start = time.perf_counter()
    got = pathglob.matches(path, pattern)
    return got, time.perf_counter() - start


def test_stacked_double_stars_in_one_segment_do_not_backtrack() -> None:
    got, seconds = timed("a/" + "x" * 50, "a/" + "**x" * 9 + "**y")
    assert got is False and seconds < 0.5


def test_stacked_double_star_segments_do_not_backtrack() -> None:
    got, seconds = timed("/".join(["d"] * 28) + "/q", "**/" * 10 + "zz")
    assert got is False and seconds < 0.5


def test_hostile_patterns_still_match_when_they_should() -> None:
    deep = "/".join(["d"] * 28)
    assert pathglob.matches(deep + "/zz", "**/" * 10 + "zz")
    assert pathglob.matches("a/" + "x" * 50 + "y", "a/" + "**x" * 9 + "**y")
    assert pathglob.matches("zz", "**/" * 10 + "zz")


@pytest.mark.parametrize(
    "path, pattern, expected",
    [
        ("src/a/b.py", "src/**/*.py", True),
        ("src/b.py", "src/**/*.py", True),
        ("src/a/b.rs", "src/**/*.py", False),
        ("a/b/c", "a/**/**/c", True),
        ("a/c", "**/**/**/c", True),
        ("a/b/c", "a/**/**", True),
        ("a/b", "a/**/**/b/**/", False),
        ("a//b", "a/**/b", False),  # a segment skipped by `**/` is never empty
        ("a/b/c", "a/*", False),
        ("a/b", "a/?", True),
        ("a/b", "a/[!x]", True),
        ("a/x", "a/[!x]", False),
    ],
)
def test_collapsing_stacked_stars_keeps_the_meaning(
    path: str, pattern: str, expected: bool
) -> None:
    assert pathglob.matches(path, pattern) is expected


@pytest.mark.parametrize("pattern", ["src/[z-a].py", "[^]\\ [^a]"])
def test_a_malformed_pattern_is_a_config_error_in_both_entry_points(pattern: str) -> None:
    from riskrated.errors import ConfigError

    reason = pathglob.validate(pattern)
    assert reason  # configuration validation rejects it ...
    with pytest.raises(ConfigError, match="invalid glob pattern") as caught:
        pathglob.matches("src/a.py", pattern)  # ... and a direct call says the same, not re.error
    assert reason in str(caught.value)
    with pytest.raises(ConfigError):
        pathglob.matches_any("src/a.py", (pattern,))


def test_a_pattern_that_compiles_has_no_validation_problem() -> None:
    assert pathglob.validate("src/[a-z]*.py") is None
