"""Every fenced `rr ...` command in the scanner recipes and the three-way guide uses a command
and flags that exist, so the docs do not drift from the CLI."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest

from riskrated import cli

DOCS = Path(__file__).resolve().parents[1] / "docs"
GUIDES = [DOCS / "ci" / "scanners.md", DOCS / "how-to-baseline-three-ways.md"]
FENCE = re.compile(r"^```(?:bash|sh|console)?\n(.*?)^```", re.MULTILINE | re.DOTALL)
FLAG = re.compile(r"^(--[A-Za-z][\w-]*)(?:=.*)?$")


def _commands(path: Path) -> list[list[str]]:
    out: list[list[str]] = []
    for block in FENCE.findall(path.read_text(encoding="utf-8")):
        text = block.replace("\\\n", " ")
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("rr "):
                out.append(shlex.split(line))
    return out


def _help(words: list[str], capsys: pytest.CaptureFixture[str]) -> str:
    try:
        cli.main([*words, "--help"])
    except SystemExit:
        pass
    captured = capsys.readouterr()
    return captured.out + captured.err


def _resolve(tokens: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[list[str], str]:
    """The longest leading run of words (at most three) whose --help is that command's."""
    words: list[str] = []
    for tok in tokens[1:4]:
        if tok.startswith("-"):
            break
        words.append(tok)
    for n in range(len(words), 0, -1):
        text = _help(words[:n], capsys)
        if re.search(rf"\brr {' '.join(words[:n])}\b", text):
            return words[:n], text
    return [], ""


def _all() -> list[tuple[Path, list[str]]]:
    return [(p, c) for p in GUIDES for c in _commands(p)]


def test_the_guides_contain_rr_commands() -> None:
    for path in GUIDES:
        assert len(_commands(path)) >= 5, path.name


@pytest.mark.parametrize(
    "path, tokens", _all(), ids=lambda v: v.name if isinstance(v, Path) else " ".join(v[:4])
)
def test_documented_command_and_flags_exist(
    path: Path, tokens: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    words, text = _resolve(tokens, capsys)
    assert words, f"{path.name}: `{' '.join(tokens)}` is not a riskrated command"
    for tok in tokens:
        match = FLAG.match(tok)
        if match:
            assert re.search(rf"(?<![\w-]){re.escape(match.group(1))}(?![\w-])", text), (
                f"{path.name}: `rr {' '.join(words)}` has no flag {match.group(1)}")


def test_the_checker_rejects_a_flag_that_does_not_exist(
    capsys: pytest.CaptureFixture[str]
) -> None:
    words, text = _resolve(shlex.split("rr scans record --name x"), capsys)
    assert words == ["scans", "record"]
    assert "--no-such-flag" not in text
    assert "--tool-version" in text
