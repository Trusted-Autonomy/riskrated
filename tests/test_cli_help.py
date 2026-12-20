"""`rr --help` and docs/commands.md must list every registered command group."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from riskrated import cli

COMMANDS_DOC = Path(__file__).resolve().parents[1] / "docs" / "commands.md"


def _groups() -> set[str]:
    parser = cli._parser()
    sub = next(a for a in parser._actions if getattr(a, "choices", None))
    return set(sub.choices) | set(cli._FAMILIES)


def test_every_routed_family_has_help() -> None:
    assert set(cli._FAMILIES) <= set(cli.ROUTED_GROUP_HELP)


def test_help_lists_every_group(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--help"]) == 0
    out = capsys.readouterr().out
    for group in _groups():
        assert re.search(rf"^\s+{re.escape(group)}\s", out, re.MULTILINE), group


def test_commands_doc_lists_every_group() -> None:
    text = COMMANDS_DOC.read_text(encoding="utf-8")
    for group in _groups():
        assert re.search(rf"^rr {re.escape(group)}\b", text, re.MULTILINE), group
