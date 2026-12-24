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


def test_scans_help_names_sarif_and_propose(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--help"]) == 0
    assert "SARIF" in capsys.readouterr().out
    assert cli.main(["scans", "record", "--help"]) == 0
    record_help = capsys.readouterr().out
    assert "sarif" in record_help and "SARIF 2.1.0" in record_help
    assert cli.main(["scans", "propose", "--help"]) == 0
    propose_help = capsys.readouterr().out
    for flag in ("--name", "--min-severity", "--out", "--as-of"):
        assert flag in propose_help
    assert "rr draft apply --dry-run" in " ".join(propose_help.split())


def test_commands_doc_lists_scans_propose() -> None:
    text = COMMANDS_DOC.read_text(encoding="utf-8")
    assert re.search(r"^rr scans propose\b", text, re.MULTILINE)
