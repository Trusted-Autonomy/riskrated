"""The optional `finding:` key of a register row: strict on the new key, tolerant of the rest."""

from __future__ import annotations

from pathlib import Path

import pytest

from riskrated.errors import RegisterError
from riskrated.register import load_register

ROW = "- id: SEC-01\n  score: 16\n"


def _load(tmp_path: Path, text: str):  # type: ignore[no-untyped-def]
    path = tmp_path / "register.yaml"
    path.write_text(text)
    return load_register(path, "legacy-v0")


def test_row_without_the_key_has_no_findings(tmp_path: Path) -> None:
    (row,) = _load(tmp_path, ROW).rows
    assert row.findings == ()


def test_single_mapping_defaults_to_open(tmp_path: Path) -> None:
    (row,) = _load(tmp_path, ROW + "  finding:\n    id: F-01\n").rows
    (ref,) = row.findings
    assert (ref.id, ref.state, ref.source_report) == ("F-01", "open", None)


def test_full_block_and_line_numbers(tmp_path: Path) -> None:
    text = (
        ROW
        + "  finding:\n    finding_id: F-02\n    source_report: vv/r.md\n"
        + "    state: fixed-unverified\n    fixed_in: abc123\n    note: patched\n"
    )
    (ref,) = _load(tmp_path, text).rows[0].findings
    assert (ref.id, ref.source_report, ref.state) == ("F-02", "vv/r.md", "fixed-unverified")
    assert (ref.fixed_in, ref.note) == ("abc123", "patched")
    assert (ref.line, ref.state_line) == (4, 6)


def test_list_of_findings_on_one_row(tmp_path: Path) -> None:
    text = ROW + "  finding:\n    - id: F-01\n    - id: F-02\n      state: accepted-risk\n"
    refs = _load(tmp_path, text).rows[0].findings
    assert [(r.id, r.state) for r in refs] == [("F-01", "open"), ("F-02", "accepted-risk")]


@pytest.mark.parametrize(
    ("block", "needle"),
    [
        ("  finding:\n    state: open\n", "needs `id`"),
        ("  finding:\n    id: F-01\n    finding_id: F-01\n", "use one"),
        ("  finding:\n    id: F-01\n    severity: high\n", "unknown key"),
        ("  finding:\n    id: F-01\n    state: closed\n", "state"),
        ("  finding:\n    id: F 01\n", "space"),
        ("  finding: F-01\n", "mapping"),
        ("  finding: []\n", "empty"),
        ("  finding:\n    - id: F-01\n    - id: F-01\n", "twice"),
    ],
)
def test_malformed_finding_blocks_name_file_and_line(
    tmp_path: Path, block: str, needle: str
) -> None:
    with pytest.raises(RegisterError) as exc:
        _load(tmp_path, ROW + block)
    message = str(exc.value)
    assert "register.yaml:" in message and needle in message


def test_unknown_row_keys_are_still_ignored(tmp_path: Path) -> None:
    (row,) = _load(tmp_path, ROW + "  something_else: 1\n").rows
    assert row.id == "SEC-01"
