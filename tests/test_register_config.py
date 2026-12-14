"""Register loader and config loader: strictness, and errors that say where."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.config import load_config
from riskrated.errors import ConfigError, RegisterError
from riskrated.register import load_register

from .conftest import MakeProject, config_text, good_row


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "register.yaml"
    path.write_text(text)
    return path


def test_loads_rows_and_hashes_the_bytes(tmp_path: Path) -> None:
    path = _write(tmp_path, json.dumps([good_row()]))
    reg = load_register(path, "legacy-v0")
    assert [r.id for r in reg.rows] == ["FIN-01"]
    assert reg.rows[0].score == 25
    assert len(reg.sha256) == 64


def test_optional_fields_stay_optional(tmp_path: Path) -> None:
    path = _write(tmp_path, "- id: X-1\n  score: 3\n")
    (row,) = load_register(path, "legacy-v0").rows
    assert row.covering_tests == () and row.domain is None


def test_duplicate_yaml_key_is_rejected_with_its_line(tmp_path: Path) -> None:
    path = _write(tmp_path, "- id: A-1\n  score: 25\n  score: 3\n")
    with pytest.raises(RegisterError) as exc:
        load_register(path, "legacy-v0")
    assert exc.value.line == 3
    assert "duplicate key 'score'" in str(exc.value)


@pytest.mark.parametrize(
    ("text", "line", "fragment"),
    [
        ("- id: A-1\n  score: 5\n- id: A-1\n  score: 5\n", 3, "duplicate id"),
        ("- id: A-1\n", 1, "missing `score`"),
        ("- id: A-1\n  score: '25'\n", 2, "non-negative integer"),
        ("- id: A-1\n  score: true\n", 2, "non-negative integer"),
        ("- id: A-1\n  score: -1\n", 2, "non-negative integer"),
        ("- score: 5\n", 1, "id"),
        ("- id: A-1\n  score: 5\n  covering_tests: pytest:x\n", 3, "covering_tests"),
        ("- id: A-1\n  score: 5\n  covering_tests: [1]\n", 3, "covering_tests"),
        ("- 7\n", 1, "mapping"),
    ],
)
def test_bad_rows_name_the_line(tmp_path: Path, text: str, line: int, fragment: str) -> None:
    with pytest.raises(RegisterError) as exc:
        load_register(_write(tmp_path, text), "legacy-v0")
    assert exc.value.line == line
    assert fragment in str(exc.value)
    assert "register.yaml:" in str(exc.value)


@pytest.mark.parametrize("text", ["", "[]\n", "{}\n", "rows: []\n", "- id: [unclosed\n"])
def test_empty_or_wrong_shape_or_unparseable_is_an_error(tmp_path: Path, text: str) -> None:
    with pytest.raises(RegisterError):
        load_register(_write(tmp_path, text), "legacy-v0")


def test_unknown_format_is_a_config_error(tmp_path: Path) -> None:
    with pytest.raises((ConfigError, RegisterError)):
        load_register(_write(tmp_path, "- id: A\n  score: 1\n"), "nope")


def test_config_loads_and_hashes(make_project: MakeProject) -> None:
    path = make_project()
    cfg = load_config(path)
    assert [layer.name for layer in cfg.layers] == ["verification", "validation"]
    assert cfg.min_score == 12
    assert len(cfg.sha256) == 64


@pytest.mark.parametrize(
    ("mutation", "fragment"),
    [
        (lambda t: t.replace("schema_version = 1", "schema_version = 2"), "schema_version"),
        (lambda t: t + "\n[bogus]\nx = 1\n", "bogus"),
        (lambda t: t.replace("[gate]\n", "[gate]\ncolour = 1\n"), "colour"),
        (lambda t: t.replace('path = "register.yaml"', 'path = "/etc/passwd"'), "relative"),
        (lambda t: t.replace('path = "register.yaml"', 'path = "../x.yaml"'), ".."),
        (lambda t: t.replace('prefix = "functional:"', 'prefix = "pytest:x"'), "prefix"),
    ],
)
def test_config_rejects(
    make_project: MakeProject, mutation: object, fragment: str
) -> None:
    path = make_project()
    path.write_text(mutation(path.read_text()))  # type: ignore[operator]
    with pytest.raises(ConfigError) as exc:
        load_config(path)
    assert fragment in str(exc.value)


def test_manifest_layer_needs_a_command(make_project: MakeProject) -> None:
    path = make_project()
    text = path.read_text()
    start = text.index('command = [', text.index('kind = "manifest"'))
    end = text.index("\n", start)
    path.write_text(text[:start] + text[end:])
    with pytest.raises(ConfigError, match="command"):
        load_config(path)


def test_config_text_helper_is_valid_toml() -> None:
    assert "schema_version = 1" in config_text()
