"""`rr init` writes a working minimal setup; missing pieces say what to add."""

from __future__ import annotations

from pathlib import Path

import pytest

from riskrated import cli


def test_init_then_checks_pass(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = tmp_path / "riskrated.toml"
    assert cli.main(["init", "--config", str(config)]) == 0
    assert (tmp_path / "risk_register.yaml").is_file()
    capsys.readouterr()
    assert cli.main(["register", "render", "--config", str(config)]) == 0
    assert "EX-01" in capsys.readouterr().out
    assert cli.main(["check", "coverage", "--config", str(config), "--allow-missing-run"]) == 0


def test_init_refuses_to_overwrite(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = tmp_path / "riskrated.toml"
    config.write_text("mine", encoding="utf-8")
    assert cli.main(["init", "--config", str(config)]) == 2
    assert "--force" in capsys.readouterr().err
    assert config.read_text(encoding="utf-8") == "mine"
    assert not (tmp_path / "risk_register.yaml").exists()
    assert cli.main(["init", "--config", str(config), "--force"]) == 0


@pytest.mark.parametrize(
    ("toml", "expected"),
    [
        ("", ["schema_version = 1"]),
        ("schema_version = 1\n", ["[register]", 'path = "risk_register.yaml"']),
        (
            'schema_version = 1\n[register]\npath = "r.yaml"\n',
            ["[[layers]]", 'prefix = "pytest:"', 'kind = "pytest"'],
        ),
    ],
)
def test_missing_config_pieces_quote_the_snippet(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], toml: str, expected: list[str]
) -> None:
    config = tmp_path / "riskrated.toml"
    config.write_text(toml, encoding="utf-8")
    assert cli.main(["ci", "gate", "--config", str(config)]) == 2
    err = capsys.readouterr().err
    for piece in expected:
        assert piece in err
    assert "rr init" in err


def test_missing_register_and_empty_register_show_a_row(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "riskrated.toml"
    cli.main(["init", "--config", str(config)])
    (tmp_path / "risk_register.yaml").unlink()
    capsys.readouterr()
    assert cli.main(["ci", "gate", "--config", str(config)]) == 2
    assert "- id:" in capsys.readouterr().err
    (tmp_path / "risk_register.yaml").write_text("[]\n", encoding="utf-8")
    assert cli.main(["ci", "gate", "--config", str(config)]) == 2
    assert "- id:" in capsys.readouterr().err


def test_missing_config_file_points_at_init(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["ci", "gate", "--config", str(tmp_path / "nope.toml")]) == 2
    assert "rr init" in capsys.readouterr().err
