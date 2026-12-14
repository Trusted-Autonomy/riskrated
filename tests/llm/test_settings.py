"""`[llm]` parsing: strict, default-deny egress, no keys in files."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from riskrated.config import load_config
from riskrated.errors import ConfigError
from riskrated.llm.settings import parse_llm

from ..conftest import config_text


def _llm(**kw: Any) -> dict[str, Any]:
    return {"llm": kw}


API = {"provider": "anthropic-api", "model": "m1", "allow_paths": ["src/**"]}


def test_absent_table_is_none() -> None:
    assert parse_llm({}) is None


def test_defaults_and_values() -> None:
    s = parse_llm(_llm(**API))
    assert s is not None
    assert (s.model, s.allow_paths, s.deny_paths) == ("m1", ("src/**",), ())
    assert (s.max_input_chars, s.max_output_tokens, s.timeout_seconds) == (60000, 8000, 300)
    assert (s.api_key_env, s.base_url) == ("ANTHROPIC_API_KEY", "https://api.anthropic.com")
    assert (s.log_dir, s.claude_command) == (".riskrated/llm-log", "claude")


@pytest.mark.parametrize("bad", [
    {"provider": "openai", "allow_paths": ["a"]},
    {"allow_paths": ["a"]},
    {**API, "surprise": 1},
    {**API, "max_input_chars": 0},
    {**API, "max_input_chars": True},
    {**API, "timeout_seconds": "9"},
    {**API, "allow_paths": "src/**"},
    {**API, "allow_paths": []},
    {**API, "allow_paths": ["/etc/**"]},
    {**API, "allow_paths": ["../x/**"]},
    {**API, "deny_paths": ["../x"]},
    {**API, "log_dir": "/tmp/log"},
    {**API, "log_dir": "a/../../b"},
    {**API, "claude_command": " "},
])
def test_rejects_bad_tables(bad: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        parse_llm(_llm(**bad))


def test_llm_must_be_a_table() -> None:
    with pytest.raises(ConfigError, match=r"\[llm\] must be a table"):
        parse_llm({"llm": "x"})


def test_api_provider_needs_model_and_allow_paths() -> None:
    with pytest.raises(ConfigError, match="model"):
        parse_llm(_llm(provider="anthropic-api", allow_paths=["a"]))
    with pytest.raises(ConfigError, match="allow_paths"):
        parse_llm(_llm(provider="anthropic-api", model="m"))


def test_cli_provider_needs_allow_paths_model_optional() -> None:
    with pytest.raises(ConfigError, match="allow_paths"):
        parse_llm(_llm(provider="claude-cli"))
    s = parse_llm(_llm(provider="claude-cli", allow_paths=["a/**"]))
    assert s is not None and s.model is None


def test_file_provider_needs_responses_dir_allow_optional() -> None:
    with pytest.raises(ConfigError, match="responses_dir"):
        parse_llm(_llm(provider="file"))
    s = parse_llm(_llm(provider="file", responses_dir="rec"))
    assert s is not None and s.allow_paths == () and s.responses_dir == "rec"
    with pytest.raises(ConfigError):
        parse_llm(_llm(provider="file", responses_dir="/abs"))


@pytest.mark.parametrize("url", [
    "https://api.anthropic.com", "http://127.0.0.1:8080", "http://localhost:9",
])
def test_good_base_urls(url: str) -> None:
    assert parse_llm(_llm(**API, base_url=url)) is not None


@pytest.mark.parametrize("url", [
    "http://api.anthropic.com", "ftp://x", "api.anthropic.com", "http://127.0.0.1.evil.com",
])
def test_bad_base_urls(url: str) -> None:
    with pytest.raises(ConfigError, match="base_url"):
        parse_llm(_llm(**API, base_url=url))


def test_api_key_env_is_a_name_never_a_key() -> None:
    assert parse_llm(_llm(**API, api_key_env="MY_KEY_2")) is not None
    for bad in ("sk-ant-api03-abcdefghijklmnop", "lowercase", "HAS SPACE", "1ABC"):
        with pytest.raises(ConfigError) as info:
            parse_llm(_llm(**API, api_key_env=bad))
        assert "api_key_env" in str(info.value)
    with pytest.raises(ConfigError, match="looks like an API key") as info:
        parse_llm(_llm(**API, api_key_env="sk-ant-api03-abcdefghijklmnop"))


def test_config_loads_with_and_without_llm(tmp_path: Path) -> None:
    (tmp_path / "register.yaml").write_text("[]")
    path = tmp_path / "riskrated.toml"
    path.write_text(config_text())
    assert load_config(path).llm is None
    path.write_text(
        config_text() + '\n[llm]\nprovider = "claude-cli"\nallow_paths = ["app/**"]\n'
    )
    cfg = load_config(path)
    assert cfg.llm is not None and cfg.llm.allow_paths == ("app/**",)
    path.write_text(config_text() + '\n[llm]\nprovider = "claude-cli"\n')
    with pytest.raises(ConfigError, match="allow_paths"):
        load_config(path)
