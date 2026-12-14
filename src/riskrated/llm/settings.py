"""The optional `[llm]` table of `riskrated.toml` (register drafting transport).

Strict like every other table: unknown keys, wrong types, absolute or `..` paths are
configuration errors. Egress is default deny: a networked or subprocess provider needs a
non-empty `allow_paths`. API keys are never stored in the file, only the NAME of the environment
variable that holds one.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from riskrated.errors import ConfigError
from riskrated.settings_util import (
    check_keys,
    choice,
    non_empty_str,
    positive_int,
    rel_path,
    str_list,
    table,
)

PROVIDERS = ("file", "anthropic-api", "claude-cli")
_KEYS = {
    "provider", "model", "allow_paths", "deny_paths", "max_input_chars", "max_output_tokens",
    "api_key_env", "base_url", "log_dir", "responses_dir", "claude_command", "timeout_seconds",
}
_ENV_NAME = re.compile(r"^[A-Z_][A-Z0-9_]*$")
_KEY_LOOKALIKE = re.compile(r"^(sk-|sk_|ghp_|gho_|ghu_|ghs_|ghr_|xox[baprs]-|AKIA)")
_LOCAL_HOSTS = ("127.0.0.1", "localhost")


@dataclass(frozen=True)
class LlmSettings:
    provider: str
    model: str | None
    allow_paths: tuple[str, ...]
    deny_paths: tuple[str, ...] = ()
    max_input_chars: int = 60000
    max_output_tokens: int = 8000
    api_key_env: str = "ANTHROPIC_API_KEY"
    base_url: str = "https://api.anthropic.com"
    log_dir: str = ".riskrated/llm-log"
    responses_dir: str | None = None
    claude_command: str = "claude"
    timeout_seconds: int = 300


def _api_key_env(value: object) -> str:
    text = non_empty_str(value, "[llm].api_key_env")
    if _KEY_LOOKALIKE.match(text) or not _ENV_NAME.match(text):
        if _KEY_LOOKALIKE.match(text):
            raise ConfigError(
                "[llm].api_key_env looks like an API key; it must be the NAME of an environment "
                "variable (keys are never stored in a file)"
            )
        raise ConfigError(
            f"[llm].api_key_env must be an environment variable name like ANTHROPIC_API_KEY, "
            f"got {text!r}"
        )
    return text


def _base_url(value: object) -> str:
    text = non_empty_str(value, "[llm].base_url")
    parsed = urlparse(text)
    if parsed.scheme == "https" and parsed.hostname:
        return text.rstrip("/")
    if parsed.scheme == "http" and parsed.hostname in _LOCAL_HOSTS:
        return text.rstrip("/")
    raise ConfigError(
        f"[llm].base_url must be https (http only for 127.0.0.1 or localhost), got {text!r}"
    )


def parse_llm(raw: Mapping[str, Any]) -> LlmSettings | None:
    """The `[llm]` table, or None when absent."""
    tbl = table(raw, "llm", _KEYS)
    if tbl is None:
        return None
    check_keys(tbl, _KEYS, "[llm]")
    if "provider" not in tbl:
        raise ConfigError(f"[llm] needs `provider` (one of {', '.join(PROVIDERS)})")
    provider = choice(tbl["provider"], PROVIDERS, "[llm].provider")

    model = non_empty_str(tbl["model"], "[llm].model") if "model" in tbl else None
    if provider == "anthropic-api" and model is None:
        raise ConfigError("[llm].model is required for provider anthropic-api")

    if "allow_paths" in tbl:
        allow = str_list(tbl["allow_paths"], "[llm].allow_paths", rel=True)
    elif provider == "file":
        allow = ()
    else:
        raise ConfigError(
            f"[llm].allow_paths is required for provider {provider} "
            "(egress is default deny: list the globs that may be sent to the model)"
        )
    deny = str_list(tbl["deny_paths"], "[llm].deny_paths", rel=True) if "deny_paths" in tbl else ()

    responses_dir: str | None = None
    if "responses_dir" in tbl:
        responses_dir = rel_path(tbl["responses_dir"], "[llm].responses_dir")
    elif provider == "file":
        raise ConfigError("[llm].responses_dir is required for provider file")

    defaults = LlmSettings(provider=provider, model=model, allow_paths=allow)
    return LlmSettings(
        provider=provider,
        model=model,
        allow_paths=allow,
        deny_paths=deny,
        max_input_chars=positive_int(tbl["max_input_chars"], "[llm].max_input_chars")
        if "max_input_chars" in tbl else defaults.max_input_chars,
        max_output_tokens=positive_int(tbl["max_output_tokens"], "[llm].max_output_tokens")
        if "max_output_tokens" in tbl else defaults.max_output_tokens,
        api_key_env=_api_key_env(tbl["api_key_env"]) if "api_key_env" in tbl
        else defaults.api_key_env,
        base_url=_base_url(tbl["base_url"]) if "base_url" in tbl else defaults.base_url,
        log_dir=rel_path(tbl["log_dir"], "[llm].log_dir") if "log_dir" in tbl
        else defaults.log_dir,
        responses_dir=responses_dir,
        claude_command=non_empty_str(tbl["claude_command"], "[llm].claude_command")
        if "claude_command" in tbl else defaults.claude_command,
        timeout_seconds=positive_int(tbl["timeout_seconds"], "[llm].timeout_seconds")
        if "timeout_seconds" in tbl else defaults.timeout_seconds,
    )
