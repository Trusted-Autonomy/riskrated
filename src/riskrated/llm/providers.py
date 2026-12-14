"""Concrete transports behind `riskrated.llm.provider.Provider`.

- `FileProvider`: replays recorded responses (offline, deterministic, no egress).
- `AnthropicApiProvider`: one forced tool call over HTTPS using only the stdlib.
- `ClaudeCliProvider`: the local `claude` binary in print mode, in an empty temp directory.

Every failure is a `ProviderError`. No message ever contains the API key.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .provider import Completion, Message, Provider, ProviderError
from .settings import LlmSettings

_API_VERSION = "2023-06-01"


def _texts(messages: Sequence[Message]) -> tuple[str, list[str]]:
    system = "\n\n".join(m.content for m in messages if m.role == "system")
    users = [m.content for m in messages if m.role == "user"]
    return system, users


class FileProvider:
    name = "file"

    def __init__(self, responses_dir: Path) -> None:
        self.responses_dir = responses_dir

    def _locate(self, request_sha256: str) -> Path:
        exact = self.responses_dir / f"{request_sha256}.json"
        if exact.is_file():
            return exact
        if self.responses_dir.is_dir():
            entries = list(self.responses_dir.iterdir())
            if len(entries) == 1 and entries[0].name == "default.json" and entries[0].is_file():
                return entries[0]
        raise ProviderError(
            f"no recorded response: looked for {request_sha256}.json in {self.responses_dir} "
            "(a lone default.json is used only when it is the only file there)"
        )

    def complete(
        self, messages: Sequence[Message], response_schema: dict[str, Any], *, schema_name: str,
        request_sha256: str,
    ) -> Completion:
        path = self._locate(request_sha256)
        try:
            text = path.read_text(encoding="utf-8")
            data = json.loads(text)
        except (OSError, ValueError) as exc:
            raise ProviderError(f"cannot read recorded response {path}: {exc}") from exc
        model_id = "file-recording"
        if isinstance(data, dict) and "_model" in data:
            model_id = str(data.pop("_model"))
        return Completion(data=data, model_id=model_id, provider=self.name, raw_text=text)


class AnthropicApiProvider:
    name = "anthropic-api"

    def __init__(self, settings: LlmSettings, env: Mapping[str, str] | None = None) -> None:
        self.settings = settings
        self.env = os.environ if env is None else env

    def complete(
        self, messages: Sequence[Message], response_schema: dict[str, Any], *, schema_name: str,
        request_sha256: str,
    ) -> Completion:
        s = self.settings
        key = self.env.get(s.api_key_env, "")
        if not key:
            raise ProviderError(
                f"environment variable {s.api_key_env} is not set (it must hold the API key)"
            )

        def clean(text: str) -> str:
            return text.replace(key, "[key]")

        system, users = _texts(messages)
        body: dict[str, Any] = {
            "model": s.model,
            "max_tokens": s.max_output_tokens,
            "messages": [{"role": "user", "content": u} for u in users],
            "tools": [{
                "name": schema_name,
                "description": f"Return the {schema_name} result as structured JSON.",
                "input_schema": response_schema,
            }],
            "tool_choice": {"type": "tool", "name": schema_name},
        }
        if system:
            body["system"] = system
        request = urllib.request.Request(
            f"{s.base_url}/v1/messages",
            data=json.dumps(body).encode("utf-8"),
            method="POST",
            headers={
                "x-api-key": key,
                "anthropic-version": _API_VERSION,
                "content-type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=s.timeout_seconds) as response:
                raw = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", errors="replace")[:300]
            except OSError:
                pass
            raise ProviderError(
                clean(f"anthropic-api answered HTTP {exc.code}: {detail}".rstrip(": "))
            ) from None
        except TimeoutError:
            raise ProviderError(
                f"anthropic-api timed out after {s.timeout_seconds}s"
            ) from None
        except (urllib.error.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            if isinstance(reason, TimeoutError):
                raise ProviderError(f"anthropic-api timed out after {s.timeout_seconds}s") from None
            raise ProviderError(clean(f"anthropic-api request failed: {reason}")) from None
        try:
            doc = json.loads(raw)
        except ValueError:
            raise ProviderError("anthropic-api returned a body that is not JSON") from None
        if not isinstance(doc, dict):
            raise ProviderError("anthropic-api returned JSON that is not an object")
        blocks = doc.get("content")
        block = next(
            (b for b in blocks if isinstance(b, dict) and b.get("type") == "tool_use"), None
        ) if isinstance(blocks, list) else None
        if block is None or "input" not in block:
            raise ProviderError("anthropic-api response has no tool_use block with an input")
        usage = doc.get("usage")
        return Completion(
            data=block["input"],
            model_id=str(doc.get("model") or s.model or "unknown"),
            provider=self.name,
            raw_text=raw,
            usage=usage if isinstance(usage, dict) else {},
        )


class ClaudeCliProvider:
    name = "claude-cli"

    def __init__(
        self, settings: LlmSettings,
        run: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        self.settings = settings
        self.run = subprocess.run if run is None else run

    def complete(
        self, messages: Sequence[Message], response_schema: dict[str, Any], *, schema_name: str,
        request_sha256: str,
    ) -> Completion:
        s = self.settings
        system, users = _texts(messages)
        argv = [
            s.claude_command, "-p", "--output-format", "json",
            "--json-schema", json.dumps(response_schema, sort_keys=True),
            "--tools", "", "--no-session-persistence", "--system-prompt", system,
            "--strict-mcp-config", "--disable-slash-commands",
        ]
        if s.model:
            argv += ["--model", s.model]
        with tempfile.TemporaryDirectory(prefix="riskrated-claude-") as cwd:
            try:
                proc = self.run(
                    argv, input="\n\n".join(users), capture_output=True, text=True, cwd=cwd,
                    timeout=s.timeout_seconds, check=False,
                )
            except FileNotFoundError:
                raise ProviderError(
                    f"claude executable not found: {s.claude_command!r} "
                    "(install it or set [llm].claude_command)"
                ) from None
            except subprocess.TimeoutExpired:
                raise ProviderError(f"claude-cli timed out after {s.timeout_seconds}s") from None
            except OSError as exc:
                raise ProviderError(f"cannot run {s.claude_command!r}: {exc}") from None
        out = proc.stdout or ""
        if proc.returncode != 0:
            tail = (proc.stderr or out).strip()[-300:]
            raise ProviderError(f"claude-cli exited {proc.returncode}: {tail}")
        try:
            doc = json.loads(out)
        except ValueError:
            raise ProviderError("claude-cli stdout is not JSON") from None
        if not isinstance(doc, dict):
            raise ProviderError("claude-cli JSON output is not an object")
        if doc.get("is_error"):
            raise ProviderError(f"claude-cli reported an error: {str(doc.get('result'))[:300]}")
        if doc.get("structured_output") is not None:
            data = doc["structured_output"]
        else:
            result = doc.get("result")
            if not isinstance(result, str):
                raise ProviderError("claude-cli output has neither structured_output nor result")
            try:
                data = json.loads(result)
            except ValueError:
                raise ProviderError("claude-cli result text is not JSON") from None
        model_usage = doc.get("modelUsage")
        model_id = (
            next(iter(model_usage)) if isinstance(model_usage, dict) and model_usage
            else s.model or "unknown"
        )
        return Completion(
            data=data, model_id=str(model_id), provider=self.name, raw_text=out,
            usage={"total_cost_usd": doc.get("total_cost_usd"), "usage": doc.get("usage")},
        )


def build_provider(settings: LlmSettings, root: Path) -> Provider:
    if settings.provider == "file":
        assert settings.responses_dir is not None  # parse_llm guarantees it
        return FileProvider(root / settings.responses_dir)
    if settings.provider == "anthropic-api":
        return AnthropicApiProvider(settings)
    if settings.provider == "claude-cli":
        return ClaudeCliProvider(settings)
    raise ProviderError(f"unknown llm provider {settings.provider!r}")
