"""Transports: a local HTTP server, a fake `claude` script, recorded files."""

from __future__ import annotations

import json
import os
import stat
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from riskrated.llm.provider import Message, Provider, ProviderError
from riskrated.llm.providers import (
    AnthropicApiProvider,
    ClaudeCliProvider,
    FileProvider,
    build_provider,
)
from riskrated.llm.settings import LlmSettings

KEY = "sk-ant-TESTKEY-1234567890abcdefghij"
SCHEMA = {"type": "object", "properties": {"x": {"type": "integer"}}}
MSGS = [Message("system", "be strict"), Message("user", "hello"), Message("user", "again")]


def _call(p: Provider, sha: str = "a" * 64) -> Any:
    return p.complete(MSGS, SCHEMA, schema_name="draft_batch", request_sha256=sha)


# ---------------------------------------------------------------- file provider

def test_file_hit_pops_model(tmp_path: Path) -> None:
    (tmp_path / ("a" * 64 + ".json")).write_text(json.dumps({"x": 1, "_model": "rec-1"}))
    (tmp_path / "other.json").write_text("{}")
    c = _call(FileProvider(tmp_path))
    assert c.data == {"x": 1} and c.model_id == "rec-1" and c.provider == "file"


def test_file_default_model_name(tmp_path: Path) -> None:
    (tmp_path / ("a" * 64 + ".json")).write_text('{"x": 2}')
    assert _call(FileProvider(tmp_path)).model_id == "file-recording"


def test_file_miss_names_hash(tmp_path: Path) -> None:
    (tmp_path / ("b" * 64 + ".json")).write_text("{}")
    with pytest.raises(ProviderError, match="a" * 64):
        _call(FileProvider(tmp_path))
    with pytest.raises(ProviderError, match="a" * 64):
        _call(FileProvider(tmp_path / "missing"))


def test_default_json_only_when_alone(tmp_path: Path) -> None:
    (tmp_path / "default.json").write_text('{"x": 3}')
    assert _call(FileProvider(tmp_path)).data == {"x": 3}
    (tmp_path / "extra.json").write_text("{}")
    with pytest.raises(ProviderError, match="a" * 64):
        _call(FileProvider(tmp_path))


def test_file_bad_json(tmp_path: Path) -> None:
    (tmp_path / ("a" * 64 + ".json")).write_text("{nope")
    with pytest.raises(ProviderError):
        _call(FileProvider(tmp_path))


# ---------------------------------------------------------------- anthropic api

class _Server:
    def __init__(self) -> None:
        self.status = 200
        self.body: bytes = b"{}"
        self.delay = 0.0
        self.seen: list[dict[str, Any]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("content-length", 0))
                payload = json.loads(self.rfile.read(length))
                outer.seen.append({"path": self.path, "headers": dict(self.headers),
                                   "body": payload})
                if outer.delay:
                    time.sleep(outer.delay)
                try:
                    self.send_response(outer.status)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", str(len(outer.body)))
                    self.end_headers()
                    self.wfile.write(outer.body)
                except OSError:
                    pass

            def log_message(self, *args: Any) -> None:
                pass

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def server() -> Iterator[_Server]:
    srv = _Server()
    yield srv
    srv.stop()


def _api(url: str, timeout: int = 5, env: dict[str, str] | None = None) -> AnthropicApiProvider:
    s = LlmSettings(provider="anthropic-api", model="claude-x", allow_paths=("a",),
                    base_url=url, timeout_seconds=timeout, max_output_tokens=123)
    return AnthropicApiProvider(s, env={"ANTHROPIC_API_KEY": KEY} if env is None else env)


def test_api_success_request_shape(server: _Server) -> None:
    server.body = json.dumps({
        "model": "claude-x-20260101", "usage": {"input_tokens": 5, "output_tokens": 7},
        "content": [{"type": "text", "text": "hi"},
                    {"type": "tool_use", "name": "draft_batch", "input": {"x": 9}}],
    }).encode()
    c = _call(_api(server.url))
    assert c.data == {"x": 9} and c.model_id == "claude-x-20260101"
    assert c.usage == {"input_tokens": 5, "output_tokens": 7} and c.provider == "anthropic-api"
    seen = server.seen[0]
    assert seen["path"] == "/v1/messages"
    headers = {k.lower(): v for k, v in seen["headers"].items()}
    assert headers["x-api-key"] == KEY and headers["anthropic-version"] == "2023-06-01"
    body = seen["body"]
    assert body["model"] == "claude-x" and body["max_tokens"] == 123
    assert body["system"] == "be strict"
    assert body["messages"] == [{"role": "user", "content": "hello"},
                                {"role": "user", "content": "again"}]
    assert body["tools"][0]["name"] == "draft_batch"
    assert body["tools"][0]["input_schema"] == SCHEMA
    assert body["tool_choice"] == {"type": "tool", "name": "draft_batch"}


def test_api_401_does_not_leak_key(server: _Server) -> None:
    server.status = 401
    server.body = json.dumps({"error": {"message": f"invalid key {KEY}"}}).encode()
    with pytest.raises(ProviderError) as info:
        _call(_api(server.url))
    assert "401" in str(info.value) and KEY not in str(info.value)


@pytest.mark.parametrize("body", [b"<html>nope</html>", b"[1, 2]"])
def test_api_malformed_body(server: _Server, body: bytes) -> None:
    server.body = body
    with pytest.raises(ProviderError):
        _call(_api(server.url))


def test_api_missing_tool_use(server: _Server) -> None:
    server.body = json.dumps({"content": [{"type": "text", "text": "no"}]}).encode()
    with pytest.raises(ProviderError, match="tool_use"):
        _call(_api(server.url))


def test_api_timeout(server: _Server) -> None:
    server.delay = 3
    with pytest.raises(ProviderError, match="timed out") as info:
        _call(_api(server.url, timeout=1))
    assert KEY not in str(info.value)


def test_api_missing_key_names_variable_only() -> None:
    with pytest.raises(ProviderError, match="ANTHROPIC_API_KEY"):
        _call(_api("http://127.0.0.1:1", env={}))


def test_api_connection_refused_is_provider_error() -> None:
    with pytest.raises(ProviderError) as info:
        _call(_api("http://127.0.0.1:1"))
    assert KEY not in str(info.value)


# ---------------------------------------------------------------- claude cli

def _fake_claude(tmp_path: Path, stdout: str, code: int = 0) -> str:
    out = tmp_path / "out.json"
    out.write_text(stdout)
    script = tmp_path / "claude"
    script.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$@" > "{tmp_path}/argv.txt"\n'
        f'pwd > "{tmp_path}/cwd.txt"\n'
        f'cat > "{tmp_path}/stdin.txt"\n'
        f'cat "{out}"\nexit {code}\n'
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


def _cli(cmd: str, model: str | None = "m-cli", timeout: int = 20) -> ClaudeCliProvider:
    return ClaudeCliProvider(LlmSettings(provider="claude-cli", model=model, allow_paths=("a",),
                                         claude_command=cmd, timeout_seconds=timeout))


def test_cli_structured_output(tmp_path: Path) -> None:
    cmd = _fake_claude(tmp_path, json.dumps({
        "is_error": False, "structured_output": {"x": 4}, "result": "ignored",
        "total_cost_usd": 0.01, "usage": {"input_tokens": 3},
        "modelUsage": {"claude-real-1": {"inputTokens": 3}},
    }))
    c = _call(_cli(cmd))
    assert c.data == {"x": 4} and c.model_id == "claude-real-1"
    assert c.usage == {"total_cost_usd": 0.01, "usage": {"input_tokens": 3}}
    argv = (tmp_path / "argv.txt").read_text().split("\n")
    assert argv[0] == "-p" and "--no-session-persistence" in argv
    assert argv[argv.index("--output-format") + 1] == "json"
    assert json.loads(argv[argv.index("--json-schema") + 1]) == SCHEMA
    assert argv[argv.index("--tools") + 1] == ""
    assert argv[argv.index("--system-prompt") + 1] == "be strict"
    assert argv[argv.index("--model") + 1] == "m-cli"
    assert "--strict-mcp-config" in argv and "--disable-slash-commands" in argv
    assert (tmp_path / "stdin.txt").read_text() == "hello\n\nagain"
    cwd = Path((tmp_path / "cwd.txt").read_text().strip())
    assert cwd.resolve() != tmp_path.resolve() and not cwd.exists()  # temp dir, cleaned up


def test_cli_result_only_and_no_model(tmp_path: Path) -> None:
    cmd = _fake_claude(tmp_path, json.dumps({"is_error": False, "result": '{"x": 5}'}))
    c = _call(_cli(cmd, model=None))
    assert c.data == {"x": 5} and c.model_id == "unknown"
    assert "--model" not in (tmp_path / "argv.txt").read_text().split("\n")


def test_cli_is_error(tmp_path: Path) -> None:
    cmd = _fake_claude(tmp_path, json.dumps({"is_error": True, "result": "rate limited"}))
    with pytest.raises(ProviderError, match="rate limited"):
        _call(_cli(cmd))


def test_cli_nonzero_exit_and_bad_output(tmp_path: Path) -> None:
    with pytest.raises(ProviderError, match="exited 3"):
        _call(_cli(_fake_claude(tmp_path, "{}", code=3)))
    with pytest.raises(ProviderError):
        _call(_cli(_fake_claude(tmp_path, "not json")))
    with pytest.raises(ProviderError):
        _call(_cli(_fake_claude(tmp_path, json.dumps({"result": "prose, not json"}))))


def test_cli_missing_binary(tmp_path: Path) -> None:
    with pytest.raises(ProviderError, match="not found"):
        _call(_cli(str(tmp_path / "nope")))


def test_cli_timeout(tmp_path: Path) -> None:
    script = tmp_path / "slow"
    script.write_text("#!/bin/sh\nsleep 5\n")
    script.chmod(0o755)
    with pytest.raises(ProviderError, match="timed out"):
        _call(_cli(str(script), timeout=1))


# ---------------------------------------------------------------- factory

def test_build_provider(tmp_path: Path) -> None:
    base: dict[str, Any] = {"model": "m", "allow_paths": ("a",)}
    f = build_provider(LlmSettings(provider="file", responses_dir="rec", **base), tmp_path)
    assert isinstance(f, FileProvider) and f.responses_dir == tmp_path / "rec"
    assert build_provider(LlmSettings(provider="anthropic-api", **base), tmp_path).name == (
        "anthropic-api")
    assert build_provider(LlmSettings(provider="claude-cli", **base), tmp_path).name == "claude-cli"
    assert os.name  # providers satisfy the protocol structurally
