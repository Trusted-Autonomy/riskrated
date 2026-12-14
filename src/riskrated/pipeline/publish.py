"""Publish a finished result to a pipeline platform. GitHub only; the other platforms read the
files `rr ci` already wrote (JUnit, SARIF, GitLab Code Quality) through their own report features.

Publishing is best effort: a pull request from a fork has a read-only token, so a failed comment
is a warning, never a changed verdict. The verdict is `rr ci pr`'s exit code.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ..errors import ConfigError
from .formats import MARKER

_API = "https://api.github.com"
_MAX_ANNOTATIONS = 10  # GitHub shows at most 10 error annotations per step


def _escape_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_prop(text: str) -> str:
    return _escape_data(text).replace(":", "%3A").replace(",", "%2C")


def workflow_commands(result: Mapping[str, Any]) -> list[str]:
    """`::error file=..,line=..::message` lines for the blocking findings."""
    lines = []
    blocking = [
        f for s in result["steps"] for f in s["findings"] if f["blocking"]
    ][:_MAX_ANNOTATIONS]
    for f in blocking:
        props = []
        if f["file"]:
            props.append(f"file={_escape_prop(f['file'])}")
            if f["line"]:
                props.append(f"line={f['line']}")
        props.append(f"title={_escape_prop('riskrated ' + f['gate'])}")
        lines.append(f"::error {','.join(props)}::{_escape_data(f['message'])}")
    return lines


def _request(method: str, url: str, token: str, body: dict[str, Any] | None = None) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "riskrated-ci",
    })
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 (fixed https host)
        payload = resp.read()
    return json.loads(payload) if payload else None


def pull_request_number(env: Mapping[str, str]) -> int | None:
    path = env.get("GITHUB_EVENT_PATH")
    if path and Path(path).is_file():
        event = json.loads(Path(path).read_text(encoding="utf-8"))
        number = event.get("number") or (event.get("pull_request") or {}).get("number")
        if isinstance(number, int):
            return number
    ref = env.get("GITHUB_REF", "")
    if ref.startswith("refs/pull/"):
        parts = ref.split("/")
        if len(parts) > 2 and parts[2].isdigit():
            return int(parts[2])
    return None


def upsert_comment(markdown: str, env: Mapping[str, str]) -> str:
    """Create the pull request comment, or update the one this tool wrote before (found by its
    marker). Returns a one-line description of what happened; raises on API failure."""
    token = env.get("GITHUB_TOKEN") or env.get("GH_TOKEN")
    repo = env.get("GITHUB_REPOSITORY")
    number = pull_request_number(env)
    if not token or not repo or number is None:
        raise ConfigError(
            "cannot comment: needs GITHUB_TOKEN, GITHUB_REPOSITORY and a pull request event"
        )
    base = f"{_API}/repos/{repo}/issues/{number}/comments"
    existing = None
    page = 1
    while existing is None and page <= 10:
        comments = _request("GET", f"{base}?per_page=100&page={page}", token)
        if not comments:
            break
        existing = next((c for c in comments if MARKER in (c.get("body") or "")), None)
        page += 1
    if existing:
        _request("PATCH", f"{_API}/repos/{repo}/issues/comments/{existing['id']}", token,
                 {"body": markdown})
        return f"updated comment {existing['id']} on #{number}"
    _request("POST", base, token, {"body": markdown})
    return f"created a comment on #{number}"


def publish_github(
    result_path: Path,
    summary_path: Path,
    *,
    comment: bool,
    annotate: bool,
    env: Mapping[str, str] | None = None,
) -> list[str]:
    """Annotations to stdout, summary to the job summary, optional sticky comment. Returns the
    messages to print; warnings start with `warning:`."""
    source = os.environ if env is None else env
    out: list[str] = []
    result = json.loads(result_path.read_text(encoding="utf-8"))
    markdown = summary_path.read_text(encoding="utf-8")
    if annotate:
        out += workflow_commands(result)
    step_summary = source.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write(markdown + "\n")
        out.append("wrote the job summary")
    if comment:
        try:
            out.append(upsert_comment(markdown, source))
        except (urllib.error.URLError, OSError, ConfigError, ValueError) as exc:
            out.append(
                f"warning: pull request comment not posted ({exc}); the verdict is unchanged"
            )
    return out
