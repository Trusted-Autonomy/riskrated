"""`release.yml`: the one job with a write token keeps it out of the checkout and other steps."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent


def _job() -> dict[str, Any]:
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text("utf-8"))
    assert doc["permissions"] == {"contents": "read"}
    return doc["jobs"]["github-release"]  # type: ignore[no-any-return]


def test_only_the_release_job_can_write_and_its_checkout_keeps_no_credentials() -> None:
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text("utf-8"))
    writers = [n for n, j in doc["jobs"].items() if "contents" in j.get("permissions", {})
               and j["permissions"]["contents"] == "write"]
    assert writers == ["github-release"]
    checkout = next(s for s in _job()["steps"] if s.get("uses", "").startswith("actions/checkout"))
    assert checkout["with"]["persist-credentials"] is False


def test_the_token_reaches_only_the_gh_release_step() -> None:
    steps = _job()["steps"]
    with_token = [s for s in steps if "GH_TOKEN" in s.get("env", {})]
    assert len(with_token) == 1 and "gh release" in with_token[0]["run"]
    assert "env" not in _job()
