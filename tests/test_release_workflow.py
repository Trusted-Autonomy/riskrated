"""`release.yml`: the one job with a write token keeps it out of the checkout and other steps."""

from __future__ import annotations

import importlib.util
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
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


def _prerelease_flag(version: str) -> str:
    """Run the workflow's own prerelease lines for `version` and return the flags it sets."""
    run = next(s for s in _job()["steps"] if "gh release" in s.get("run", ""))["run"]
    lines = run.splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == 'flags=""')
    end = next(i for i, line in enumerate(lines) if line.strip().endswith("fi") and i > start)
    script = f'version="{version}"\n' + "\n".join(lines[start : end + 1]) + '\necho "[$flags]"'
    out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)
    return out.stdout.strip()


@pytest.mark.parametrize(
    ("version", "prerelease"),
    [
        ("0.1.0a3", True), ("0.1.0b1", True), ("1.0rc2", True), ("1.0.dev4", True),
        ("0.1.0a1.dev2", True), ("1.0rc1.post2", True), ("1.0.post1.dev3", True),
        ("0.1.0", False), ("1.2.3.post4", False), ("1.0.post1", False),
        ("0.1.0+a1", False), ("1.0+rc1.local", False), ("2.0.0", False),
    ],
)
def test_prerelease_flag_follows_pep_440(version: str, prerelease: bool) -> None:
    assert _prerelease_flag(version) == ("[--prerelease]" if prerelease else "[]")


def _release_notes() -> Any:
    spec = importlib.util.spec_from_file_location(
        "release_notes", ROOT / "scripts" / "release_notes.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHANGELOG = """# Changelog

## Unreleased

- next

## 0.1.0a3 - 2026-12-20

### Fixed

- first line of the notes
- second

```text
## not a heading
```

- after the fence

## 0.1.0a2

- date-less heading, first line must stay
- another

## 0.1.0a20 - 2026-01-01

- other version
"""


def test_release_notes_keep_every_line_and_stop_at_a_real_heading() -> None:
    notes = _release_notes().section(CHANGELOG, "0.1.0a3")
    lines = notes.splitlines()
    assert lines[0] == "### Fixed" and "- first line of the notes" in lines
    assert "## not a heading" in lines and lines[-1] == "- after the fence"
    assert "0.1.0a2" not in notes


def test_release_notes_for_a_heading_without_a_date_keep_the_first_line() -> None:
    notes = _release_notes().section(CHANGELOG, "0.1.0a2")
    assert notes == "- date-less heading, first line must stay\n- another"


def test_release_notes_match_the_whole_version_and_fail_when_missing_or_empty() -> None:
    module = _release_notes()
    assert module.section(CHANGELOG, "0.1.0a2").startswith("- date-less")
    for version in ("0.1.0a", "9.9.9"):
        with pytest.raises(SystemExit, match="no '## "):
            module.section(CHANGELOG, version)
    with pytest.raises(SystemExit, match="is empty"):
        module.section("## 1.0\n\n## 0.9\n- x\n", "1.0")
    assert re.search(r"^## 0\.1\.0a20", CHANGELOG, re.M)  # the longer version is not confused


def test_published_notes_carry_the_ai_notice_until_a_person_signs_them_off() -> None:
    module = _release_notes()
    plain = module.published("- a note")
    assert plain.startswith(module.AI_NOTICE) and plain.endswith("- a note")
    assert "not been reviewed by a person" in plain
    signed = "- a note\n\nHuman-reviewed-by: A. Reviewer"
    signed += f"\nReviewed-text-sha256: {module.text_hash(signed)}"
    assert module.published(signed) == signed
    empty_name = module.published("Human-reviewed-by:\n- a note")
    assert empty_name.startswith(module.AI_NOTICE)
