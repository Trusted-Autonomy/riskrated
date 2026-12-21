"""The lock records `[scan] include` / `exclude`; `rr scan --check` flags a change to either.

Without this a pull request could hide a new file's decisions by adding an `exclude` entry: the lock
did not change, the file was simply never read, and the check passed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from riskrated.cli import main as rr_main
from riskrated.decisions.lockfile import LOCK_FILENAME, LockError, loads, lock_scan_lists

GATE = "def gate(a, b):\n    if a and b:\n        raise ValueError\n"
NEW = "def can_delete(user, owner):\n    return user.is_admin or (user == owner and user.active)\n"


def put(root: Path, rel: str, text: str = GATE) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def toml(root: Path, body: str) -> None:
    (root / "riskrated.toml").write_text(body, encoding="utf-8")


def update(root: Path) -> int:
    return rr_main(["scan", "--update", str(root), "--reviewer", "Ada"])


def check(root: Path, capsys: pytest.CaptureFixture[str], *extra: str) -> tuple[int, str]:
    capsys.readouterr()
    code = rr_main(["scan", "--check", str(root), *extra])
    return code, capsys.readouterr().out


def lock_config(root: Path) -> dict[str, object]:
    data = json.loads((root / LOCK_FILENAME).read_text(encoding="utf-8"))
    return data["config"]  # type: ignore[no-any-return]


def test_adding_an_exclude_for_a_new_file_is_a_finding_until_the_lock_records_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(tmp_path, "src/auth.py")
    toml(tmp_path, '[scan]\ninclude = ["src"]\n')
    assert update(tmp_path) == 0
    assert check(tmp_path, capsys)[0] == 0

    put(tmp_path, "src/newpolicy.py", NEW)
    code, out = check(tmp_path, capsys)
    assert code == 1 and "[new-decision] src/newpolicy.py::can_delete::1" in out

    toml(tmp_path, '[scan]\ninclude = ["src"]\nexclude = ["src/newpolicy.py"]\n')
    code, out = check(tmp_path, capsys)
    assert code == 1 and "[config-changed]" in out
    assert "exclude [] -> ['src/newpolicy.py']" in out
    assert "rr scan --update --reviewer NAME" in out

    # A human records it: the lock now carries the entry, and --check is quiet again.
    assert update(tmp_path) == 0
    assert lock_config(tmp_path)["scan"] == {"include": ["src"], "exclude": ["src/newpolicy.py"]}
    assert check(tmp_path, capsys)[0] == 0


def test_removing_an_include_entry_is_a_finding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(tmp_path, "src/auth.py")
    put(tmp_path, "lib/more.py")
    toml(tmp_path, '[scan]\ninclude = ["src", "lib"]\n')
    assert update(tmp_path) == 0
    toml(tmp_path, '[scan]\ninclude = ["src"]\n')
    code, out = check(tmp_path, capsys)
    assert code == 1 and "[config-changed]" in out and "include ['lib', 'src'] -> ['src']" in out


def test_entry_order_in_riskrated_toml_is_not_a_change(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    put(tmp_path, "src/auth.py")
    put(tmp_path, "gen/a.py")
    put(tmp_path, "docs/b.py")
    toml(tmp_path, '[scan]\nexclude = ["gen", "docs"]\n')
    assert update(tmp_path) == 0
    assert lock_config(tmp_path)["scan"] == {"include": [], "exclude": ["docs", "gen"]}
    toml(tmp_path, '[scan]\nexclude = ["docs", "gen"]\n')
    assert check(tmp_path, capsys)[0] == 0


def test_a_project_without_include_or_exclude_writes_no_scan_key(tmp_path: Path) -> None:
    put(tmp_path, "src/auth.py")
    assert update(tmp_path) == 0
    assert "scan" not in lock_config(tmp_path)


def test_a_lock_that_records_no_scan_lists_flags_a_project_that_has_them(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A schema-2 lock written before the lists were recorded reads as having none: a project with
    an `exclude` is flagged (and told to re-record it), a project without one is not."""
    put(tmp_path, "src/auth.py")
    put(tmp_path, "gen/g.py")
    assert update(tmp_path) == 0
    assert check(tmp_path, capsys)[0] == 0
    toml(tmp_path, '[scan]\nexclude = ["gen"]\n')
    code, out = check(tmp_path, capsys, "--skip-review-check")
    assert code == 1 and "records no [scan] include/exclude" in out
    assert "rr scan --update --reviewer NAME" in out


def test_lock_scan_lists_reads_missing_as_empty_and_rejects_a_malformed_table() -> None:
    assert lock_scan_lists({"criterion": "masking"}) == ((), ())
    assert lock_scan_lists({"scan": {"exclude": ["b", "a"]}}) == ((), ("a", "b"))
    base = {"schema_version": 2, "scope": [], "decisions": []}
    for bad in ({"scan": []}, {"scan": {"exclude": "gen"}}, {"scan": {"other": []}}):
        with pytest.raises(LockError):
            loads(json.dumps({**base, "config": bad}))
