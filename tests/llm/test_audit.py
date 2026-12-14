from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from riskrated.errors import ConfigError
from riskrated.llm.audit import AuditLog


def test_run_id_shape_and_uniqueness(tmp_path: Path) -> None:
    ids = {AuditLog(tmp_path, ".l").run_id for _ in range(20)}
    assert len(ids) == 20
    first = next(iter(ids))
    stamp, _, suffix = first.rpartition("-")
    assert len(suffix) == 6 and int(suffix, 16) >= 0 and stamp.endswith("Z")


def test_dir_is_lazy_and_record_sequences(tmp_path: Path) -> None:
    log = AuditLog(tmp_path, ".riskrated/llm-log", run_id="r1")
    assert not log.dir.exists()
    a = log.record({"label": "Identify Risks!", "b": 1, "a": 2})
    b = log.record({"label": "identify risks!"})
    c = log.record({})
    assert [p.name for p in (a, b, c)] == [
        "001-identify-risks.json", "002-identify-risks.json", "003-request.json",
    ]
    assert log.dir == tmp_path / ".riskrated/llm-log/r1"
    text = a.read_text(encoding="utf-8")
    assert text.index('"a"') < text.index('"b"')


def test_never_overwrites_even_with_gaps(tmp_path: Path) -> None:
    log = AuditLog(tmp_path, "logs", run_id="r")
    log.dir.mkdir(parents=True)
    (log.dir / "002-x.json").write_text("keep")
    p1 = log.record({"label": "x"})
    p2 = log.record({"label": "x"})
    assert (log.dir / "002-x.json").read_text() == "keep"
    assert [p1.name, p2.name] == ["003-x.json", "004-x.json"]


def test_label_cannot_escape_dir(tmp_path: Path) -> None:
    log = AuditLog(tmp_path, "logs", run_id="r")
    path = log.record({"label": "../../evil/../x"})
    assert path.parent == log.dir and "/" not in path.name[1:]


def test_utf8(tmp_path: Path) -> None:
    path = AuditLog(tmp_path, "logs").record({"label": "u", "text": "caf\u00e9"})
    assert "caf\u00e9" in path.read_text(encoding="utf-8")


@pytest.mark.parametrize("bad", ["../x", "a/../../x", "/abs", ""])
def test_rejects_escaping_log_dirs(tmp_path: Path, bad: str) -> None:
    with pytest.raises(ConfigError):
        AuditLog(tmp_path, bad)


def test_symlink_escape_rejected(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    root = tmp_path / "root"
    root.mkdir()
    (root / "logs").symlink_to(outside)
    with pytest.raises(ConfigError):
        AuditLog(root, "logs")


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def test_git_ignored_detection(tmp_path: Path) -> None:
    assert AuditLog(tmp_path, ".riskrated/llm-log").is_git_ignored() in (None, False)
    _git(tmp_path, "init", "-q")
    log = AuditLog(tmp_path, ".riskrated/llm-log")
    assert log.is_git_ignored() is False
    (tmp_path / ".gitignore").write_text(".riskrated/llm-log/\n")
    assert log.is_git_ignored() is True


def test_git_ignored_none_when_not_a_checkout(tmp_path: Path) -> None:
    # tmp_path is outside any repository on CI and dev machines alike
    result = AuditLog(tmp_path, "logs").is_git_ignored()
    assert result is None or result is False
