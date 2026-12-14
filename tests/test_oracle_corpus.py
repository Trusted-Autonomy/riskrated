"""1a-T9: frozen mutation corpus, standalone oracle, and the package must all agree.

* the committed corpus matches oracle/corpus/MANIFEST.sha256 (cases cannot drift quietly);
* the oracle (stdlib only, never imported by riskrated) gives the recorded verdict per case;
* the package's `rr check coverage|trace` gives the same verdict (exit 0 = green, non-zero = red);
* every non-control case is red on at least one gate; every control case is green on both.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from riskrated.cli import main

ORACLE = Path(__file__).resolve().parent.parent / "oracle"
CORPUS = ORACLE / "corpus"
CASES = sorted(p for p in CORPUS.iterdir() if (p / "case.json").is_file())


def _meta(case: Path) -> dict[str, object]:
    return json.loads((case / "case.json").read_text())  # type: ignore[no-any-return]


def test_corpus_is_not_empty_and_covers_the_failure_families() -> None:
    names = [c.name for c in CASES]
    assert len(names) >= 40
    for prefix in ("ok-", "cov-", "trace-", "reg-", "rec-"):
        assert any(n.startswith(prefix) for n in names), prefix


def test_manifest_matches_committed_files() -> None:
    listed: dict[str, str] = {}
    for line in (CORPUS / "MANIFEST.sha256").read_text().splitlines():
        digest, rel = line.split("  ", 1)
        listed[rel] = digest
    for rel, digest in listed.items():
        path = CORPUS / rel
        body = path.readlink().as_posix().encode() if path.is_symlink() else path.read_bytes()
        assert hashlib.sha256(body).hexdigest() == digest, rel
    present = {
        p.relative_to(CORPUS).as_posix()
        for p in CORPUS.rglob("*")
        if (p.is_file() or p.is_symlink())
        and not {"__pycache__", ".pytest_cache"} & set(p.parts)
        and p.name != "MANIFEST.sha256"
    }
    assert present == set(listed)


def test_oracle_is_standalone_and_small() -> None:
    source = (ORACLE / "check.py").read_text()
    assert "import riskrated" not in source and "from riskrated" not in source
    assert len(source.splitlines()) <= 130
    for line in source.splitlines():
        if line.startswith(("import ", "from ")):
            assert line.split()[1] in {"hashlib", "json", "sys", "pathlib"}


def _oracle(case: Path) -> dict[str, str]:
    out = subprocess.run(
        [sys.executable, str(ORACLE / "check.py"), str(case)],
        capture_output=True, text=True, check=True,
    ).stdout
    return json.loads(out)  # type: ignore[no-any-return]


def _package(case: Path, gate: str, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setenv("PATH", f"{Path(sys.executable).parent}:/usr/bin:/bin")
    monkeypatch.setenv("PYTEST_ADDOPTS", "-p no:cacheprovider")
    code = main(["check", gate, "--config", str(case / "riskrated.toml"), "--root", str(case)])
    return "green" if code == 0 else "red"


@pytest.mark.parametrize("case", CASES, ids=[c.name for c in CASES])
def test_oracle_and_package_agree_with_the_recorded_verdict(
    case: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    expect = _meta(case)["expect"]
    assert _oracle(case) == expect
    package = {gate: _package(case, gate, monkeypatch) for gate in ("coverage", "trace")}
    assert package == expect
    if case.name.startswith("ok-"):
        assert set(expect.values()) == {"green"}  # type: ignore[attr-defined]
    else:
        assert "red" in expect.values()  # type: ignore[attr-defined]
    capsys.readouterr()
