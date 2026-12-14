"""1b: the frozen phase 1b corpus, the standalone oracle and the package must all agree.

* the committed corpus matches oracle/corpus_v2/MANIFEST.sha256 (cases cannot drift quietly);
* the oracle (stdlib only, never imported by riskrated) gives the hand-written verdict per case;
* the package's `rr check scoring|profile|requirements|req-links|baseline|report` gives the same
  verdict (exit 0 = green, anything else = red);
* every non-control case is red on exactly the gates its description says, every control is
  green on all of them, and every gate is red on at least one case.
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
CORPUS = ORACLE / "corpus_v2"
CASES = sorted(p for p in CORPUS.iterdir() if (p / "case.json").is_file())
GATES = ("scoring", "profile", "requirements", "req-links", "baseline", "report")


def _meta(case: Path) -> dict[str, object]:
    return json.loads((case / "case.json").read_text())  # type: ignore[no-any-return]


def _expect(case: Path) -> dict[str, str]:
    return _meta(case)["expect"]  # type: ignore[return-value]


def test_corpus_covers_the_failure_families() -> None:
    names = [c.name for c in CASES]
    assert len(names) >= 50
    for prefix in ("ok-", "score-", "loosen-", "record-", "head-baseline-", "base-", "req-",
                   "profile-", "link-", "report-"):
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
        and not {"__pycache__", ".pytest_cache", ".riskrated"} & set(p.parts)
        and p.name != "MANIFEST.sha256"
    }
    assert present == set(listed)


def test_oracle_is_standalone() -> None:
    source = (ORACLE / "check_v2.py").read_text()
    assert "import riskrated" not in source and "from riskrated" not in source
    allowed = {"hashlib", "json", "re", "sys", "tomllib", "datetime", "pathlib"}
    for line in source.splitlines():
        if line.startswith(("import ", "from ")):
            assert line.split()[1] in allowed, line


def test_every_gate_is_red_somewhere_and_green_on_the_controls() -> None:
    for gate in GATES:
        reds = [c.name for c in CASES if _expect(c).get(gate) == "red"]
        assert len(reds) >= 4, (gate, reds)
    for case in CASES:
        if case.name.startswith("ok-"):
            assert set(_expect(case).values()) == {"green"}, case.name
        else:
            assert "red" in _expect(case).values(), case.name


def _oracle(case: Path) -> dict[str, str]:
    out = subprocess.run(
        [sys.executable, str(ORACLE / "check_v2.py"), str(case)],
        capture_output=True, text=True, check=True,
    ).stdout
    return json.loads(out)  # type: ignore[no-any-return]


def _package(case: Path, gate: str) -> str:
    argv = ["check", gate]
    if gate == "baseline":
        argv += ["--base", str(case / "base" / "riskrated.baseline.json")]
    elif gate == "report":
        argv.append(str(case / "report.md"))
    code = main([*argv, "--config", str(case / "riskrated.toml"), "--root", str(case)])
    return "green" if code == 0 else "red"


@pytest.mark.parametrize("case", CASES, ids=[c.name for c in CASES])
def test_oracle_and_package_agree_with_the_recorded_verdict(
    case: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # the cases are frozen outside any git tree: the live commit/fingerprint bindings of a
    # report only apply where git can see the code, and the standalone oracle never runs git
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(CORPUS.resolve()))
    monkeypatch.setenv("PATH", f"{Path(sys.executable).parent}:/usr/bin:/bin")
    monkeypatch.setenv("PYTEST_ADDOPTS", "-p no:cacheprovider")
    for marker in ("CI", "GITHUB_ACTIONS"):
        monkeypatch.delenv(marker, raising=False)
    expect = _expect(case)
    assert _oracle(case) == expect
    package = {gate: _package(case, gate) for gate in expect}
    assert package == expect
    capsys.readouterr()
