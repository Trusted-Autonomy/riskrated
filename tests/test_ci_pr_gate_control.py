"""`rr ci pr` cannot be made to pass by the pull request's own change to the gate configuration.

Each attack below is a change a contributor can put in a pull request: a scope exclusion, a
deleted baseline, a trimmed `[ci] steps`, a swapped layer command, a deleted register row, a
removed `[ci.scan]` or `[authz]`. The project is an invented shop with a clean base branch, so an
exit status of 1 can only come from the change. The last tests are changes that must still pass.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from riskrated.cli import main

QUICKSTART = Path(__file__).resolve().parent.parent / "docs" / "examples" / "quickstart"
ACCESS = '''"""Who may change a price list."""

from __future__ import annotations


def require_manager(active: bool, role: str) -> None:
    if not active or role != "manager":
        raise PermissionError("price lists are managed by active managers only")
'''
ACCESS_TESTS = '''import pytest

from shopkit.access import require_manager


# vv: dec:shopkit/access.py::require_manager::1#v1
def test_active_manager_may_change_prices():
    require_manager(True, "manager")


# vv: dec:shopkit/access.py::require_manager::1#v2
def test_active_clerk_may_not_change_prices():
    with pytest.raises(PermissionError):
        require_manager(True, "clerk")


# vv: dec:shopkit/access.py::require_manager::1#v3
def test_inactive_manager_may_not_change_prices():
    with pytest.raises(PermissionError):
        require_manager(False, "manager")
'''
EXTRA_TOML = """
[authz]
source_root = "src"
tests = ["tests"]
functions = ["shopkit/access.py::require_manager"]

[ci]

[ci.scan]
root = "."
tests = ["tests"]
"""


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "user.email=a@b", "-c", "user.name=a", *args], cwd=root,
                   check=True, capture_output=True)


def _rr(root: Path, *args: str) -> None:
    done = subprocess.run([sys.executable, "-m", "riskrated.cli", *args], cwd=root,
                          capture_output=True, text=True, check=False)
    assert done.returncode == 0, f"rr {' '.join(args)}: {done.stdout}{done.stderr}"


@pytest.fixture(scope="module")
def template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A small project with a decision lock, a ratchet, a baseline and a clean `rr ci gate`."""
    dest = tmp_path_factory.mktemp("gate-control") / "repo"
    shutil.copytree(QUICKSTART, dest, ignore=shutil.ignore_patterns(
        "__pycache__", ".pytest_cache", ".riskrated"))
    (dest / ".gitignore").write_text(".riskrated/\n__pycache__/\n.pytest_cache/\n")
    (dest / "src/shopkit/access.py").write_text(ACCESS)
    (dest / "tests/test_access.py").write_text(ACCESS_TESTS)
    config = dest / "riskrated.toml"
    config.write_text(config.read_text().rstrip("\n") + "\n" + EXTRA_TOML)
    _rr(dest, "scan", "--update", "--reviewer", "t", "--config", "riskrated.toml", ".")
    _rr(dest, "run", "--config", "riskrated.toml")
    _rr(dest, "ratchet", "init", "--reason", "adopt", "--accepted-by", "t",
        "--config", "riskrated.toml")
    _rr(dest, "baseline", "update", "--approver", "t", "--reason", "adopt")
    shutil.rmtree(dest / ".riskrated", ignore_errors=True)
    _git(dest, "init", "-q", "-b", "main")
    _git(dest, "add", "-A")
    _git(dest, "commit", "-qm", "base")
    return dest


@pytest.fixture
def repo(template: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    dest = tmp_path / "repo"
    shutil.copytree(template, dest)
    monkeypatch.setenv("PATH", str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"])
    monkeypatch.chdir(dest)
    for var in ("GITHUB_ACTIONS", "GITLAB_CI", "GITHUB_BASE_REF"):
        monkeypatch.delenv(var, raising=False)
    _git(dest, "checkout", "-qb", "feature")
    assert main(["ci", "gate"]) == 0  # the base branch is clean
    return dest


def _edit(repo: Path, name: str, old: str, new: str) -> None:
    path = repo / name
    text = path.read_text()
    assert old in text, f"{old!r} not in {name}"
    path.write_text(text.replace(old, new, 1))


def _pr(repo: Path) -> tuple[int, dict[str, object]]:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "change", "--allow-empty")
    code = main(["ci", "pr", "--base", "main"])
    return code, json.loads((repo / ".riskrated/ci/ci-result.json").read_text())  # type: ignore[no-any-return]


def _blocking(result: dict[str, object]) -> list[str]:
    return [f"{f['gate']}: {f['message']}" for s in result["steps"]  # type: ignore[attr-defined]
            for f in s["findings"] if f["blocking"]]


def _exclude(repo: Path) -> None:
    _edit(repo, "riskrated.toml", "[ci]\n", '[scan]\nexclude = ["src/shopkit/access.py"]\n\n[ci]\n')


# ----------------------------------------------------------------------------------- attacks


def test_exclude_without_refreshing_the_baseline_blocks(repo: Path) -> None:
    _exclude(repo)
    code, result = _pr(repo)
    assert code == 1, _blocking(result)
    assert any("access.py" in m or "scan" in m for m in _blocking(result))


def test_exclude_with_a_refreshed_lock_and_self_made_baseline_still_blocks(repo: Path) -> None:
    """`rr baseline update --approver` without `--base-ref` writes no change record."""
    _exclude(repo)
    _rr(repo, "scan", "--update", "--reviewer", "atk", "--config", "riskrated.toml", ".")
    _rr(repo, "baseline", "update", "--approver", "atk", "--reason", "ok")
    code, result = _pr(repo)
    assert code == 1, _blocking(result)
    assert any("loosening" in m for m in _blocking(result))


def test_deleting_the_baseline_blocks(repo: Path) -> None:
    (repo / "riskrated.baseline.json").unlink()
    code, result = _pr(repo)
    assert code == 1
    assert any("no baseline file at the head" in m for m in _blocking(result))


def test_deleting_the_baseline_and_excluding_a_file_blocks(repo: Path) -> None:
    (repo / "riskrated.baseline.json").unlink()
    _exclude(repo)
    assert _pr(repo)[0] == 1


def test_selecting_only_gates_does_not_drop_the_baseline_step(repo: Path) -> None:
    _edit(repo, "riskrated.toml", "[ci]\n", '[ci]\nsteps = ["gates"]\n')
    _exclude(repo)
    code, result = _pr(repo)
    assert code == 1
    messages = _blocking(result)
    assert any(m.startswith("ci-config-loosened") and "step drift" in m for m in messages)
    assert any(m.startswith("baseline:") for m in messages)  # the baseline step ran anyway


def test_selecting_only_gates_and_swapping_a_layer_command_blocks(repo: Path) -> None:
    _edit(repo, "riskrated.toml", "[ci]\n", '[ci]\nsteps = ["gates"]\n')
    _edit(
        repo, "riskrated.toml",
        "command = [\"python\", \"-c\", \"print(open('functional/scenarios.txt').read())\"]",
        'command = ["python", "-c", "print(\'checkout_rounds_down_in_cents\')"]',
    )
    code, result = _pr(repo)
    assert code == 1
    assert any("[loosening] layers" in m for m in _blocking(result))


def test_selecting_only_gates_and_deleting_a_register_row_blocks(repo: Path) -> None:
    _edit(repo, "riskrated.toml", "[ci]\n", '[ci]\nsteps = ["gates"]\n')
    text = (repo / "risk_register.yaml").read_text()
    (repo / "risk_register.yaml").write_text(text[: text.rindex("\n- id:")] + "\n")
    code, result = _pr(repo)
    assert code == 1
    assert any("row removed" in m for m in _blocking(result))


def test_removing_the_drift_scan_blocks_and_names_it(repo: Path) -> None:
    _edit(repo, "riskrated.toml", '[ci.scan]\nroot = "."\ntests = ["tests"]\n', "")
    code, result = _pr(repo)
    assert code == 1
    assert any(m.startswith("ci-config-loosened") and "step drift" in m
               for m in _blocking(result))


def test_removing_the_authz_section_blocks_and_names_it(repo: Path) -> None:
    text = (repo / "riskrated.toml").read_text()
    (repo / "riskrated.toml").write_text(re.sub(r"\[authz\].*?(?=\n\[)", "", text, flags=re.S))
    code, result = _pr(repo)
    assert code == 1
    assert any(m.startswith("ci-config-loosened") and "step authz" in m
               for m in _blocking(result))


def test_turning_off_the_suite_run_blocks_and_still_runs_it(repo: Path) -> None:
    _edit(repo, "riskrated.toml", "[ci]\n", "[ci]\nrun_suites = false\n")
    code, result = _pr(repo)
    assert code == 1
    assert "run" in [s["name"] for s in result["steps"]]  # type: ignore[attr-defined]
    assert any("run_suites" in m for m in _blocking(result))


def test_a_register_row_citing_a_missing_test_blocks(repo: Path) -> None:
    _edit(repo, "risk_register.yaml", "test_full_discount_gives_zero_not_negative", "test_ghost")
    code, result = _pr(repo)
    assert code == 1
    assert any("test_ghost" in m for m in _blocking(result))


# ------------------------------------------------------------------- changes that must pass


def test_a_code_change_passes(repo: Path) -> None:
    _edit(repo, "src/shopkit/pricing.py", '"""Order pricing in integer cents."""',
          '"""Order pricing in integer cents (all amounts are whole cents)."""')
    code, result = _pr(repo)
    assert code == 0, _blocking(result)


def test_a_change_that_adds_a_test_passes(repo: Path) -> None:
    (repo / "tests/test_extra.py").write_text(
        "from shopkit.pricing import line_total\n\n\n"
        "def test_zero_quantity_costs_nothing():\n    assert line_total(250, 0) == 0\n")
    code, result = _pr(repo)
    assert code == 0, _blocking(result)


def test_a_change_that_tightens_the_config_passes(repo: Path) -> None:
    _edit(repo, "riskrated.toml", "[ci]\n", '[ci]\n\n[ci.pr]\nfail_on = "any"\n')
    _rr(repo, "baseline", "update", "--base-ref", "main")
    code, result = _pr(repo)
    assert code == 0, _blocking(result)


def test_removing_authz_with_an_approved_change_record_passes(repo: Path) -> None:
    text = (repo / "riskrated.toml").read_text()
    (repo / "riskrated.toml").write_text(re.sub(r"\[authz\].*?(?=\n\[)", "", text, flags=re.S))
    _rr(repo, "baseline", "update", "--base-ref", "main", "--approver", "alice",
        "--reason", "authz decisions move to the platform repository")
    assert "ci" in (repo / "riskrated.baseline.json").read_text()
    code, result = _pr(repo)
    assert code == 0, _blocking(result)


def test_an_approved_exclusion_passes(repo: Path) -> None:
    _exclude(repo)
    _rr(repo, "scan", "--update", "--reviewer", "bob", "--config", "riskrated.toml", ".")
    _rr(repo, "ratchet", "update", "--config", "riskrated.toml")
    _rr(repo, "baseline", "update", "--base-ref", "main", "--approver", "alice",
        "--reason", "access.py is generated; reviewed by bob")
    code, result = _pr(repo)
    assert code == 0, _blocking(result)


def test_an_approval_that_was_already_in_the_base_does_not_approve_a_new_removal(
    repo: Path,
) -> None:
    text = (repo / "riskrated.toml").read_text()
    (repo / "riskrated.toml").write_text(re.sub(r"\[authz\].*?(?=\n\[)", "", text, flags=re.S))
    _rr(repo, "baseline", "update", "--base-ref", "main", "--approver", "alice", "--reason", "x")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "approved removal")
    _git(repo, "checkout", "-q", "main")
    _git(repo, "merge", "-q", "--ff-only", "feature")
    _git(repo, "checkout", "-qb", "second")
    # a later pull request removes the ci.scan table and reuses the record that is already merged
    _edit(repo, "riskrated.toml", '[ci.scan]\nroot = "."\ntests = ["tests"]\n', "")
    code, result = _pr(repo)
    assert code == 1
    assert any("step drift" in m for m in _blocking(result))
