"""Hostile pack and plan files: an alias bomb, deep nesting, a recursive alias, mixed key types and
a pack id that is a path must each end in a clean refusal (exit 2 for a pack), never a hang, a
traceback or a write outside the output directory."""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

import pytest

from riskrated.cli import main as rr_main
from riskrated.standards.loader import PACK_FILE, load_pack
from riskrated.standards.registry import resolve_pack_dir, shipped_pack_dir
from riskrated.standards.yamlio import YamlError, parse_strict_yaml

from .conftest import Data, clause_of

BOMB_SECONDS = 5.0


def _bomb(levels: int = 8) -> str:
    """Ten-fold fan-out per level: 10**levels leaves from a few hundred bytes."""
    lines = ["a0: &a0 [" + ",".join(["0"] * 10) + "]"]
    for i in range(1, levels):
        lines.append(f"a{i}: &a{i} [" + ",".join([f"*a{i - 1}"] * 10) + "]")
    return "\n".join(lines) + "\n"


def test_an_alias_bomb_is_refused_quickly(tmp_path: Path) -> None:
    path = tmp_path / "bomb.yaml"
    start = time.monotonic()
    with pytest.raises(YamlError, match="alias|expand|nodes"):
        parse_strict_yaml(path, _bomb().encode())
    assert time.monotonic() - start < BOMB_SECONDS


def test_a_pack_that_is_an_alias_bomb_exits_2(
    pack_copy: Callable[..., Path], capsys: pytest.CaptureFixture[str]
) -> None:
    dest = pack_copy()
    (dest / PACK_FILE).write_text(_bomb(), encoding="utf-8")
    start = time.monotonic()
    assert rr_main(["check", "standard", str(dest)]) == 2
    assert time.monotonic() - start < BOMB_SECONDS
    assert "Traceback" not in capsys.readouterr().err


def test_a_plan_that_is_an_alias_bomb_does_not_pass_check(tmp_path: Path) -> None:
    from riskrated.plan.check import check_plan

    plan = tmp_path / "riskrated.plan.yaml"
    plan.write_text(_bomb(), encoding="utf-8")
    start = time.monotonic()
    verdict = check_plan(plan)
    assert time.monotonic() - start < BOMB_SECONDS
    assert not verdict.passed


def test_deep_nesting_is_a_yaml_error_not_a_recursion_crash(tmp_path: Path) -> None:
    deep = "[" * 20000 + "]" * 20000 + "\n"
    with pytest.raises(YamlError):
        parse_strict_yaml(tmp_path / "deep.yaml", deep.encode())


def test_a_recursive_alias_is_a_yaml_error(tmp_path: Path) -> None:
    with pytest.raises(YamlError):
        parse_strict_yaml(tmp_path / "loop.yaml", b"a: &x [*x]\n")


def test_an_int_key_next_to_a_string_key_exits_2(
    pack_copy: Callable[..., Path], capsys: pytest.CaptureFixture[str]
) -> None:
    """Sorting `{1: .., "id": ..}` for the hash raised a bare TypeError."""

    def edit(cons: Data) -> None:
        clause_of(cons, "PW.8.2")["mappings"][0][1] = "stray"

    dest = pack_copy(edit_cons=edit)
    assert rr_main(["check", "standard", str(dest)]) == 2
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
    assert "keys must be plain strings" in captured.out + captured.err


def test_a_pack_id_that_is_a_path_is_refused(
    pack_copy: Callable[..., Path], capsys: pytest.CaptureFixture[str]
) -> None:
    def edit_pack(d: Data) -> None:
        d["id"] = "../../escape"

    def edit_cons(d: Data) -> None:
        d["pack"] = "../../escape"

    dest = pack_copy(edit_pack=edit_pack, edit_cons=edit_cons)
    assert rr_main(["check", "standard", str(dest)]) == 1  # a finding: the pack is invalid
    captured = capsys.readouterr()
    assert "slug" in captured.out + captured.err


def test_a_shipped_pack_id_beats_a_directory_of_the_same_name_in_the_cwd(
    pack_copy: Callable[..., Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    forged = pack_copy()
    work = tmp_path / "cwd"
    work.mkdir()
    (work / "nist-ssdf").symlink_to(forged, target_is_directory=True)
    monkeypatch.chdir(work)
    shipped = shipped_pack_dir("nist-ssdf")
    assert shipped is not None
    assert resolve_pack_dir("nist-ssdf") == shipped
    assert load_pack(resolve_pack_dir("nist-ssdf")).path == shipped


def test_only_a_slug_resolves_as_a_shipped_pack() -> None:
    assert shipped_pack_dir("./nist-ssdf") is None
    assert shipped_pack_dir("../packs/nist-ssdf") is None
    assert shipped_pack_dir("/tmp") is None
