"""Packs offered by an installed distribution (the `riskrated.standards` entry point group).

Each test builds a tiny distribution in a temp directory and puts it on sys.path, so
importlib.metadata finds it exactly as it finds a pip-installed one."""

from __future__ import annotations

from pathlib import Path

import pytest

from riskrated.standards.model import StandardError
from riskrated.standards.registry import (
    installed_packs,
    known_pack_ids,
    resolve_pack_dir,
    shipped_pack_dir,
    trusted_pack_dir,
)

MARKER = "plugin_was_imported"


def make_dist(
    site: Path, dist: str, module: str, pack_ids: list[str], *, value: str | None = None
) -> Path:
    package = site / module
    (package / "packs").mkdir(parents=True)
    # importing this module would leave a marker: the registry must only locate it
    (package / "__init__.py").write_text(f"import builtins\nbuiltins.{MARKER} = True\n")
    for pid in pack_ids:
        pack = package / "packs" / pid
        pack.mkdir()
        (pack / "pack.yaml").write_text(f"id: {pid}\n")
    info = site / f"{dist}-1.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {dist}\nVersion: 1.0\n")
    (info / "entry_points.txt").write_text(
        f"[riskrated.standards]\nplug = {value or module}\n"
    )
    return package


@pytest.fixture
def site(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "site"
    path.mkdir()
    monkeypatch.syspath_prepend(str(path))
    import builtins

    monkeypatch.delattr(builtins, MARKER, raising=False)
    return path


def test_an_installed_pack_is_found_by_id_but_is_not_a_shipped_pack(site: Path) -> None:
    package = make_dist(site, "rr-extra", "rr_extra", ["extra-std"])
    assert installed_packs()["extra-std"] == package / "packs" / "extra-std"
    assert "extra-std" in known_pack_ids()
    assert resolve_pack_dir("extra-std") == package / "packs" / "extra-std"
    assert trusted_pack_dir("extra-std") == package / "packs" / "extra-std"
    assert shipped_pack_dir("extra-std") is None


def test_finding_a_pack_never_runs_the_installed_package(site: Path) -> None:
    import builtins

    make_dist(site, "rr-extra", "rr_extra", ["extra-std"])
    resolve_pack_dir("extra-std")
    assert not hasattr(builtins, MARKER)


def test_a_directory_in_the_working_directory_cannot_shadow_an_installed_id(
    site: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    package = make_dist(site, "rr-extra", "rr_extra", ["extra-std"])
    work = tmp_path / "work"
    (work / "extra-std").mkdir(parents=True)
    (work / "extra-std" / "pack.yaml").write_text("id: extra-std\n")
    monkeypatch.chdir(work)
    assert resolve_pack_dir("extra-std") == package / "packs" / "extra-std"


def test_an_installed_package_cannot_replace_a_shipped_pack(site: Path) -> None:
    make_dist(site, "rr-extra", "rr_extra", ["nist-ssdf"])
    assert "nist-ssdf" not in installed_packs()
    assert resolve_pack_dir("nist-ssdf") == shipped_pack_dir("nist-ssdf")


def test_two_installed_packages_offering_the_same_id_is_an_error(site: Path) -> None:
    make_dist(site, "rr-one", "rr_one", ["dup-std"])
    make_dist(site, "rr-two", "rr_two", ["dup-std"])
    with pytest.raises(StandardError, match="offered by two installed packages"):
        installed_packs()


@pytest.mark.parametrize("value", ["rr_extra:packs", "rr_extra/../x", "os.path ; import os"])
def test_an_entry_point_that_is_not_a_plain_module_name_is_refused(
    site: Path, value: str
) -> None:
    make_dist(site, "rr-extra", "rr_extra", ["extra-std"], value=value)
    with pytest.raises(StandardError, match="plain module name"):
        installed_packs()


def test_an_entry_point_naming_a_missing_package_is_refused(site: Path) -> None:
    make_dist(site, "rr-extra", "rr_extra", ["extra-std"], value="not_installed_anywhere")
    with pytest.raises(StandardError, match="not an importable package"):
        installed_packs()


def test_an_unknown_owasp_id_says_where_the_owasp_packs_come_from() -> None:
    with pytest.raises(StandardError, match="pip install riskrated-owasp"):
        resolve_pack_dir("owasp-no-such-pack")
    with pytest.raises(StandardError) as err:
        resolve_pack_dir("no-such-pack")
    assert "riskrated-owasp" not in str(err.value)
