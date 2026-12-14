"""The template engine, the spec-field schema, the pack loader and the pack registry."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml

from riskrated.errors import RiskratedError
from riskrated.patterns.loader import load_pattern_pack, parse_pattern_pack
from riskrated.patterns.registry import SHIPPED_ROOT, Registry, config_pack_dirs
from riskrated.patterns.render import py_literal, render
from riskrated.patterns.schema import PatternError

from .helpers import PACK, run_rr

# --- render ----------------------------------------------------------------------------------


def test_values_loops_and_conditions() -> None:
    text = (
        "name=@@a.name@@\n#@ for x in items\n- @@x@@\n#@ endfor\n"
        "#@ if flag\nyes\n#@ endif\n#@ if not flag\nno\n#@ endif\n"
    )
    scope = {"a": {"name": "n"}, "items": ["p", "q"], "flag": False}
    assert render(text, scope, "t") == "name=n\n- p\n- q\nno\n"


def test_formats_json_and_python_literals() -> None:
    scope = {"s": 'a"b', "d": {"k": [1, None, True]}}
    assert render("@@s|json@@", scope, "t") == '"a\\"b"'
    assert render("@@d|py@@", scope, "t") == py_literal(scope["d"])
    assert eval(py_literal(scope["d"])) == scope["d"]  # noqa: S307  (our own literal)


def test_upper_format_gives_stable_row_ids_and_rejects_other_filters() -> None:
    scope = {"right": "opt-out", "system": "crm_db"}
    assert render("RR-@@right|upper@@-@@system|upper@@", scope, "t") == "RR-OPT-OUT-CRM_DB"
    assert render("@@n|upper@@", {"n": 7}, "t") == "7"


def test_inserted_values_are_never_rescanned() -> None:
    assert render("@@v@@", {"v": "@@secret@@ #@ if x"}, "t") == "@@secret@@ #@ if x"


@pytest.mark.parametrize(
    ("template", "message"),
    [
        ("a\n@@nope@@\n", "t:2"),
        ("#@ if x\nno end\n", "t:1"),
        ("#@ endif\n", "t:1"),
        ("#@ for x in y\n", "t:1"),
        ("#@ for x y\n#@ endfor\n", "t:1"),
        ("@@v|rot13@@", "t:1"),
    ],
)
def test_template_errors_name_the_template_and_line(template: str, message: str) -> None:
    with pytest.raises(PatternError) as err:
        render(template, {"v": 1, "x": True, "y": []}, "t")
    assert message in str(err.value)


# --- pack loading ----------------------------------------------------------------------------


def _copy_pack(tmp_path: Path) -> Path:
    dest = tmp_path / "pack"
    shutil.copytree(SHIPPED_ROOT / PACK, dest)
    return dest


def _edit_pack(directory: Path, mutate) -> None:  # type: ignore[no-untyped-def]
    path = directory / "pack.yaml"
    raw = yaml.safe_load(path.read_text())
    mutate(raw)
    path.write_text(yaml.safe_dump(raw, sort_keys=False))


def test_the_shipped_pack_loads_and_proves_its_own_example() -> None:
    pack = load_pattern_pack(SHIPPED_ROOT / PACK)
    assert pack.id == PACK and pack.status == "unreviewed-draft"
    assert pack.tests_output.path.startswith("test_rr_pattern_")
    assert pack.non_claims  # a pack must say what it does not prove


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda r: r.update(status="verified"), "status"),
        (lambda r: r.update(surprise=1), "surprise"),
        (lambda r: r.update(non_claims=[]), "non_claims"),
        (lambda r: r.update(schema="other"), "schema"),
        (lambda r: r["outputs"].append({**r["outputs"][0], "path": "../escape.py"}), "path"),
        (lambda r: r["outputs"][0].update(template="templates/absent.tmpl"), "absent.tmpl"),
        (lambda r: r["outputs"][0].update(role="wild"), "role"),
        (lambda r: r["spec_fields"][0].update(type="blob"), "type"),
        (lambda r: r.update(id="Bad Id"), "slug"),
    ],
)
def test_a_malformed_pack_is_rejected_with_the_file_named(
    tmp_path: Path,
    mutate,
    message: str,  # type: ignore[no-untyped-def]
) -> None:
    pack_dir = _copy_pack(tmp_path)
    _edit_pack(pack_dir, mutate)
    with pytest.raises(PatternError) as err:
        load_pattern_pack(pack_dir)
    assert message in str(err.value) and str(pack_dir) in str(err.value)


def test_a_template_naming_an_unknown_value_fails_when_the_pack_is_loaded(tmp_path: Path) -> None:
    pack_dir = _copy_pack(tmp_path)
    tmpl = pack_dir / "templates" / "proposals.yaml.tmpl"
    tmpl.write_text(tmpl.read_text() + "x: @@spec.not_a_field@@\n")
    with pytest.raises(PatternError) as err:
        load_pattern_pack(pack_dir)
    assert "not_a_field" in str(err.value) and "proposals.yaml.tmpl" in str(err.value)


def test_a_pack_without_a_directory_or_pack_yaml_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(RiskratedError) as err:
        parse_pattern_pack(tmp_path / "missing")
    assert "pack.yaml" in str(err.value) and "file not found" in str(err.value)


# --- registry and configuration ----------------------------------------------------------------


def test_an_extra_pack_dir_cannot_shadow_a_shipped_pack(tmp_path: Path) -> None:
    pack_dir = _copy_pack(tmp_path)  # same id as the shipped pack
    with pytest.raises(PatternError) as err:
        Registry([pack_dir])
    assert "shipped pattern pack" in str(err.value)


def test_two_extra_packs_with_one_id_are_an_error(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    for d in (a, b):
        shutil.copytree(SHIPPED_ROOT / PACK, d)
        _edit_pack(d, lambda r: r.update(id="mine"))
    with pytest.raises(PatternError) as err:
        Registry([a, b])
    assert "declared by both" in str(err.value)


def test_pack_dirs_from_riskrated_toml_add_packs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    extra = tmp_path / "packs" / "mine"
    shutil.copytree(SHIPPED_ROOT / PACK, extra)
    _edit_pack(extra, lambda r: r.update(id="mine"))
    example = extra / "templates" / "spec.example.yaml"
    example.write_text(example.read_text().replace(f"pattern: {PACK}", "pattern: mine"))
    config = tmp_path / "riskrated.toml"
    config.write_text('[patterns]\npack_dirs = ["packs/mine"]\n')
    assert run_rr("pattern", "--config", str(config), "list") == 0
    out = capsys.readouterr().out
    assert "mine  0.1.0" in out and PACK in out


def test_the_patterns_table_is_strict(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    config = tmp_path / "riskrated.toml"
    config.write_text('[patterns]\npack_dir = ["x"]\n')
    assert run_rr("pattern", "--config", str(config), "list") == 2
    err = capsys.readouterr().err
    assert "unknown key(s): pack_dir" in err and str(config) in err
    with pytest.raises(PatternError):
        config_pack_dirs(tmp_path / "absent.toml", required=True)
    assert config_pack_dirs(tmp_path / "absent.toml", required=False) == []


def test_a_pack_dir_without_pack_yaml_is_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "empty").mkdir()
    assert run_rr("pattern", "--pack-dir", str(tmp_path / "empty"), "list") == 2
    assert "has no pack.yaml" in capsys.readouterr().err
