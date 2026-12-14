"""Egress scan: a use of an AI processor must be covered by the declaration, or it fails."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from riskrated.datamap.egress import EgressResult, glob_regex, scan_egress

from .conftest import LoadMap, base_map, system, write_source


def scan(root: Path, load_map: LoadMap, raw: dict | None = None) -> EgressResult:
    return scan_egress(root, load_map(raw))


def problems_for(result: EgressResult, fragment: str) -> list[str]:
    return [p for p in result.problems if fragment in p]


def test_declared_use_passes_and_counts(tmp_path: Path, load_map: LoadMap) -> None:
    write_source(tmp_path, "src/support/bot.py", "import example_llm\n")
    result = scan(tmp_path, load_map)
    assert result.passed, result.problems
    assert (result.files_scanned, result.uses) == (1, 1)
    assert not any("support -> example-llm: no use found" in n for n in result.notes)


def test_flow_with_no_code_evidence_is_a_note_not_a_failure(
    tmp_path: Path, load_map: LoadMap
) -> None:
    write_source(tmp_path, "src/support/bot.py", "x = 1\n")
    result = scan(tmp_path, load_map)
    assert result.passed
    assert any("support -> example-llm: no use found" in n for n in result.notes)


@pytest.mark.parametrize(
    "code",
    [
        "import example_llm\n",
        "import example_llm.client as c\n",
        "from example_llm import Client\n",
        "from example_llm.sub import thing\n",
        "import importlib\nm = importlib.import_module('example_llm')\n",
        "m = __import__('example_llm.x')\n",
        "URL = 'https://api.example-llm.com/v1/chat'\n",
    ],
)
def test_each_form_of_use_is_found_and_needs_a_declared_flow(
    code: str, tmp_path: Path, load_map: LoadMap
) -> None:
    write_source(tmp_path, "src/site/page.py", code)  # `site` has no flow to the vendor
    result = scan(tmp_path, load_map)
    assert problems_for(result, "no declared flow site -> example-llm"), code


def test_ledger_importing_a_vendor_is_blocked_until_a_flow_is_declared(
    tmp_path: Path, load_map: LoadMap
) -> None:
    write_source(tmp_path, "src/ledger/report.py", "import example_llm\n")
    result = scan(tmp_path, load_map)
    assert problems_for(result, "src/ledger/report.py:1")
    assert problems_for(result, "no declared flow ledger -> example-llm")


def test_known_ai_sdk_that_no_vendor_declares_fails(tmp_path: Path, load_map: LoadMap) -> None:
    write_source(tmp_path, "src/support/bot.py", "import openai\nfrom google import generativeai\n")
    result = scan(tmp_path, load_map)
    assert len(problems_for(result, "no registered vendor declares")) == 2


def test_known_host_in_a_string_fails(tmp_path: Path, load_map: LoadMap) -> None:
    write_source(tmp_path, "src/support/bot.py", "u = 'https://api.openai.com/v1/x'\n")
    assert problems_for(scan(tmp_path, load_map), "host 'api.openai.com'")


def test_registering_the_vendor_for_a_known_sdk_attributes_the_use_to_it(
    tmp_path: Path, load_map: LoadMap
) -> None:
    raw = base_map()
    raw["vendors"].append({
        "id": "openai", "description": "api", "max_class": "internal", "mnpi_allowed": False,
        "modules": ["openai"], "hosts": ["api.openai.com"],
        "terms": {"retention_days": 30, "training_use": False, "subprocessors_reviewed": True,
                  "region": "us"},
    })
    write_source(tmp_path, "src/support/bot.py", "import openai\n")
    result = scan(tmp_path, load_map, raw)
    assert problems_for(result, "no declared flow support -> openai")
    assert not problems_for(result, "no registered vendor declares")
    raw["flows"].append({"system": "support", "vendor": "openai", "purpose": "x"})
    assert scan(tmp_path, load_map, raw).passed


def test_file_owned_by_no_system_fails_closed(tmp_path: Path, load_map: LoadMap) -> None:
    write_source(tmp_path, "scripts/one_off.py", "import example_llm\n")
    assert problems_for(scan(tmp_path, load_map), "belongs to no system")


def test_file_owned_by_two_systems_needs_a_flow_for_each(
    tmp_path: Path, load_map: LoadMap
) -> None:
    raw = base_map()
    system(raw, "ledger")["paths"].append("src/shared/**")
    system(raw, "support")["paths"].append("src/shared/**")
    write_source(tmp_path, "src/shared/util.py", "import example_llm\n")
    result = scan(tmp_path, load_map, raw)
    assert problems_for(result, "from system ledger")
    assert not problems_for(result, "from system support")


def test_names_that_merely_resemble_a_signature_do_not_match(
    tmp_path: Path, load_map: LoadMap
) -> None:
    write_source(tmp_path, "src/site/a.py", "import example_llm_helpers\nimport my_example_llm\n")
    write_source(tmp_path, "src/site/b.py", "name = 'example_llm'\nnote = 'openai'\n")
    write_source(tmp_path, "src/site/c.py", "u = 'https://notapi.example-llm.com.evil.io/'\n")
    result = scan(tmp_path, load_map)
    assert result.uses == 0 and result.passed


def test_relative_import_of_a_module_named_like_a_vendor_is_ignored(
    tmp_path: Path, load_map: LoadMap
) -> None:
    write_source(tmp_path, "src/site/a.py", "from . import example_llm\nfrom .openai import x\n")
    assert scan(tmp_path, load_map).uses == 0


def test_unparseable_file_fails_closed_even_without_a_signature(
    tmp_path: Path, load_map: LoadMap
) -> None:
    write_source(tmp_path, "src/site/broken.py", "def f(:\n")
    assert problems_for(scan(tmp_path, load_map), "src/site/broken.py: cannot be analysed")


def test_non_literal_dynamic_import_is_a_warning_not_a_failure(
    tmp_path: Path, load_map: LoadMap
) -> None:
    write_source(tmp_path, "src/site/a.py", "import importlib\nimportlib.import_module(name)\n")
    result = scan(tmp_path, load_map)
    assert result.passed
    assert any("a.py:2: dynamic import with a non-literal target" in w for w in result.warnings)


def test_exclude_paths_skip_files_but_are_counted(tmp_path: Path, load_map: LoadMap) -> None:
    raw = base_map()
    raw["exclude_paths"] = ["**/tests/**"]
    write_source(tmp_path, "src/support/tests/test_bot.py", "import openai\n")
    write_source(tmp_path, "src/support/bot.py", "import example_llm\n")
    result = scan(tmp_path, load_map, raw)
    assert result.passed
    assert (result.files_scanned, result.files_excluded) == (1, 1)


def test_vendored_and_cache_directories_are_skipped(tmp_path: Path, load_map: LoadMap) -> None:
    for rel in (".venv/lib/x.py", "node_modules/a/b.py", "src/support/__pycache__/c.py"):
        write_source(tmp_path, rel, "import openai\n")
    assert scan(tmp_path, load_map).files_scanned == 0


def test_symlinks_are_not_followed_and_are_reported(tmp_path: Path, load_map: LoadMap) -> None:
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    write_source(outside, "evil.py", "import openai\n")
    root = tmp_path / "proj"
    write_source(root, "src/site/ok.py", "x = 1\n")
    os.symlink(outside, root / "src" / "linked_dir")
    os.symlink(outside / "evil.py", root / "src" / "site" / "linked.py")
    result = scan(root, load_map)
    assert result.passed and result.files_scanned == 1
    assert any("2 symlink(s) not followed" in n for n in result.notes)


def test_docstring_mention_of_a_host_is_flagged_as_a_known_false_positive(
    tmp_path: Path, load_map: LoadMap
) -> None:
    write_source(tmp_path, "src/support/a.py", '"""Calls api.openai.com for drafts."""\n')
    assert problems_for(scan(tmp_path, load_map), "host 'api.openai.com'")


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        ("src/ledger/**", "src/ledger/a/b.py", True),
        ("src/ledger/**", "src/ledgerx/a.py", False),
        ("**/tests/**", "tests/a.py", True),
        ("**/tests/**", "src/x/tests/a.py", True),
        ("**/tests/**", "src/x/contests/a.py", False),
        ("src/*.py", "src/a.py", True),
        ("src/*.py", "src/sub/a.py", False),
        ("src/a?.py", "src/ab.py", True),
        ("src/a.py", "src/axpy", False),
    ],
)
def test_glob_semantics(pattern: str, path: str, expected: bool) -> None:
    assert bool(glob_regex(pattern).match(path)) is expected
