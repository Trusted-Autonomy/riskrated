"""docs/standards-review-appendix.md is generated from the shipped packs and must not go stale."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build_standards_review_appendix.py"
APPENDIX = ROOT / "docs" / "standards-review-appendix.md"


def test_appendix_matches_the_packs() -> None:
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--check"], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr


def test_check_fails_on_a_stale_appendix() -> None:
    original = APPENDIX.read_text(encoding="utf-8")
    try:
        APPENDIX.write_text(original + "\nstale\n", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--check"], capture_output=True, text=True, check=False
        )
    finally:
        APPENDIX.write_text(original, encoding="utf-8")
    assert result.returncode == 1
    assert "stale" in result.stderr


def test_every_clause_of_every_pack_has_a_row() -> None:
    sys.path.insert(0, str(SCRIPT.parent))
    import build_standards_review_appendix as appendix

    text = appendix.build()
    from riskrated.standards.loader import load_pack
    from riskrated.standards.registry import resolve_pack_dir

    for pack_id in appendix.PACK_IDS:
        pack = load_pack(resolve_pack_dir(pack_id))
        assert f"Pack `{pack.id}` version {pack.version}" in text
        for clause in pack.clauses:
            assert f"| {clause.id} |" in text, (pack_id, clause.id)
