"""docs/what-is-riskrated.pdf is published, so it must be rebuilt whenever the markdown changes."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build_explainer_pdf.py"
spec = importlib.util.spec_from_file_location("build_explainer_pdf", SCRIPT)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
sys.modules["build_explainer_pdf"] = mod
spec.loader.exec_module(mod)


def test_pdf_was_built_from_the_current_markdown() -> None:
    assert mod.is_fresh(), (
        "docs/what-is-riskrated.md changed since the PDF was built: "
        "run scripts/build_explainer_pdf.py and commit the PDF and its .sha256 file"
    )
