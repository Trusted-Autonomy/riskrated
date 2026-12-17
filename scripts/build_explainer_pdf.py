#!/usr/bin/env python3
"""Build docs/what-is-riskrated.pdf from docs/what-is-riskrated.md (pandoc + weasyprint).

    scripts/build_explainer_pdf.py            rebuild the PDF and its source-hash file
    scripts/build_explainer_pdf.py --check    exit 1 if the PDF is older than the markdown

The PDF is a published artifact (linked from README.md), so it must be rebuilt whenever the
markdown changes. A PDF is not byte-reproducible, so freshness is tracked by
`docs/what-is-riskrated.pdf.sha256`, which holds the SHA-256 of the markdown the PDF was built
from. `tests/test_explainer_pdf.py` and `scripts/build_alpha_bundle.sh` use `--check`.
Needs `pandoc` and `weasyprint` on PATH. Links to other files keep their text only (the PDF
stands alone); the whole explainer is included.
"""

from __future__ import annotations

import hashlib
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_evaluation_pack import CSS, ROOT, run, strip_frontmatter  # noqa: E402

SRC = ROOT / "docs" / "what-is-riskrated.md"
PDF = ROOT / "docs" / "what-is-riskrated.pdf"
STAMP = ROOT / "docs" / "what-is-riskrated.pdf.sha256"
LINK = re.compile(r"(?<!!)\[([^\]]+)\]\(([^)\s]+)\)")


def source_digest() -> str:
    return hashlib.sha256(SRC.read_bytes()).hexdigest()


def is_fresh() -> bool:
    if not (PDF.exists() and STAMP.exists()):
        return False
    return STAMP.read_text(encoding="utf-8").split()[0] == source_digest()


def plain_links(text: str) -> str:
    """Keep absolute links and in-page anchors; a relative link keeps only its label."""

    def sub(m: re.Match[str]) -> str:
        target = m.group(2)
        return m.group(0) if re.match(r"[a-z]+:", target) or target.startswith("#") else m.group(1)

    return LINK.sub(sub, text)


def build() -> None:
    md = plain_links(strip_frontmatter(SRC.read_text(encoding="utf-8")))
    body = run(["pandoc", "-f", "gfm", "-t", "html5", "--wrap=none"], input=md)  # type: ignore[call-overload]
    page = (
        "<!doctype html><html><head><meta charset='utf-8'><title>riskrated</title>"
        f"<style>{CSS}</style></head><body>{body}</body></html>"
    )
    with tempfile.TemporaryDirectory() as tmp:
        html_path = Path(tmp) / "explainer.html"
        html_path.write_text(page, encoding="utf-8")
        run(["weasyprint", str(html_path), str(PDF)])
    STAMP.write_text(f"{source_digest()}  {SRC.name}\n", encoding="utf-8")


def main() -> int:
    if "--check" in sys.argv[1:]:
        if is_fresh():
            return 0
        print(
            f"{PDF.relative_to(ROOT)} is older than {SRC.relative_to(ROOT)}: run "
            "scripts/build_explainer_pdf.py and commit the PDF and its .sha256 file",
            file=sys.stderr,
        )
        return 1
    build()
    print(PDF)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
