#!/usr/bin/env python3
"""Build one PDF that explains what riskrated is and is not, and how to use it.

    scripts/build_evaluation_pack.py [OUT.pdf]        default: dist-alpha/riskrated-evaluation-pack.pdf

Needs `pandoc` and `weasyprint` on PATH. The text is the markdown files in this repository. Page 1 is the front of
docs/what-is-riskrated.md (everything before its `<!-- pdf-front-ends -->` marker), page 2 is the contents, and each
chapter follows. The PDF carries no licence terms, install steps or feedback instructions: those belong to the bundle.
Links between chapters become links inside the PDF; a link to a file that is not a chapter keeps its text only.
"""

from __future__ import annotations

import datetime
import html
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FRONT_END = "<!-- pdf-front-ends -->"

# (key, source, title)
CHAPTERS = [
    ("what", "docs/what-is-riskrated.md", "Using riskrated, and the details"),
    ("start", "docs/start-here.md", "Start here"),
    ("guide", "docs/usage-guide.md", "Usage guide"),
    ("privacy", "docs/privacy.md", "Personal-data checks"),
    ("standards", "docs/standards-and-choices.md", "Standards and choices"),
    ("datamap", "docs/data-map.md", "Data map"),
]
BY_FILE = {Path(src).name: key for key, src, _t in CHAPTERS}
TITLES = {key: title for key, _s, title in CHAPTERS}

# Sections left out of the PDF: (chapter key, heading regex). Each runs to the next heading of the same or higher level.
DROP = [
    ("start", r"## Where to read next"),
    ("guide", r"### 5\.5 "),
]

CSS = """
@page { size: A4; margin: 20mm 17mm 20mm 17mm;
  @bottom-center { content: "riskrated   |   page " counter(page); font: 8pt sans-serif; color: #666; } }
body { font: 10pt/1.4 -apple-system, "Helvetica Neue", Helvetica, Arial, sans-serif; color: #111; }
section.doc > h1:first-child, section.contents > h1 { page-break-before: always; }
h1 { font-size: 20pt; margin: 0 0 8mm; border-bottom: 1px solid #999; padding-bottom: 2mm; }
h2 { font-size: 14pt; margin: 8mm 0 3mm; page-break-after: avoid; }
h3 { font-size: 11.5pt; margin: 6mm 0 2mm; page-break-after: avoid; }
h4 { font-size: 10.5pt; page-break-after: avoid; }
p, li { orphans: 3; widows: 3; }
code { font: 8.6pt Menlo, Consolas, monospace; background: #f1f1f1; padding: 0 1px; overflow-wrap: break-word; }
pre { font: 8pt/1.3 Menlo, Consolas, monospace; background: #f4f4f4; border: 1px solid #ddd; padding: 2.5mm;
  white-space: pre-wrap; overflow-wrap: anywhere; page-break-inside: avoid; }
pre code { background: none; padding: 0; font-size: inherit; }
table { border-collapse: collapse; width: 100%; margin: 3mm 0; font-size: 8.6pt; page-break-inside: auto; }
tr { page-break-inside: avoid; }
th, td { border: 1px solid #bbb; padding: 1.5mm 2mm; vertical-align: top; overflow-wrap: break-word; text-align: left; }
th { background: #eee; }
a { color: #0b4f9c; text-decoration: none; }
blockquote { margin: 3mm 0; padding-left: 4mm; border-left: 3px solid #ccc; color: #333; }
.cover h1 { font-size: 24pt; margin-top: 4mm; }
.cover .sub { font-size: 11pt; color: #444; margin: -4mm 0 5mm; }
.cover blockquote { border: 1px solid #999; border-left: 1px solid #999; background: #fafafa; padding: 3mm 4mm; color: #111; }
.cover h2 { font-size: 13pt; margin: 6mm 0 2mm; }
.toc li { list-style: none; margin: 2.5mm 0; font-size: 11pt; }
.toc ul { padding-left: 0; }
.toc a::after { content: leader('.') target-counter(attr(href), page); }
"""


def run(cmd: list[str], **kw: object) -> str:
    done = subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)  # type: ignore[call-overload]
    return done.stdout


def version() -> str:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]


def strip_frontmatter(text: str) -> str:
    return re.sub(r"\A---\n.*?\n---\n", "", text, count=1, flags=re.S)


def drop_section(text: str, heading: str) -> str:
    """Remove the section whose heading line matches `heading`, up to the next heading of the same or higher level."""
    lines = text.split("\n")
    out: list[str] = []
    skipping = False
    level = 0
    for line in lines:
        m = re.match(r"(#+) ", line)
        if skipping and m and len(m.group(1)) <= level:
            skipping = False
        if not skipping and m and re.match(heading, line):
            skipping, level = True, len(m.group(1))
        if not skipping:
            out.append(line)
    return "\n".join(out)


LINK = re.compile(r"(?<!!)\[([^\]]+)\]\(([^)\s]+)\)")


def rewrite_links(text: str) -> str:
    """Links to another chapter point inside the PDF, other relative links keep only their text."""

    def sub(m: re.Match[str]) -> str:
        label, target = m.group(1), m.group(2)
        if re.match(r"[a-z]+:", target) or target.startswith("#"):
            return m.group(0)
        path = target.split("#", 1)[0]
        name = Path(path).name
        if name in BY_FILE and not path.startswith(("examples/", "../tests/")):
            key = BY_FILE[name]
            if label.endswith(".md"):
                label = TITLES[key]
            return f"[{label}](#doc-{key})"
        return label

    return LINK.sub(sub, text)


def to_html(md: str, prefix: str) -> str:
    return run(["pandoc", "-f", "gfm", "-t", "html5", f"--id-prefix={prefix}-", "--wrap=none"], input=md)  # type: ignore[call-overload]


def source(src: str) -> str:
    return strip_frontmatter((ROOT / src).read_text(encoding="utf-8"))


def cover(ver: str) -> str:
    front = source("docs/what-is-riskrated.md").split(FRONT_END, 1)[0].strip() + "\n"
    rendered = to_html(rewrite_links(front), "front")
    sub = f'<p class="sub">Version {ver} (alpha), {datetime.date.today().isoformat()}</p>'
    rendered = rendered.replace("</h1>", "</h1>" + sub, 1)
    return f'<section class="cover">\n{rendered}\n</section>\n'


def contents() -> str:
    rows = "".join(f'<li><a href="#doc-{k}">{html.escape(t)}</a></li>' for k, _s, t in CHAPTERS)
    return f'<section class="contents"><h1>Contents</h1><ul class="toc">{rows}</ul></section>'


def chapter(key: str, src: str, title: str) -> str:
    text = source(src)
    if key == "what":
        text = f"# {title}\n\n" + text.split(FRONT_END, 1)[1].strip() + "\n"
    for k, heading in DROP:
        if k == key:
            text = drop_section(text, heading)
    return f'<section class="doc" id="doc-{key}">\n{to_html(rewrite_links(text), key)}\n</section>\n'


def main() -> int:
    ver = version()
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "dist-alpha" / "riskrated-evaluation-pack.pdf"
    out.parent.mkdir(parents=True, exist_ok=True)
    body = [cover(ver), contents()] + [chapter(k, s, t) for k, s, t in CHAPTERS]
    page = f"<!doctype html><html><head><meta charset='utf-8'><title>riskrated</title><style>{CSS}</style></head><body>{''.join(body)}</body></html>"
    with tempfile.TemporaryDirectory() as tmp:
        html_path = Path(tmp) / "pack.html"
        html_path.write_text(page, encoding="utf-8")
        run(["weasyprint", str(html_path), str(out)])
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
