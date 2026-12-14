"""Register -> severity-banded markdown tables (port of the first adopter's register renderer)."""

from __future__ import annotations

from .bands import BANDS
from .register import Row

COLUMNS = ["ID", "Risk", "L", "I", "Score", "Current coverage", "Residual"]


def _num(value: int | None) -> str:
    return "" if value is None else str(value)


def _coverage_cell(row: Row) -> str:
    return "; ".join(row.mitigations) if row.mitigations else "None"


def _row_to_markdown(row: Row) -> str:
    cells = [
        row.id,
        row.description,
        _num(row.likelihood),
        _num(row.impact),
        str(row.score),
        _coverage_cell(row),
        row.status or "",
    ]
    # Markdown table cells can't contain literal pipe characters.
    cells = [cell.replace("|", "\\|") for cell in cells]
    return "| " + " | ".join(cells) + " |"


def render_markdown(rows: tuple[Row, ...]) -> str:
    """Banded and ordered highest-to-lowest severity, score descending within each band."""
    lines: list[str] = []
    for band_name, low, high in BANDS:
        band_rows = [row for row in rows if low <= row.score <= high]
        if not band_rows:
            continue
        band_rows = sorted(band_rows, key=lambda r: r.score, reverse=True)
        lines.append(f"### {band_name}")
        lines.append("")
        lines.append("| " + " | ".join(COLUMNS) + " |")
        lines.append("|" + "|".join(["---"] * len(COLUMNS)) + "|")
        for row in band_rows:
            lines.append(_row_to_markdown(row))
        lines.append("")
    return "\n".join(lines)


def render_provisional(rows: tuple[Row, ...]) -> str:
    """The provisional rows as their own table. They have no score and are not banded."""
    lines = [
        "### Provisional rows (model drafted, not evidence, excluded from every gate)",
        "",
        "| ID | Domain | Risk |",
        "|---|---|---|",
    ]
    for row in rows:
        cells = [row.id, row.domain or "", row.description]
        # one line per row, and no literal pipes, so model text cannot break the table
        cells = [" ".join(c.split()).replace("|", "\\|") for c in cells]
        lines.append("| " + " | ".join(cells) + " |")
    lines.append("")
    return "\n".join(lines)
