"""The scan-evidence block of `rr report`. Appears only when `[scans]` is configured."""

from __future__ import annotations

from datetime import UTC, date, datetime

from ..config import Config
from ..register import Register
from .check import evaluate, render_table, unexpected_lines


def scan_report_block(config: Config, register: Register, now: datetime | None = None) -> str:
    """Markdown for the report: the scan table and every scan gap (stale and expired included).

    Reads scan records and git state only; it runs no scanner. A record that cannot be read is an
    error (exit 2), like everywhere else, not a line in the report."""
    settings = config.scans
    if settings is None:
        return ""
    as_of: date = (now or datetime.now(UTC)).astimezone(UTC).date()
    result = evaluate(config, register.rows, as_of=as_of)
    lines = [
        f"**Scan evidence** (`[scans]` is configured; records read from `{settings.dir}/`, "
        f"as of {as_of}):",
        "",
    ]
    if result.statuses:
        lines += ["```", render_table(result), "```", ""]
    else:
        lines += ["No scan is cited by the register or declared in `[[scans.scan]]`.", ""]
    if result.gaps:
        lines.append(f"{len(result.gaps)} scan gap(s):")
        lines.append("")
        lines.extend(f"- {gap.render()}" for gap in result.gaps)
    else:
        lines.append("No scan gaps: every expected scan has a current, versioned record and no "
                     "new findings above the baseline.")
    extra = unexpected_lines(result)
    if extra:
        lines += ["", *(f"- {text}" for text in extra)]
    lines += [
        "",
        "*A scan record says a tool was run and what it printed. It does not show the tool was "
        "configured well, that its findings were triaged correctly, or that the report was not "
        "altered before it was recorded.*",
    ]
    return "\n".join(lines)
