"""Report templates are data, not code.

A template is a UTF-8 text file with `{{ name }}` placeholders. Rendering is a single regex
substitution over a fixed, per-document allowlist of names:

- no expressions, filters, includes, attribute access or file reads;
- values are inserted verbatim and never re-scanned, so a value containing `{{ x }}` (say, a
  risk description) cannot inject anything;
- an unknown placeholder, or a template that omits a required one (so a report could silently
  drop its evidence section), is a configuration error (exit 2).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from importlib import resources
from pathlib import Path

from .errors import ConfigError

_PLACEHOLDER = re.compile(r"\{\{ ([a-z][a-z0-9_]*) \}\}")
_MAX_TEMPLATE_BYTES = 1024 * 1024


def load_template(path: Path | None, builtin: str) -> tuple[str, str]:
    """Return (text, origin). `builtin` names a template shipped in riskrated/templates."""
    if path is None:
        text = (resources.files("riskrated") / "templates" / builtin).read_text(encoding="utf-8")
        return text, f"builtin:{builtin}"
    if not path.is_file():
        raise ConfigError(f"template not found: {path}")
    raw = path.read_bytes()
    if len(raw) > _MAX_TEMPLATE_BYTES:
        raise ConfigError(f"template larger than {_MAX_TEMPLATE_BYTES} bytes: {path}")
    try:
        return raw.decode("utf-8"), str(path)
    except UnicodeDecodeError as exc:
        raise ConfigError(f"template is not UTF-8: {path}: {exc}") from exc


def render_template(
    text: str, values: Mapping[str, str], *, required: frozenset[str], origin: str
) -> str:
    used = set(_PLACEHOLDER.findall(text))
    unknown = sorted(used - set(values))
    if unknown:
        raise ConfigError(
            f"template {origin}: unknown placeholder(s): {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(values))})"
        )
    missing = sorted(required - used)
    if missing:
        raise ConfigError(
            f"template {origin}: missing required placeholder(s): {', '.join(missing)}"
        )
    return _PLACEHOLDER.sub(lambda m: values[m.group(1)], text)
