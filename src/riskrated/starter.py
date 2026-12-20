"""The smallest working `riskrated.toml` and register, and the hints that quote them.

`rr init` writes these files; the loaders quote the matching piece when one is missing, so the
message says exactly what to add.
"""

from __future__ import annotations

SCHEMA_SNIPPET = "schema_version = 1"

REGISTER_SNIPPET = '[register]\npath = "risk_register.yaml"\nformat = "legacy-v0"'

LAYER_SNIPPET = '[[layers]]\nname = "verification"\nprefix = "pytest:"\nkind = "pytest"'

ROW_SNIPPET = """\
- id: EX-01
  domain: EX
  description: >-
    Replace this with a risk in your project: what goes wrong and who is hurt.
  likelihood: 2
  impact: 3
  score: 6
  status: open"""

MINIMAL_TOML = (
    f"# Minimal riskrated configuration. Unknown keys are errors.\n{SCHEMA_SNIPPET}\n\n"
    f"{REGISTER_SNIPPET}\n\n# Rows scoring min_score or more must cite evidence in every layer.\n"
    f"[gate]\nmin_score = 12\n\n{LAYER_SNIPPET}\n"
)

MINIMAL_REGISTER = (
    "# Risk register (legacy-v0). One row per risk; `score` is likelihood x impact.\n"
    "# A row at or above [gate].min_score must cite a test in `covering_tests`, for example\n"
    "#   covering_tests:\n#     - pytest:tests/test_x.py::test_y\n"
    f"{ROW_SNIPPET}\n"
)


def indent(snippet: str) -> str:
    return "\n".join(f"    {line}" if line else "" for line in snippet.splitlines())


def add_hint(what: str, snippet: str, where: str) -> str:
    """`what` is missing: say where to add `snippet`, and mention `rr init`."""
    return (
        f"{what}; add this to {where}:\n{indent(snippet)}\n"
        "(or run `rr init` in a new project to write a working minimal setup)"
    )
