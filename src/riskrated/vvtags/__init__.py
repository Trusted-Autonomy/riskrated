"""`rr vv ...`: the Rust workspace `// vv:` tag format, a static cross-check and the exchange.

Modules
-------
grammar    tag scanner and id parser for Rust, TypeScript and Python sources (fail closed)
catalogue  port of the Rust workspace harness's id catalogue (spec ids, plan ids, scope, ancestors)
settings   the `[vv]` table of riskrated.toml (provisional v1)
model      findings, claims and targets
resolve    tag ids -> register rows, requirements, decisions, vectors
reach      static "does this test reach that implementation" (the `rr map` index, no execution)
check      `rr vv check`
exchange   language-neutral harness JSON (`rr-vv-harness/1`), truth tables, `rr vv compare`
report     text / markdown / JSON renderers
cli        argument parsing and exit codes

Nothing here runs the target's tests or imports the target's code.
"""

from __future__ import annotations

SCHEMA_STATUS = "provisional"
