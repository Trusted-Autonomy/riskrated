"""Advisory test-quality review (`rr review`). Provisional v1.

An aid for auditors, never a gate and never evidence. It asks narrow, typed questions about
whether a cited test appears to check what the risk row says, and records the answers in a
sidecar file. Nothing in a gate reads that sidecar (docs/review.md, docs/future/
test-quality-model-advice.md rules 1 to 6).

This package `__init__` must import nothing: `config` imports `review.settings`, and that
import must not pull the model-facing modules into the gate path.
"""
