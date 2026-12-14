"""Condition-level tracing of real test runs (plan 04, no-waivers mode). Schemas: provisional v1.

See docs/how-it-traces.md (Python) and docs/tracing-a-new-language.md (the per-language seam).
Shared: `runner` (two-run protocol), `gate`/`gap` (verdict, independence pairs), `evidence`/
`context` (run record, verification), `plan` (instrumentation plan types), `mutate`, `report`,
`cli`. Per language: a tracer implementing `seam.TracerSupport` in `langs/<language>.py`, found by
`tracers`. Python's is `langs/python.py` with `rewriter` (behavior-preserving instrumentation) and
`hook/` (probe runtime and pytest plugin, hash-pinned by `hookpin`). `jsonl` is the shared reader
for non-Python runtimes' evidence files.
"""
