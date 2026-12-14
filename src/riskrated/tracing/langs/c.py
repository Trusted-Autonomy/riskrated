"""The C tracer: source-level probes, the project's own build and test commands, a pinned C runtime.

All of it lives in `_cfamily`; this module only names the language. See docs/languages.md section 4.
"""

from __future__ import annotations

from riskrated.tracing.langs._cfamily import CFamilyTracer


class CTracer(CFamilyTracer):
    language = "c"
    tracer_id = "c-probe-v1"
    cpp = False


TRACER = CTracer()
