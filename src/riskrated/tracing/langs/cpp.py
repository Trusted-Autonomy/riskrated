"""The C++ tracer: source-level probes, the project's own build and test commands, a pinned runtime.

All of it lives in `_cfamily`; this module only names the language. See docs/languages.md section 4.
"""

from __future__ import annotations

from riskrated.tracing.langs._cfamily import CFamilyTracer


class CppTracer(CFamilyTracer):
    language = "cpp"
    tracer_id = "cpp-probe-v1"
    cpp = True


TRACER = CppTracer()
