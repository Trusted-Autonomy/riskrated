"""One module per language tracer. Each module defines a module-level ``TRACER`` that satisfies
`riskrated.tracing.seam.TracerSupport`; `riskrated.tracing.tracers` imports every module here that
does not start with an underscore the first time a tracer is looked up. Adding a tracer is adding
one module here (plus its runtime files and tests); no shared file changes. A module must import
cleanly when the language's optional dependencies are absent (import them inside the methods).
See docs/tracing-a-new-language.md.
"""
