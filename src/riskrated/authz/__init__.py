"""`rr authz` / `rr check authz`: do authorization decisions have the vectors tests declare?

See docs/how-it-checks-authz.md. The decision engine (`riskrated.decisions`) derives the
required vectors; this package only identifies authorization decisions, reads the vectors that
tests *declare*, and compares the two.
"""
