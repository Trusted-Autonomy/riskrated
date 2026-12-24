"""Cases for `docs.disclosure-policy`."""

from __future__ import annotations

from . import Case

GOOD = "# Security\n\nReport issues to security@corp.test. We reply within 3 days.\n"

POLICY = Case(
    violating=(
        ({"README.md": "# app\n"}, "no SECURITY.md"),
        (
            {"SECURITY.md": "# Security\n\nMail security@corp.test with details.\n"},
            "response or fix timeline",
        ),
        (
            {"SECURITY.md": "# Security\n\nWe respond within 5 days of a report.\n"},
            "reporting contact",
        ),
        (
            {"SECURITY.md": "Mail security@example.com. We reply within 2 days.\n"},
            "reporting contact",
        ),
        ({"src/SECURITY.md": GOOD}, "no SECURITY.md"),
    ),
    clean=(
        {"SECURITY.md": GOOD},
        {
            ".github/SECURITY.md": (
                "Use private vulnerability reporting on the Security tab.\n"
                "We triage within 7 days and aim to fix in 90 days.\n"
            )
        },
        {
            "docs/SECURITY.rst": (
                "Security\n========\n\nWrite to psirt@corp.test. Acknowledged in 48 hours.\n"
            )
        },
    ),
    unsupported={"SECURITY.adoc": "= Security\n\nMail security@corp.test within 3 days.\n"},
    masked=(
        (
            {
                "SECURITY.md": (
                    "# Security\n\n<!-- Mail security@corp.test; we reply within 3 days -->\n"
                )
            },
            "finding",
        ),
    ),
)

CASES = {"docs.disclosure-policy": POLICY}
