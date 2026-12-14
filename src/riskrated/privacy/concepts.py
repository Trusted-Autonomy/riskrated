"""The regime-neutral vocabulary shared by the checks, the regime profiles and the test patterns.

A regime profile may enable any subset of CONCEPTS. Rights are open strings (a regime may name a
right riskrated has no test pattern for); KNOWN_RIGHTS are the ones a pattern pack can scaffold.
"""

from __future__ import annotations

CONCEPTS: tuple[str, ...] = (
    "legal_basis",            # a recorded basis for processing, with a pointer to the decision
    "purpose_limitation",     # data used only for a declared purpose
    "retention_limit",        # a declared retention period
    "processor_agreement",    # a contract reference for each outside processor
    "cross_border_transfer",  # data leaves an allowed region only with a recorded mechanism
    "impact_assessment",      # a recorded assessment for high-risk processing
    "special_categories",     # a stricter set of data categories
    "rights",                 # data subject rights the system must honour (see KNOWN_RIGHTS)
    "consent_withdrawal",     # where consent is the basis, withdrawal stops processing
    "breach_notification",    # a notification deadline
    "security_measures",      # appropriate technical measures (judgment, not machine-checked)
    "records_of_processing",  # a record of what is processed (the data map itself)
)

KNOWN_RIGHTS: tuple[str, ...] = (
    "access", "erasure", "portability", "rectification", "objection", "restriction", "opt-out",
)

PERSONAL_DATA_VALUES: tuple[str, ...] = ("yes", "no", "unknown")

# Where personal data can land inside a system (a `locations` entry). `email` is a message sent
# to the person; data sent to an outside processor is a data-map flow, not a location.
LOCATION_KINDS: tuple[str, ...] = (
    "database", "log", "cache", "file", "queue", "backup", "search-index", "analytics", "email",
    "other",
)
# Kinds that usually outlive the record they copy, so they must say how long they keep it.
OWN_RETENTION_KINDS: tuple[str, ...] = (
    "log", "cache", "queue", "backup", "search-index", "analytics",
)
