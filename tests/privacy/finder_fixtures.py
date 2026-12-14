"""Labelled source fixtures for the candidate finder.

The fixture files live under `fixtures/finder/` with a `.fixture` suffix so that the linter and the
test collector leave them alone (one is deliberately not valid Python). `materialize` copies the
tree to a directory with the suffix removed, which is what the finder reads. Every value in them is
synthetic: example.com addresses, 555 numbers, reserved test names.
"""

from __future__ import annotations

import shutil
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures" / "finder"

# path -> [(line, name, kind, category)]: exactly what the finder must list for the fixture tree.
# Each entry was labelled by hand from the fixture source, then compared with the output.
EXPECTED: dict[str, list[tuple[int, str, str, str]]] = {
    "native/Account.cs": [
        (5, "Iban", "field", "financial"),
        (7, "PhoneNumber", "field", "contact"),
        (8, "_street", "field", "contact"),
        (12, "PhoneNumber", "log-call", "contact"),
    ],
    "native/User.java": [
        (6, "emailAddress", "field", "contact"),
        (7, "phones", "field", "contact"),
        (11, "firstName", "field", "identity"),
        (12, "emailAddress", "field", "contact"),
        (17, "emailAddress", "log-call", "contact"),
    ],
    "native/record.c": [
        (4, "email", "field", "contact"),
        (5, "surname", "field", "identity"),
        (7, "longitude", "field", "location"),
        (11, "surname", "log-call", "identity"),
    ],
    "native/record.cpp": [
        (5, "date_of_birth", "field", "date-of-birth"),
        (10, "date_of_birth", "log-call", "date-of-birth"),
    ],
    "native/user.go": [
        (6, "Email", "field", "contact"),
        (7, "FirstName", "field", "identity"),
        (9, "Salary", "field", "financial"),
        (12, "email", "field", "contact"),
        (13, "postcode", "field", "contact"),
        (14, "email", "log-call", "contact"),
    ],
    "native/user.rs": [
        (2, "email", "field", "contact"),
        (3, "last_name", "field", "identity"),
        (8, "phone", "field", "contact"),
        (9, "ssn", "field", "government-id"),
        (11, "email", "log-call", "contact"),
        (12, "latitude", "log-call", "location"),
    ],
    "python/customer.py": [
        (10, "email_address", "field", "contact"),
        (11, "emailAddress", "field", "contact"),
        (14, "address_of_function", "field", "contact"),
        (15, "phone", "field", "contact"),
        (19, "first_name", "field", "identity"),
        (19, "ip_address", "field", "online-id"),
        (19, "surname", "field", "identity"),
        (20, "date_of_birth", "key", "date-of-birth"),
        (20, "email", "key", "contact"),
        (21, "postcode", "key", "contact"),
        (22, "email_address", "key", "contact"),
        (23, "username", "field", "identity"),
        (24, "first_name", "log-call", "identity"),
        (25, "email_address", "log-call", "contact"),
        (26, "phone", "log-call", "contact"),
        (32, "email", "field", "contact"),
    ],
    "python/orm.py": [
        (6, "surname", "field", "identity"),
        (7, "full_name", "column", "identity"),
        (11, "iban", "column", "financial"),
    ],
    "sql/001_init.sql": [
        (4, "full_name", "column", "identity"),
        (5, "email_address", "column", "contact"),
        (6, "diagnosis_code", "column", "health"),
        (11, "date_of_birth", "column", "date-of-birth"),
        (11, "mobile", "column", "contact"),
    ],
    "web/payload.json": [
        (3, "email", "key", "contact"),
        (5, "iban", "key", "financial"),
    ],
    "web/profile.ts": [
        (2, "firstName", "field", "identity"),
        (3, "emailAddress", "field", "contact"),
        (5, "dob", "field", "date-of-birth"),
        (8, "phone", "field", "contact"),
        (8, "postcode", "key", "contact"),
        (9, "ipAddress", "field", "online-id"),
        (13, "email", "field", "contact"),
        (14, "surname", "field", "identity"),
        (15, "emailAddress", "log-call", "contact"),
        (16, "phone", "log-call", "contact"),
    ],
}

# Names in the fixtures that must NOT be listed (the token rule: whole words, not substrings).
NEGATIVE_NAMES = ("emailer", "Emailer", "mailbox")

# Labelled by hand and known to be wrong, so the fixture counts stay honest:
#   false positive: `address_of_function` is a function-ish name, listed because `address` is a word
#   missed:         rust `lat` (not a name rule), and the e-mail address written inside the
#                   free-text string in python/customer.py (the scan reads names, not values)
FALSE_POSITIVES = {("python/customer.py", 14, "address_of_function")}


def materialize(dst: Path) -> Path:
    """Copy the fixture tree to `dst` with the `.fixture` suffix removed."""
    for source in sorted(FIXTURES.rglob("*.fixture")):
        target = dst / source.relative_to(FIXTURES).with_suffix("")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    return dst


def write(root: Path, rel: str, text: str | bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text, encoding="utf-8")
    return path
