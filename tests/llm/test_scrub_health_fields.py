"""The scrubber's labelled health and birth-date rule.

Rule: a label word (dob, date of birth, born, mrn, medical record number, patient id, nhs number,
health card, insurance id ...) directly followed by `:`, `=`, `#` or blanks and then a value of
the right shape has its VALUE replaced. The label stays. A label with no such value is left alone.
Names, addresses and diagnoses are not looked for.
"""

from __future__ import annotations

import pytest

from riskrated.llm.egress import scrub


@pytest.mark.parametrize(("text", "kind", "kept"), [
    ("dob: 1990-01-02", "dob", "dob: "),
    ("DOB 2 Jan 1990", "dob", "DOB "),
    ("D.O.B. 02/01/1990", "dob", "D.O.B. "),
    ('"date_of_birth": "02-01-1990",', "dob", '"date_of_birth": "'),
    ("date of birth = March 3, 1985", "dob", "date of birth = "),
    ("born on 1985/03/03", "dob", "born on "),
    ("birth_date: 3rd March 1985", "dob", "birth_date: "),
    ("MRN 00123456", "mrn", "MRN "),
    ("mrn: A1234567", "mrn", "mrn: "),
    ("Medical Record Number: 4455667", "mrn", "Medical Record Number: "),
    ('patient_id = "123456789"', "mrn", 'patient_id = "'),
    ("nhs number = 943 476 5919", "health-id", "nhs number = "),
    ("health card: 1234-567-890", "health-id", "health card: "),
    ("insurance_id: XY123456789", "health-id", "insurance_id: "),
])
def test_labelled_value_is_replaced_and_label_is_kept(text: str, kind: str, kept: str) -> None:
    out, counts = scrub(text)
    assert counts == {kind: 1}
    assert out.startswith(kept) and f"[REDACTED:{kind}]" in out
    assert not any(ch.isdigit() for ch in out.replace("D.O.B.", ""))


@pytest.mark.parametrize("text", [
    "mrn_count = 3",                      # a name that contains the label, value too short
    "# dob handling",                     # the label with no value
    "the dob field is required",
    "dob = None",
    "date of birth: unknown",
    "born in Leeds",                      # `born` without a date
    "patient id missing",
    "mrn: 123",                           # fewer than 5 digits is not an identifier here
    "nhs_number_valid = True",
    "insurance id 12",
    "released 2024-05-06",                # a date with no birth label
    "version = 1990-01-02-rc1",
])
def test_label_without_a_value_of_the_right_shape_is_left_alone(text: str) -> None:
    assert scrub(text) == (text, {})


def test_redaction_never_changes_the_line_count() -> None:
    text = "name = x\ndob: 1990-01-02\nmrn 00123456\nnhs no 9434765919\nend\n"
    out, counts = scrub(text)
    assert out.count("\n") == text.count("\n")
    assert counts == {"dob": 1, "mrn": 1, "health-id": 1}


def test_free_text_personal_data_is_still_not_found() -> None:
    text = "Jane Roe, 12 High Street, was diagnosed with asthma in March 1999."
    assert scrub(text) == (text, {})
