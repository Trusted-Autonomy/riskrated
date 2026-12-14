"""The personal-data scrubber: what it redacts, what it must leave alone, and that it composes with
the secret scrubber and the draft pipeline (counts, line numbers, the quote check).

Every value is synthetic: example.com addresses, 555 phone numbers, reserved test card numbers,
IBANs and SSNs from public documentation, and public DNS addresses.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from riskrated.draft.cli import main as draft_main
from riskrated.draft.facts import build_facts
from riskrated.draft.model import (
    CodeRef,
    DraftBatch,
    RiskDraft,
    SourceQuote,
    SuggestedRating,
)
from riskrated.draft.prompts import build_identify
from riskrated.draft.runplan import identify_requests, plan_run, resolve_limits
from riskrated.draft.validate import validate_batch
from riskrated.draft_limits import DraftLimits
from riskrated.llm.egress import (
    path_allowed,
    scrub,
    scrub_personal,
    scrub_secrets,
    withheld_reason,
)


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("alice.smith+orders@example.com", "email"),
        ("bob_99@mail.example.co.uk", "email"),
        ("+44 20 7946 0958", "phone"),
        ("+49 151 1234567", "phone"),
        ("+15551234567", "phone"),
        ("(555) 123-4567", "phone"),
        ("555-123-4567", "phone"),
        ("555.123.4567", "phone"),
        ("1-555-123-4567", "phone"),
        ("020 7946 0958", "phone"),
        ("07700 900123", "phone"),
        ("06 12 34 56 78", "phone"),
        ("4111111111111111", "card"),
        ("4111 1111 1111 1111", "card"),
        ("5555-5555-5555-4444", "card"),
        ("378282246310005", "card"),
        ("3782 822463 10005", "card"),
        ("6011111111111117", "card"),
        ("DE89370400440532013000", "iban"),
        ("DE89 3704 0044 0532 0130 00", "iban"),
        ("GB82WEST12345698765432", "iban"),
        ("NL91 ABNA 0417 1643 00", "iban"),
        ("123-45-6789", "ssn"),
        ("8.8.8.8", "ip"),
        ("52.1.2.3", "ip"),
    ],
)
def test_each_kind_is_redacted_with_its_typed_placeholder(value: str, kind: str) -> None:
    out, counts = scrub_personal(f'x = "{value}"  # note')
    assert out == f'x = "[REDACTED:{kind}]"  # note'
    assert counts == {kind: 1}


@pytest.mark.parametrize(
    "value",
    [
        "4111111111111112",  # 16 digits, fails Luhn
        "4111 1111 1111 1112",
        "378282246310006",
        "1700000000001",  # 13-digit epoch milliseconds: no card issuer digit
        "DE89370400440532013001",  # right shape, mod 97 fails
        "GB82WEST12345698765433",
        "XX89370400440532013000",  # a country that has no IBAN
        "DE8937040044053201300",  # right country, wrong length
        "2024-01-15",
        "2024-01-15 10:30:00",
        "01-15-2024",
        "00 00 00 00 00 00",  # a byte dump
        "1 2 3 4 5 6 7 8 9 10",
        "123456789",  # nine digits, no separator, no plus
        "+1234",  # too few digits for a phone number
        "192.168.1.5",  # private
        "10.0.0.1",
        "127.0.0.1",
        "169.254.10.10",  # link-local
        "203.0.113.9",  # documentation
        "198.51.100.7",
        "192.0.2.1",
        "0.0.0.0",
        "256.1.1.1",  # not an address
        "01.02.03.04",  # leading zeros
    ],
)
def test_a_value_that_fails_its_check_is_not_redacted(value: str) -> None:
    text = f'x = "{value}"'
    assert scrub_personal(text) == (text, {})


@pytest.mark.parametrize(
    "line",
    [
        'version = "1.2.3.4"',
        '__version__ = "52.1.2.3"',
        "release: 52.1.2.3",
        "build 52.1.2.3",
        "tag=52.1.2.3",
        "v52.1.2.3",
        "see v 52.1.2.3 notes",
        "requests==52.1.2.3",
        "pkg>=52.1.2.3",
        "pkg@52.1.2.3",
        "^52.1.2.3",
        "lib.52.1.2.3.so",  # inside a dotted name
        "52.1.2.3.4",  # five parts
        "pip install lodash@4.17.21",
        "1.2.3",
        "3.14159265",
    ],
)
def test_version_strings_are_not_taken_for_addresses(line: str) -> None:
    assert scrub_personal(line) == (line, {})


def test_ids_hashes_and_code_are_untouched() -> None:
    code = "\n".join([
        "import a.b.c.d",
        "from riskrated.llm.egress import scrub",
        'uuid = "123e4567-e89b-12d3-a456-426614174000"',
        'nil = "00000000-0000-0000-0000-000000000000"',
        'sha = "3f786850e387550fdab836ed7e6dc881de23001b"',
        'md5 = "d41d8cd98f00b204e9800998ecf8427e"',
        'digits = "12345678901234567890123456789012"',
        "logo = 'logo@2x.png'",
        "@pytest.mark.parametrize('a', [1])",
        "ts = 1700000000000",
        "x = foo(1, 2, 3) + 4",
        "ratio = 12.345.6",
        "route = '/users/123/orders/456'",
    ])
    assert scrub_personal(code) == (code, {})


def test_a_hex_hash_with_a_digit_run_is_not_read_as_a_card() -> None:
    # 16 digits inside a longer hex string: the neighbours are word characters
    text = "sha = 'abcdef4111111111111111abcdef'"
    assert scrub_personal(text) == (text, {})


def test_scrubbing_twice_equals_scrubbing_once() -> None:
    text = "\n".join([
        "mail alice@example.com, call +44 20 7946 0958 or (555) 123-4567",
        "card 4111 1111 1111 1111 iban DE89 3704 0044 0532 0130 00 ssn 123-45-6789",
        "ip 8.8.8.8 and AKIAIOSFODNN7EXAMPLE and password = 'hunter2hunter2'",
    ])
    once = scrub(text)
    assert once[1]  # something was redacted
    twice = scrub(once[0])
    assert twice == (once[0], {})


def test_counts_are_reported_per_kind_and_add_up() -> None:
    text = "\n".join([
        "a@example.com b@example.com c@example.com",
        "+44 20 7946 0958 and 555-123-4567",
        "4111111111111111",
        "DE89370400440532013000",
        "123-45-6789 8.8.4.4",
    ])
    out, counts = scrub_personal(text)
    assert counts == {"email": 3, "phone": 2, "card": 1, "iban": 1, "ssn": 1, "ip": 1}
    for kind, n in counts.items():
        assert out.count(f"[REDACTED:{kind}]") == n


def test_a_secret_and_personal_data_on_one_line_are_both_redacted() -> None:
    line = 'conn = "postgres://app:s3cretpass9@db.example.com/x"; owner = "alice@example.com"; ' \
           'token = "AKIAIOSFODNN7EXAMPLE"; call = "+44 20 7946 0958"'
    out, counts = scrub(line)
    assert counts == {"url-password": 1, "email": 1, "aws-access-key": 1, "phone": 1}
    for leaked in ("s3cretpass9", "alice@example.com", "AKIAIOSFODNN7EXAMPLE", "7946 0958"):
        assert leaked not in out
    assert "postgres://app:[REDACTED:url-password]@db.example.com/x" in out
    assert scrub_secrets(line)[1] == {"url-password": 1, "aws-access-key": 1}


def test_a_secret_with_an_email_shaped_value_is_a_secret_not_two_hits() -> None:
    out, counts = scrub('password = "alice@example.com"')
    assert counts == {"credential": 1}
    assert out == 'password = "[REDACTED:credential]"'


def test_redaction_never_changes_the_line_count_or_the_other_lines() -> None:
    lines = [
        "def f():",
        '    mail = "alice@example.com"',
        '    tel = "+44 20 7946 0958"',
        "",
        '    card = "4111 1111 1111 1111"',
        "    return 1",
    ]
    for ending in ("\n", "\r\n"):
        text = ending.join(lines) + ending
        for keep in (False, True):
            out, _ = scrub(text, keep_lines=keep)
            assert out.count("\n") == text.count("\n")
            out_lines = out.split(ending)
            assert len(out_lines) == len(lines) + 1
            assert out_lines[0] == lines[0] and out_lines[5] == lines[5]
            assert out_lines[3] == ""


def test_a_phone_never_spans_lines() -> None:
    text = "555\n123\n4567\n+44\n20 7946 0958"
    assert scrub_personal(text) == (text, {})


def test_personal_data_never_withholds_a_file() -> None:
    many = "\n".join(f"u{i}@example.com" for i in range(30))
    assert scrub(many)[1] == {"email": 30}
    assert withheld_reason(many) is None


# ---- through the draft pipeline

BILLING = (
    "def notify(user):\n"
    '    send("alice@example.com", "receipt")\n'
    '    card = "4111 1111 1111 1111"\n'
    '    key = "AKIAIOSFODNN7EXAMPLE"\n'
    "    return user\n"
)
ORIGINAL_MAIL = "alice@example.com"
ORIGINAL_CARD = "4111 1111 1111 1111"


def _tree(tmp_path: Path) -> Path:
    path = tmp_path / "app" / "billing.py"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(BILLING, encoding="utf-8")
    return tmp_path


def _plan(root: Path):  # type: ignore[no-untyped-def]
    facts = build_facts(root)
    limits = resolve_limits(DraftLimits(), max_input_chars=60000, take_all=True)
    plan = plan_run(
        facts, root, components=["app"], clause_keys=(),
        allowed=lambda rel: path_allowed(rel, ("app/**",)), limits=limits,
    )
    return facts, plan


def test_the_request_holds_placeholders_and_reports_counts_by_kind(tmp_path: Path) -> None:
    facts, plan = _plan(_tree(tmp_path))
    [request] = identify_requests(plan, "app", ())
    built = build_identify(facts, request, plan.segmented)
    [sent] = built.files
    assert sent.redactions == {"aws-access-key": 1, "card": 1, "email": 1}
    text = json.dumps([m.content for m in built.messages])
    assert ORIGINAL_MAIL not in text and ORIGINAL_CARD not in text
    assert "[REDACTED:email]" in text and "[REDACTED:card]" in text
    assert plan.segmented["app/billing.py"].lines_total == len(BILLING.splitlines())


def _validate(root: Path, quote: str):  # type: ignore[no-untyped-def]
    facts = build_facts(root)
    draft = RiskDraft(
        title="Receipts go to a stored address",
        outcome="personal-data-exposure",
        domain="SEC",
        domain_reason="Personal data leaves the system.",
        mechanism="notify sends a receipt.",
        damage="A person's address is shown to others.",
        implementation=(CodeRef("app/billing.py", "notify"),),
        quotes=(SourceQuote("app/billing.py", quote),),
        suggested=SuggestedRating("I3", 2, "Needs a misdirected receipt."),
        clause_keys=(),
        covering_tests=(),
        confidence="medium",
    )
    return validate_batch(DraftBatch(drafts=(replace(draft),)), facts, root)


def test_a_quote_of_scrubbed_text_resolves_and_a_quote_of_the_original_value_does_not(
    tmp_path: Path,
) -> None:
    root = _tree(tmp_path)
    ok = _validate(root, 'send("[REDACTED:email]", "receipt")')
    assert [q.line for q in ok.accepted[0].quotes] == [2]
    for original in (f'send("{ORIGINAL_MAIL}", "receipt")', f'card = "{ORIGINAL_CARD}"'):
        bad = _validate(root, original)
        assert not bad.accepted
        assert "not found in app/billing.py" in bad.rejected[0].reasons[0]


def test_dry_run_counts_redactions_and_never_prints_the_value(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _tree(tmp_path)
    assert draft_main(["run", str(root), "--provider", "file", "--responses", str(root),
                       "--allow", "app/**", "--component", "app", "--all", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "send app/billing.py lines 1-5  (redacted: aws-access-key 1, card 1, email 1)" in out
    assert ORIGINAL_MAIL not in out and ORIGINAL_CARD not in out
