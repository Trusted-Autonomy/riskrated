"""What is sent: bounded context with an explicit truncation marker; the secret scanner."""

from __future__ import annotations

import pytest

from riskrated.review.questions import QUESTIONS, TRUNCATION_MARKER, build_context
from riskrated.review.secrets import scan_for_secrets


def ctx(source: str, max_chars: int = 6000, **over: object):
    args: dict[str, object] = {
        "row_id": "R-1", "description": "Money must not move twice.",
        "mitigations": ("idempotency key",), "test_source": source,
        "implementation_paths": ("src/a.py::f", "src/b.py"), "max_chars": max_chars,
    }
    args.update(over)
    return build_context(**args)  # type: ignore[arg-type]


def test_context_holds_only_row_text_test_source_and_implementation_paths() -> None:
    built = ctx("def test_t():\n    assert 1\n")
    assert "RISK ROW: R-1" in built.text and "Money must not move twice." in built.text
    assert "idempotency key" in built.text and "def test_t()" in built.text
    assert "src/a.py, src/b.py" in built.text  # paths only: the symbol part is not sent
    assert "::f" not in built.text
    assert not built.truncated


def test_a_long_test_is_cut_to_the_limit_with_an_explicit_marker_and_recorded() -> None:
    source = "def test_t():\n" + "    assert x == 1\n" * 2000
    built = ctx(source, max_chars=800)
    assert len(built.text) <= 800
    assert built.truncated is True
    assert "[TRUNCATED by riskrated:" in built.text
    assert built.test_chars_total == len(source) and built.test_chars_shown < len(source)
    assert f"{built.test_chars_shown} of {len(source)} characters" in built.text


def test_a_test_that_just_fits_is_not_marked_truncated() -> None:
    head = len(ctx("").text)
    built = ctx("x" * 300, max_chars=head + 300)
    assert not built.truncated and len(built.text) == head + 300
    over = ctx("x" * 301, max_chars=head + 300)
    assert over.truncated and len(over.text) <= head + 300


def test_enormous_row_text_cannot_push_the_context_past_the_limit() -> None:
    built = ctx(
        "def test_t():\n    pass\n", max_chars=600, description="d" * 50_000,
        mitigations=("m" * 50_000,), implementation_paths=tuple(f"p{i}.py" for i in range(500)),
    )
    assert len(built.text) <= 600
    assert built.truncated  # a clipped description is recorded too


def test_marker_text_names_what_was_dropped() -> None:
    assert "{shown}" in TRUNCATION_MARKER and "{total}" in TRUNCATION_MARKER


def test_three_narrow_questions_with_fixed_schemas() -> None:
    assert [q.id for q in QUESTIONS] == ["relevance", "assertion_strength", "would_catch"]
    assert [q.schema.kind for q in QUESTIONS] == ["bool", "choice", "bool"]
    assert QUESTIONS[1].schema.options == (
        "asserts_outcome", "asserts_weak", "no_meaningful_assertion",
    )


# ---- secret scanner (built at runtime so this file holds no credential-shaped literal)

SECRETS = {
    "github-token": "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD",
    "github-fine-grained-token": "github_pat_" + "11ABCDEFG0abcdefghijkl_mnopqrstuv",
    "aws-access-key-id": "AKIA" + "ABCDEFGHIJKLMNOP",
    "api-key-sk": "sk-" + "proj1234567890abcdefghij",
    "private-key-header": "-----BEGIN RSA " + "PRIVATE KEY-----",
    "long-hex-run": "deadbeef" * 5,
    "long-base64-run": "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo" + "xMjM0NTY3ODkw",
}


@pytest.mark.parametrize(("rule", "value"), list(SECRETS.items()))
def test_common_credential_shapes_are_found(rule: str, value: str) -> None:
    found = scan_for_secrets(f"def test_t():\n    token = {value!r}\n")
    assert rule in found


def test_a_high_entropy_token_is_found_but_a_long_identifier_is_not() -> None:
    assert "high-entropy-token" in scan_for_secrets("x = 'q7Zk2Lw9Xv4Bn8Rt3Ym6Hc1Df5Gj0'")
    assert scan_for_secrets("def test_transfer_rejects_negative_amount_twice():\n    pass\n") == []


def test_the_finding_names_the_rule_and_never_echoes_the_secret() -> None:
    found = scan_for_secrets("k = '" + SECRETS["github-token"] + "'")
    assert found and all(SECRETS["github-token"] not in f for f in found)
