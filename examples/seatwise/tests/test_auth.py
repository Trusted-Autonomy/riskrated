import pytest

from helpers import NOW, TOKEN_SECRET
from seatwise.auth import require_active, sign_token, verify_token
from seatwise.errors import AccountBlocked, AuthError
from seatwise.models import Account

# Not covered on purpose: a token that expires at exactly `now`, and a token whose claims are
# missing or of the wrong type.


def test_valid_token_is_accepted():
    token = sign_token(TOKEN_SECRET, "acct-a", NOW + 60)
    assert verify_token(token, TOKEN_SECRET, NOW).account_id == "acct-a"


def test_expired_token_is_rejected():
    token = sign_token(TOKEN_SECRET, "acct-a", NOW - 1)
    with pytest.raises(AuthError, match="expired"):
        verify_token(token, TOKEN_SECRET, NOW)


def test_tampered_signature_is_rejected():
    token = sign_token(TOKEN_SECRET, "acct-a", NOW + 60)
    payload, _ = token.split(".")
    with pytest.raises(AuthError, match="bad signature"):
        verify_token(f"{payload}.AAAA", TOKEN_SECRET, NOW)


def test_token_signed_with_another_secret_is_rejected():
    token = sign_token(b"someone-else", "acct-a", NOW + 60)
    with pytest.raises(AuthError, match="bad signature"):
        verify_token(token, TOKEN_SECRET, NOW)


def test_malformed_token_is_rejected():
    with pytest.raises(AuthError, match="malformed"):
        verify_token("not-a-token", TOKEN_SECRET, NOW)


# vv: dec:seatwise/auth.py::require_active::1#v1
def test_suspended_account_is_blocked():
    with pytest.raises(AccountBlocked, match="suspended"):
        require_active(Account(id="x", status="suspended"))


# vv: dec:seatwise/auth.py::require_active::1#v2
def test_closed_account_is_blocked():
    with pytest.raises(AccountBlocked, match="closed"):
        require_active(Account(id="x", status="closed"))


# vv: dec:seatwise/auth.py::require_active::1#v3
def test_active_account_passes_the_gate():
    account = Account(id="x")
    assert require_active(account) is account
