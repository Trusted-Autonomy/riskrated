"""Bearer-token verification and the account status gate."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

from .errors import AccountBlocked, AuthError
from .models import Account, Caller


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _mac(secret: bytes, payload_part: str) -> str:
    return _b64(hmac.new(secret, payload_part.encode("ascii"), hashlib.sha256).digest())


def sign_token(secret: bytes, account_id: str, expires_at: int, role: str = "member") -> str:
    claims = {"sub": account_id, "exp": expires_at, "role": role}
    payload_part = _b64(json.dumps(claims, sort_keys=True).encode("utf-8"))
    return f"{payload_part}.{_mac(secret, payload_part)}"


def parse_bearer(header: str | None) -> str:
    """The token from an `Authorization: Bearer <token>` header."""
    if header is None or not header.startswith("Bearer "):
        raise AuthError("missing bearer token")
    return header[len("Bearer "):]


def verify_token(token: str, secret: bytes, now: int) -> Caller:
    """Check shape, signature and expiry; return who the token says is calling."""
    if not token or token.count(".") != 1:
        raise AuthError("malformed token")
    payload_part, signature_part = token.split(".")
    try:
        expected = _mac(secret, payload_part)
    except UnicodeEncodeError as exc:
        raise AuthError("malformed token") from exc
    if not hmac.compare_digest(expected.encode("ascii"), signature_part.encode("utf-8")):
        raise AuthError("bad signature")
    try:
        claims = json.loads(_unb64(payload_part))
    except ValueError as exc:
        raise AuthError("malformed token") from exc
    if not isinstance(claims, dict):
        raise AuthError("malformed token")
    subject = claims.get("sub")
    expires_at = claims.get("exp")
    if not isinstance(subject, str) or not isinstance(expires_at, int) or isinstance(
        expires_at, bool
    ):
        raise AuthError("incomplete claims")
    if expires_at <= now:
        raise AuthError("token expired")
    return Caller(account_id=subject, role=str(claims.get("role", "member")))


def require_active(account: Account | None) -> Account:
    """Suspended and closed accounts are refused even with a valid token."""
    if account is None:
        raise AuthError("unknown account")
    if account.status == "suspended" or account.status == "closed":
        raise AccountBlocked(f"account is {account.status}")
    return account
