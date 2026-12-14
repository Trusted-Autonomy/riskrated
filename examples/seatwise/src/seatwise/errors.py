"""Errors that carry the HTTP status the dispatcher should answer with."""

from __future__ import annotations


class HttpError(Exception):
    status = 500


class BadRequest(HttpError):
    status = 400


class AuthError(HttpError):
    """The caller could not be identified (no token, bad signature, expired)."""

    status = 401


class AccountBlocked(HttpError):
    """The caller is known but the account may not use the service."""

    status = 403


class NotFound(HttpError):
    """Also used for another account's object, so that existence is not revealed."""

    status = 404


class QuotaExceeded(HttpError):
    status = 409


class BadSignature(HttpError):
    status = 401
