"""Seat accounting against the purchased limit."""

from __future__ import annotations

from .errors import BadRequest, QuotaExceeded
from .models import Account


def consume_seats(account: Account, requested: int) -> int:
    """Take `requested` seats; return how many remain. Taking exactly the rest is allowed."""
    if isinstance(requested, bool) or not isinstance(requested, int) or requested <= 0:
        raise BadRequest("seat count must be a positive integer")
    if account.seats_used + requested > account.seat_limit:
        raise QuotaExceeded("not enough seats")
    account.seats_used += requested
    return account.seat_limit - account.seats_used


def release_seats(account: Account, count: int) -> int:
    """Give seats back; you cannot release more than are in use."""
    if isinstance(count, bool) or not isinstance(count, int) or count <= 0:
        raise BadRequest("seat count must be a positive integer")
    if count > account.seats_used:
        raise BadRequest("cannot release more seats than are in use")
    account.seats_used -= count
    return account.seat_limit - account.seats_used
