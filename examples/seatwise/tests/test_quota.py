import pytest

from seatwise.errors import BadRequest, QuotaExceeded
from seatwise.models import Account
from seatwise.quota import consume_seats, release_seats

# Not covered on purpose: a non-integer or boolean count, and releasing more than are in use.


def test_consume_within_limit():
    account = Account(id="x", seat_limit=5)
    assert consume_seats(account, 2) == 3
    assert account.seats_used == 2


def test_consume_exactly_the_limit_is_allowed():
    account = Account(id="x", seat_limit=5, seats_used=3)
    assert consume_seats(account, 2) == 0


def test_one_over_the_limit_is_rejected_and_changes_nothing():
    account = Account(id="x", seat_limit=5, seats_used=3)
    with pytest.raises(QuotaExceeded):
        consume_seats(account, 3)
    assert account.seats_used == 3


def test_zero_seats_is_rejected():
    with pytest.raises(BadRequest):
        consume_seats(Account(id="x", seat_limit=5), 0)


def test_negative_seats_is_rejected():
    account = Account(id="x", seat_limit=5, seats_used=2)
    with pytest.raises(BadRequest):
        consume_seats(account, -1)
    assert account.seats_used == 2


def test_release_gives_seats_back():
    account = Account(id="x", seat_limit=5, seats_used=3)
    assert release_seats(account, 2) == 4
