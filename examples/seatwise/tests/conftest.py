"""Shared fixtures: a store with two accounts and a fixed clock."""

from __future__ import annotations

import pytest

from helpers import NOW, TOKEN_SECRET, WEBHOOK_SECRET
from seatwise.models import Account, Notebook, Store


@pytest.fixture
def store() -> Store:
    s = Store(token_secret=TOKEN_SECRET, webhook_secret=WEBHOOK_SECRET)
    s.accounts["acct-a"] = Account(
        id="acct-a", plan="team", seat_limit=5, seats_used=0, paid_through=NOW + 30 * 86400
    )
    s.accounts["acct-b"] = Account(id="acct-b", plan="free", seat_limit=1)
    s.notebooks["nb-a"] = Notebook(id="nb-a", account_id="acct-a", title="A's plans")
    s.notebooks["nb-shared"] = Notebook(
        id="nb-shared", account_id="acct-a", title="Shared", shared_with_support=True
    )
    return s
