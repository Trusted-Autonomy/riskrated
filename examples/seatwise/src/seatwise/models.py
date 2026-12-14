"""Plain data held by the in-memory store. Times are whole seconds since the epoch."""

from __future__ import annotations

from dataclasses import dataclass, field

ACCOUNT_STATUSES = ("active", "suspended", "closed")


@dataclass
class Account:
    id: str
    status: str = "active"  # active | suspended | closed
    plan: str = "free"  # free | trial | team | business
    seat_limit: int = 1
    seats_used: int = 0
    trial_ends_at: int | None = None
    paid_through: int | None = None


@dataclass(frozen=True)
class Caller:
    """Who a verified token says is calling."""

    account_id: str
    role: str = "member"  # member | support


@dataclass(frozen=True)
class Notebook:
    id: str
    account_id: str
    title: str
    shared_with_support: bool = False


@dataclass
class Store:
    token_secret: bytes
    webhook_secret: bytes
    accounts: dict[str, Account] = field(default_factory=dict)
    notebooks: dict[str, Notebook] = field(default_factory=dict)
    processed_events: set[str] = field(default_factory=set)
