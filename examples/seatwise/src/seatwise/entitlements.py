"""Which features a plan includes, and whether the plan is still current."""

from __future__ import annotations

from .models import Account

GRACE_SECONDS = 7 * 24 * 3600

FEATURES: dict[str, frozenset[str]] = {
    "free": frozenset({"notes"}),
    "trial": frozenset({"notes", "sync", "export"}),
    "team": frozenset({"notes", "sync", "export"}),
    "business": frozenset({"notes", "sync", "export", "audit-log"}),
}


def plan_is_current(account: Account, now: int) -> bool:
    """Free never lapses. A trial ends at `trial_ends_at` (that second is already over). A paid
    plan keeps working until `paid_through` plus the grace window, inclusive."""
    if account.plan == "free":
        return True
    if account.plan == "trial":
        return account.trial_ends_at is not None and now < account.trial_ends_at
    return account.paid_through is not None and now <= account.paid_through + GRACE_SECONDS


def can_use_feature(account: Account, feature: str, now: int) -> bool:
    if account.status != "active":
        return False
    return feature in FEATURES.get(account.plan, frozenset()) and plan_is_current(account, now)
