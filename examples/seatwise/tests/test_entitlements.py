from helpers import NOW
from seatwise.entitlements import GRACE_SECONDS, can_use_feature
from seatwise.models import Account

# Not covered on purpose (see the README gap demo): a paid plan inside the grace window, the
# exact second the grace window ends, a trial with no end date, and a paid plan with no
# `paid_through`. `rr check authz` lists the last two as uncovered conditions; no gate sees
# the boundary itself (see "What the gates cannot see" in the README).


def test_free_plan_has_notes_only():
    account = Account(id="x", plan="free")
    assert can_use_feature(account, "notes", NOW)
    assert not can_use_feature(account, "sync", NOW)


# vv: dec:seatwise/entitlements.py::can_use_feature::1#v1
# vv: dec:seatwise/entitlements.py::plan_is_current::2#v1
def test_current_team_plan_can_sync():
    account = Account(id="x", plan="team", paid_through=NOW + 86400)
    assert can_use_feature(account, "sync", NOW)


# vv: dec:seatwise/entitlements.py::can_use_feature::1#v2
# vv: dec:seatwise/entitlements.py::plan_is_current::2#v2
def test_team_plan_long_after_grace_is_denied():
    account = Account(id="x", plan="team", paid_through=NOW - GRACE_SECONDS - 86400)
    assert not can_use_feature(account, "sync", NOW)


# vv: dec:seatwise/entitlements.py::plan_is_current::1#v1
def test_running_trial_has_team_features():
    account = Account(id="x", plan="trial", trial_ends_at=NOW + 3600)
    assert can_use_feature(account, "export", NOW)


# vv: dec:seatwise/entitlements.py::plan_is_current::1#v2
def test_ended_trial_is_denied():
    account = Account(id="x", plan="trial", trial_ends_at=NOW - 3600)
    assert not can_use_feature(account, "export", NOW)


# vv: dec:seatwise/entitlements.py::can_use_feature::1#v3
def test_feature_not_in_plan_is_denied():
    account = Account(id="x", plan="team", paid_through=NOW + 86400)
    assert not can_use_feature(account, "audit-log", NOW)


def test_suspended_account_has_no_features():
    account = Account(id="x", status="suspended", plan="team", paid_through=NOW + 86400)
    assert not can_use_feature(account, "sync", NOW)
