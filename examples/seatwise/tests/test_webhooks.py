import pytest

from helpers import NOW, WEBHOOK_SECRET
from seatwise.errors import BadSignature
from seatwise.webhooks import apply_payment_event, sign_event

# Not covered on purpose: the same event id delivered twice (idempotent replay), an event for an
# unknown account, and an event with no id.


def _event(**fields):
    event = {"id": "evt-1", "type": "seats.purchased", "account_id": "acct-a", "seats": 3}
    event.update(fields)
    return event


def test_valid_signature_applies_the_event(store):
    event = _event()
    result = apply_payment_event(store, event, sign_event(WEBHOOK_SECRET, event))
    assert result == "applied"
    assert store.accounts["acct-a"].seat_limit == 8


def test_payment_succeeded_extends_paid_through(store):
    event = _event(
        id="evt-2", type="payment.succeeded", plan="business", period_end=NOW + 90 * 86400
    )
    apply_payment_event(store, event, sign_event(WEBHOOK_SECRET, event))
    assert store.accounts["acct-a"].plan == "business"
    assert store.accounts["acct-a"].paid_through == NOW + 90 * 86400


def test_bad_signature_is_rejected_and_nothing_changes(store):
    with pytest.raises(BadSignature):
        apply_payment_event(store, _event(), "0" * 64)
    assert store.accounts["acct-a"].seat_limit == 5
    assert store.processed_events == set()


def test_missing_signature_is_rejected(store):
    with pytest.raises(BadSignature):
        apply_payment_event(store, _event(), None)
