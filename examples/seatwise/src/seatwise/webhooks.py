"""Payment events from the payment provider: signature check, then apply once per event id."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from .entitlements import FEATURES
from .errors import BadRequest, BadSignature
from .models import Store


def sign_event(secret: bytes, event: dict[str, Any]) -> str:
    body = json.dumps(event, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret, body, hashlib.sha256).hexdigest()


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def apply_payment_event(store: Store, event: dict[str, Any], signature: str | None) -> str:
    """Apply a signed event. Returns "applied", "duplicate" or "ignored".

    A replayed event id changes nothing: "seats.purchased" adds seats every time it runs, so
    without the duplicate check a retry from the provider would sell seats twice.
    """
    if not isinstance(signature, str) or not hmac.compare_digest(
        sign_event(store.webhook_secret, event).encode("ascii"), signature.encode("utf-8")
    ):
        raise BadSignature("bad webhook signature")
    event_id = event.get("id")
    if not isinstance(event_id, str) or not event_id:
        raise BadRequest("event has no id")
    if event_id in store.processed_events:
        return "duplicate"
    account = store.accounts.get(str(event.get("account_id")))
    if account is None:
        raise BadRequest("event names an unknown account")
    kind = event.get("type")
    result = "applied"
    if kind == "payment.succeeded":
        period_end = event.get("period_end")
        plan = event.get("plan")
        if not _is_int(period_end) or plan not in FEATURES:
            raise BadRequest("payment.succeeded needs an integer period_end and a known plan")
        account.paid_through = max(account.paid_through or 0, period_end)
        account.plan = plan
    elif kind == "seats.purchased":
        seats = event.get("seats")
        if not _is_int(seats) or seats <= 0:
            raise BadRequest("seats.purchased needs a positive integer seats")
        account.seat_limit += seats
    else:
        result = "ignored"
    store.processed_events.add(event_id)
    return result
