"""End-to-end scenarios for Seatwise, driven through the dispatcher only.

    python scenarios/run_scenarios.py --list    one scenario name per line (what riskrated reads)
    python scenarios/run_scenarios.py           run every scenario; exit 1 if any fails

riskrated's `functional:` layer is a manifest layer: it lists these names and checks that the
register cites real ones, but it never runs them. Run them yourself (`demo.sh` does).
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from seatwise.api import Request, handle  # noqa: E402
from seatwise.auth import sign_token  # noqa: E402
from seatwise.entitlements import GRACE_SECONDS  # noqa: E402
from seatwise.models import Account, Notebook, Store  # noqa: E402
from seatwise.webhooks import sign_event  # noqa: E402

NOW = 1_700_000_000
TOKEN_SECRET = b"scenario-token-secret"
WEBHOOK_SECRET = b"scenario-webhook-secret"


def _store() -> Store:
    store = Store(token_secret=TOKEN_SECRET, webhook_secret=WEBHOOK_SECRET)
    store.accounts["acme"] = Account(
        id="acme", plan="team", seat_limit=3, paid_through=NOW + 30 * 86400
    )
    store.accounts["globex"] = Account(id="globex", plan="free")
    store.notebooks["acme-roadmap"] = Notebook("acme-roadmap", "acme", "Roadmap")
    return store


def _auth(account_id: str, expires_at: int = NOW + 600) -> dict[str, str]:
    return {"Authorization": f"Bearer {sign_token(TOKEN_SECRET, account_id, expires_at)}"}


def _seat_event(seats: int) -> dict[str, object]:
    return {"id": "evt-1", "type": "seats.purchased", "account_id": "acme", "seats": seats}


def expired_token_is_refused() -> None:
    store = _store()
    response = handle(store, Request("GET", "/seats", _auth("acme", NOW - 1)), NOW)
    assert response.status == 401, response


def suspended_account_is_locked_out() -> None:
    store = _store()
    store.accounts["acme"].status = "suspended"
    assert handle(store, Request("GET", "/seats", _auth("acme")), NOW).status == 403


def other_tenant_cannot_read_notebook() -> None:
    store = _store()
    own = handle(store, Request("GET", "/notebooks/acme-roadmap", _auth("acme")), NOW)
    other = handle(store, Request("GET", "/notebooks/acme-roadmap", _auth("globex")), NOW)
    assert (own.status, other.status) == (200, 404)


def seat_limit_is_enforced() -> None:
    store = _store()
    first = handle(store, Request("POST", "/seats", _auth("acme"), {"count": 3}), NOW)
    second = handle(store, Request("POST", "/seats", _auth("acme"), {"count": 1}), NOW)
    assert (first.status, second.status) == (200, 409)


def forged_webhook_does_not_grant_seats() -> None:
    store = _store()
    request = Request("POST", "/webhooks/payment", {"X-Signature": "0" * 64}, _seat_event(10))
    assert handle(store, request, NOW).status == 401
    assert store.accounts["acme"].seat_limit == 3


def payment_webhook_grants_seats() -> None:
    store = _store()
    event = _seat_event(2)
    headers = {"X-Signature": sign_event(WEBHOOK_SECRET, event)}
    assert handle(store, Request("POST", "/webhooks/payment", headers, event), NOW).status == 200
    response = handle(store, Request("POST", "/seats", _auth("acme"), {"count": 5}), NOW)
    assert response.status == 200, response


def lapsed_subscription_loses_features() -> None:
    store = _store()
    store.accounts["acme"].paid_through = NOW - GRACE_SECONDS - 3600
    response = handle(store, Request("GET", "/features/sync", _auth("acme")), NOW)
    assert response.body == {"allowed": False}, response


SCENARIOS: dict[str, Callable[[], None]] = {
    fn.__name__: fn
    for fn in (
        expired_token_is_refused,
        suspended_account_is_locked_out,
        other_tenant_cannot_read_notebook,
        seat_limit_is_enforced,
        forged_webhook_does_not_grant_seats,
        payment_webhook_grants_seats,
        lapsed_subscription_loses_features,
    )
}


def main(argv: list[str]) -> int:
    if argv == ["--list"]:
        print("\n".join(SCENARIOS))
        return 0
    failed = 0
    for name, scenario in SCENARIOS.items():
        try:
            scenario()
        except AssertionError as exc:
            failed += 1
            print(f"FAIL {name}: {exc}")
        else:
            print(f"PASS {name}")
    print(f"{len(SCENARIOS) - failed} of {len(SCENARIOS)} scenarios passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
