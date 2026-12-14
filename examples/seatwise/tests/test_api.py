from helpers import NOW, TOKEN_SECRET, WEBHOOK_SECRET
from seatwise.api import ROUTES, Request, handle, match_route
from seatwise.auth import sign_token
from seatwise.webhooks import sign_event


def _auth(account_id="acct-a", role="member"):
    return {"Authorization": f"Bearer {sign_token(TOKEN_SECRET, account_id, NOW + 60, role)}"}


def test_every_route_string_matches_its_own_path():
    for route in ROUTES:
        method, path = route.split(" ", 1)
        assert match_route(method, path.replace("{name}", "sync").replace("{id}", "nb-a"))


def test_get_seats(store):
    response = handle(store, Request("GET", "/seats", _auth()), NOW)
    assert (response.status, response.body) == (200, {"seat_limit": 5, "seats_used": 0})


def test_get_seats_without_a_token_is_401(store):
    assert handle(store, Request("GET", "/seats"), NOW).status == 401


def test_post_seats_over_the_limit_is_409(store):
    response = handle(store, Request("POST", "/seats", _auth(), {"count": 6}), NOW)
    assert response.status == 409


def test_post_seats_without_a_count_is_400(store):
    assert handle(store, Request("POST", "/seats", _auth(), {}), NOW).status == 400


def test_suspended_account_is_403(store):
    store.accounts["acct-a"].status = "suspended"
    assert handle(store, Request("GET", "/seats", _auth()), NOW).status == 403


def test_feature_route_reports_entitlement(store):
    allowed = handle(store, Request("GET", "/features/sync", _auth()), NOW)
    denied = handle(store, Request("GET", "/features/audit-log", _auth()), NOW)
    assert (allowed.body, denied.body) == ({"allowed": True}, {"allowed": False})


def test_other_tenants_notebook_is_404(store):
    response = handle(store, Request("GET", "/notebooks/nb-a", _auth("acct-b")), NOW)
    assert response.status == 404


def test_payment_webhook_with_valid_signature(store):
    event = {"id": "evt-9", "type": "seats.purchased", "account_id": "acct-a", "seats": 1}
    headers = {"X-Signature": sign_event(WEBHOOK_SECRET, event)}
    response = handle(store, Request("POST", "/webhooks/payment", headers, event), NOW)
    assert (response.status, response.body) == (200, {"result": "applied"})


def test_unknown_route_is_404(store):
    assert handle(store, Request("GET", "/nope"), NOW).status == 404
