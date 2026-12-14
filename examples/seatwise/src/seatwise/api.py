"""A tiny dispatcher: route strings such as "GET /seats" map to handlers.

No web framework. `handle(store, request, now)` is the whole entry point, so tests and the
scenario runner can drive it directly.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .auth import parse_bearer, require_active, verify_token
from .entitlements import can_use_feature
from .errors import BadRequest, HttpError
from .models import Account, Caller, Store
from .quota import consume_seats
from .tenants import require_same_account
from .webhooks import apply_payment_event


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    body: dict[str, Any] | None = None


@dataclass(frozen=True)
class Response:
    status: int
    body: dict[str, Any]


Handler = Callable[[Store, Request, dict[str, str], int], Response]


def _authenticate(store: Store, request: Request, now: int) -> tuple[Caller, Account]:
    token = parse_bearer(request.headers.get("Authorization"))
    caller = verify_token(token, store.token_secret, now)
    account = require_active(store.accounts.get(caller.account_id))
    return caller, account


def get_seats(store: Store, request: Request, params: dict[str, str], now: int) -> Response:
    _, account = _authenticate(store, request, now)
    return Response(200, {"seat_limit": account.seat_limit, "seats_used": account.seats_used})


def post_seats(store: Store, request: Request, params: dict[str, str], now: int) -> Response:
    _, account = _authenticate(store, request, now)
    if request.body is None or "count" not in request.body:
        raise BadRequest("body must be {\"count\": <int>}")
    remaining = consume_seats(account, request.body["count"])
    return Response(200, {"seats_remaining": remaining})


def post_payment_webhook(
    store: Store, request: Request, params: dict[str, str], now: int
) -> Response:
    if request.body is None:
        raise BadRequest("webhook needs a JSON body")
    result = apply_payment_event(store, request.body, request.headers.get("X-Signature"))
    return Response(200, {"result": result})


def get_feature(store: Store, request: Request, params: dict[str, str], now: int) -> Response:
    _, account = _authenticate(store, request, now)
    return Response(200, {"allowed": can_use_feature(account, params["name"], now)})


def get_notebook(store: Store, request: Request, params: dict[str, str], now: int) -> Response:
    caller, _ = _authenticate(store, request, now)
    notebook = require_same_account(caller, store.notebooks.get(params["id"]))
    return Response(200, {"id": notebook.id, "title": notebook.title})


ROUTES: dict[str, Handler] = {
    "GET /seats": get_seats,
    "POST /seats": post_seats,
    "POST /webhooks/payment": post_payment_webhook,
    "GET /features/{name}": get_feature,
    "GET /notebooks/{id}": get_notebook,
}


def _compile(route: str) -> tuple[str, re.Pattern[str], Handler]:
    method, path = route.split(" ", 1)
    pattern = re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", path)
    return method, re.compile(f"^{pattern}$"), ROUTES[route]


_COMPILED = [_compile(route) for route in ROUTES]


def match_route(method: str, path: str) -> tuple[Handler, dict[str, str]] | None:
    for route_method, pattern, handler in _COMPILED:
        found = pattern.match(path)
        if route_method == method and found:
            return handler, found.groupdict()
    return None


def handle(store: Store, request: Request, now: int) -> Response:
    matched = match_route(request.method, request.path)
    if matched is None:
        return Response(404, {"error": "no such route"})
    handler, params = matched
    try:
        return handler(store, request, params, now)
    except HttpError as exc:
        return Response(exc.status, {"error": str(exc)})
