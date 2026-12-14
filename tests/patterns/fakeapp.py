"""A tiny in-memory 'service' for exercising generated cross-tenant tests, plain Python only.

`FakeApp(**flaws)` is correct by default; each flaw switches on one authorization bug so a test can
check that exactly the matching generated test fails. This file is copied next to the generated
tests and imported by their conftest, so it must not import anything from riskrated.
"""

from __future__ import annotations

import json
import re
import uuid
from typing import Any

ANON = "anonymous"


class Response:
    def __init__(self, status: int, body: Any = None) -> None:
        self.status_code = status
        self.text = "" if body is None else json.dumps(body, sort_keys=True)

    def json(self) -> Any:
        return json.loads(self.text)


class FakeApp:
    def __init__(
        self,
        *,
        foreign_status: int = 404,  # what a foreign id answers
        foreign_body: str = "same",  # "same" as a missing id, or "different"
        foreign_write_effect: bool = False,  # a refused write still changes the object
        list_leak: bool = False,
        unauth_status: int = 401,
        broken_client: bool = False,  # owner is refused too (fixtures wired wrongly)
    ) -> None:
        self.foreign_status = foreign_status
        self.foreign_body = foreign_body
        self.foreign_write_effect = foreign_write_effect
        self.list_leak = list_leak
        self.unauth_status = unauth_status
        self.broken_client = broken_client
        self.store: dict[str, dict[str, Any]] = {}

    def create(self, owner: str) -> str:
        object_id = str(uuid.uuid4())
        self.store[object_id] = {"id": object_id, "owner": owner, "note": "original"}
        return object_id

    def snapshot(self, object_id: str) -> dict[str, Any] | None:
        found = self.store.get(object_id)
        return None if found is None else dict(found)

    def client(self, tenant: str) -> Any:
        def send(method: str, path: str, json: Any = None) -> Response:
            return self.handle(tenant, method, path, json)

        return send

    @staticmethod
    def _missing(object_id: str) -> Response:
        return Response(404, {"detail": f"license {object_id} not found"})

    def handle(self, tenant: str, method: str, path: str, body: Any) -> Response:
        if tenant == ANON:
            return Response(self.unauth_status, {"detail": "not authenticated"})
        if path == "/licenses" and method == "GET":
            mine = [o["id"] for o in self.store.values() if o["owner"] == tenant or self.list_leak]
            return Response(200, {"items": sorted(mine)})
        found = re.fullmatch(r"/licenses/([^/]+)", path)
        if found is None:
            return Response(404, {"detail": "no such route"})
        object_id = found.group(1)
        obj = self.store.get(object_id)
        if obj is None:
            return self._missing(object_id)
        if obj["owner"] != tenant or self.broken_client:
            if self.foreign_write_effect and method in ("PATCH", "DELETE"):
                self._apply(obj, method, body)
            if self.foreign_status == 200:
                return Response(200, {"id": object_id, "note": obj["note"]})
            if self.foreign_body == "different" and self.foreign_status == 404:
                return Response(404, {"detail": "forbidden object"})
            if self.foreign_status == 404:
                return self._missing(object_id)
            return Response(self.foreign_status, {"detail": "forbidden"})
        return self._apply(obj, method, body)

    def _apply(self, obj: dict[str, Any], method: str, body: Any) -> Response:
        if method == "DELETE":
            self.store.pop(obj["id"], None)
            return Response(204)
        if method == "PATCH":
            obj["note"] = (body or {}).get("note", obj["note"])
        return Response(200, {"id": obj["id"], "note": obj["note"]})
