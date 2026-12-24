"""How the ``FakeEngine`` answers on the wire (split from the package entry by the size alarm): its request handler
(``handler_class``), the refusals and held changes its routes raise, and a record as the JSON it sends.

Usage (inside :mod:`blackbox.testing` only)::

    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_class(fake))   # fake._answer(method, path, token, body)
    raise Refused(404, "not_found", "no such item")
"""

from __future__ import annotations

import dataclasses
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler
from typing import Optional

from .. import models

RETRY_AFTER = "Retry-After"
#: As the engine's v1 router (``dashboard/v1_routes/idempotency``): the answers a key keeps, and the replay's mark.
KEPT_STATUSES = frozenset({400, 403, 404, 409, 413})
REPLAYED = "Idempotent-Replayed"


class Keys:
    """The fake's Idempotency-Keys: a change sent again with its key answers its first outcome (marked), one sent with
    another body is refused (409 ``idempotency_key_reused``); a held (428), rate-limited or failed answer is not kept."""

    def __init__(self) -> None:
        self._kept: dict[str, tuple[str, int, object]] = {}
        self._lock = threading.Lock()

    def replay(self, key: str, path: str, body: object) -> Optional[tuple[int, object]]:
        if not key:
            return None
        with self._lock:
            kept = self._kept.get(key)
        if kept is None:
            return None
        if kept[0] != path + json.dumps(body, sort_keys=True):
            raise Refused(409, "idempotency_key_reused", "this Idempotency-Key was sent with another change")
        return kept[1], kept[2]

    def keep(self, key: str, path: str, body: object, status: int, answer: object) -> None:
        if key and (200 <= status < 300 or status in KEPT_STATUSES):
            with self._lock:
                self._kept.setdefault(key, (path + json.dumps(body, sort_keys=True), status, answer))


def plain(record: object) -> object:
    """A record as JSON (its ``extra`` left out)."""
    if dataclasses.is_dataclass(record):
        return {item.name: plain(getattr(record, item.name)) for item in dataclasses.fields(record)
                if item.name != "extra"}
    if isinstance(record, (list, tuple)):
        return [plain(item) for item in record]
    if isinstance(record, dict):
        return {key: plain(value) for key, value in record.items()}
    return record


class Refused(Exception):
    def __init__(self, status: int, code: str, message: str, *, retryable: bool = False,
                 retry_after: Optional[int] = None):
        super().__init__(message)
        self.status, self.code, self.message, self.retryable = status, code, message, retryable
        #: Seconds sent as the answer's Retry-After (None: no header).
        self.retry_after = retry_after


class Dropped(Exception):
    """Close the connection without an answer (an engine that died mid-request); *partial*: after a 200 status
    line and part of the body (it died mid-answer)."""

    def __init__(self, partial: bool = False, garbage: bool = False):
        super().__init__("dropped")
        self.partial, self.garbage = partial, garbage


class HeldChange(Exception):
    def __init__(self, approval: models.Approval):
        super().__init__(approval.id)
        self.approval = approval


class FakeHandler(BaseHTTPRequestHandler):
    """One request to a FakeEngine (its class attribute *fake*): answered by ``fake._answer``, a refusal as the
    error envelope, a held change as 428, a dropped one as a connection that ends."""

    fake = None   # set per engine by handler_class
    protocol_version = "HTTP/1.1"   # keep-alive: an owner client proves a connection, then uses it

    def log_message(self, *_args) -> None:
        pass

    def _reply(self, method: str) -> None:
        request_id, extra = "fake-" + secrets.token_hex(4), {}
        self.fake.clients.append(str(self.headers.get("Blackbox-Client") or ""))
        length = int(self.headers.get("content-length") or 0)
        key = str(self.headers.get("Idempotency-Key") or "") if method == "POST" else ""
        body, replayed = {}, None
        try:
            body = json.loads(self.rfile.read(length) or b"{}") if length else {}
            replayed = self.fake.keys.replay(key, self.path, body)
            if replayed is not None:
                status, answer = replayed
                extra[REPLAYED] = "true"
            else:
                status, answer = self.fake._answer(method, self.path, self.headers.get("X-Blackbox-Token", ""), body)
        except Dropped as dropped:
            self.close_connection = True   # the client sees the connection end
            if dropped.garbage:   # not HTTP at all
                self.wfile.write(b"NOT HTTP AT ALL\r\n\r\n")
            if dropped.partial:
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", "400")
                self.end_headers()
                self.wfile.write(b'{"decision": "allow", "checked": tr')
            return
        except HeldChange as held:
            status, answer = 428, {"approval": plain(held.approval)}
        except Refused as refused:
            if refused.retry_after is not None:
                extra[RETRY_AFTER] = str(refused.retry_after)
            status, answer = refused.status, {"error": {
                "code": refused.code, "message": refused.message, "request_id": request_id,
                "doc_url": f"http://127.0.0.1:{self.fake.port}/docs/errors/{refused.code}", "retryable": refused.retryable,
                "details": {}}}
        if replayed is None:
            self.fake.keys.keep(key, self.path, body, status, answer)
        data = json.dumps(answer).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.send_header("X-Request-Id", request_id)
        for name, value in extra.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        self._reply("GET")

    def do_POST(self) -> None:
        self._reply("POST")


def handler_class(fake) -> type:
    """The request handler class of *fake*'s HTTP server (:class:`FakeHandler` bound to it)."""
    return type("Handler", (FakeHandler,), {"fake": fake})


__all__ = ["Dropped", "FakeHandler", "HeldChange", "Keys", "Refused", "handler_class", "plain"]
