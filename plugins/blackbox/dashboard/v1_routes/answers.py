"""The shapes every v1 answer takes: a record (or a page of records) as JSON, or the error envelope.

Usage::

    return ok(verdict)                     # a public record -> its fields
    return page(items, next_cursor)        # {"items": [...], "next_cursor": ...}
    return error(request, 403, "agent_cannot_change", "an agent can not change this")
    return held(approval)                  # 428 {"approval": {...}}: a change waiting for the person
    return starting(request, "the settings are still being read")   # 503 engine_starting + Retry-After
"""

from __future__ import annotations

import dataclasses
import secrets
from typing import Any, Iterable, Optional

from ... import engine

NO_CACHE = {"Cache-Control": "no-store"}
REQUEST_ID_HEADER = "X-Request-Id"
#: A change held for the person (the dashboard's gate answers the same).
HELD_STATUS = 428


def _plain(value: Any) -> Any:
    return dataclasses.asdict(value) if dataclasses.is_dataclass(value) else value


def _json(body: Any, status: int, request_id: str) -> Any:
    from fastapi.responses import JSONResponse
    return JSONResponse(body, status_code=status, headers={**NO_CACHE, REQUEST_ID_HEADER: request_id})


def request_id() -> str:
    return "r-" + secrets.token_hex(6)


def ok(record: Any, rid: Optional[str] = None) -> Any:
    return _json(_plain(record), 200, rid or request_id())


def page(items: Iterable[Any], next_cursor: Optional[str], rid: Optional[str] = None, total: Optional[int] = None) -> Any:
    """A page; *total* (how many in all) only when the engine can tell it exactly."""
    body = {"items": [_plain(item) for item in items], "next_cursor": next_cursor}
    if total is not None:
        body["total"] = int(total)
    return _json(body, 200, rid or request_id())


def held(approval: Any, rid: Optional[str] = None) -> Any:
    """A change waiting for the person: 428 with the :class:`Approval` (the client waits, then sends it again)."""
    return _json({"approval": _plain(approval)}, HELD_STATUS, rid or request_id())


def starting(request: Any, message: str) -> Any:
    """503 ``engine_starting`` with its ``Retry-After``: the engine is not ready YET (its settings are still being
    read, its port not yet taken) — said apart from ``engine_unavailable``, so a caller shows "starting", not "down"."""
    response = error(request, 503, "engine_starting", message)
    response.headers["Retry-After"] = str(engine.errors.STARTING_RETRY_AFTER_SECONDS)
    return response


def error(request: Any, status: int, code: str, message: str, rid: Optional[str] = None, *, param: str = "") -> Any:
    """The envelope, its ``doc_url`` on this engine (``engine.errors.error_body``); *param* names the request field
    refused."""
    rid = rid or request_id()
    base = f"{request.url.scheme}://{request.url.netloc}"
    body = engine.errors.error_body(code, message, request_id=rid, base_url=base, param=param)
    return _json({"error": dataclasses.asdict(body)}, status, rid)


__all__ = ["HELD_STATUS", "error", "held", "ok", "page", "request_id", "starting"]
