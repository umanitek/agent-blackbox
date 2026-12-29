"""A request body read under a cap, before anything else reads it: the one reader every dashboard route that judges or
answers a POST body uses (the approval gate, ``approval_routes``).

Usage::

    body, more = await read_bounded(receive, limit)   # ASGI ``receive`` (a Request's ``request.receive``)
    if more:                                          # the client sent more than *limit*: refuse it (413)
        ...

WHY a reader of its own: Starlette's ``request.body()`` reads the whole body, however large, into memory before the
route can look at its size; this stops reading at the first chunk past *limit*. What it read is returned whole
(at most *limit* plus one chunk), so a caller that passes the request on can replay it.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable

Receive = Callable[[], Awaitable[dict[str, Any]]]


async def read_bounded(receive: Receive, limit: int) -> tuple[bytes, bool]:
    """The body *receive* gives, and True when it holds more than *limit* bytes (reading stops there)."""
    chunks, size = [], 0
    while True:
        message = await receive()
        chunk = message.get("body", b"")
        chunks.append(chunk)
        size += len(chunk)
        if size > limit:
            return b"".join(chunks), True
        if not message.get("more_body"):
            return b"".join(chunks), False


__all__ = ["Receive", "read_bounded"]
