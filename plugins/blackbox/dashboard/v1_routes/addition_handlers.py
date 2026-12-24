"""The v1 operations over what an installed add-on serves on a shield (DEC-346): ``shields.additions``,
``shields.addition`` and ``shields.change_addition``, answered by ``engine.additions``.

Usage::

    ADDITION_HANDLERS["shields.addition"](call)   # -> a JSON response

The route table admits the owner (and the read-only view to the two reads); an agent is refused before a handler runs,
so before any add-on code. The add-on's handler gets the context every shield endpoint gets (``api_routes.context``:
the graph's lists and fingerprints, the person's mode), which only the dashboard can build. The view reads an addition
only through the add-on's reduction, its places emptied (``engine.additions``).
"""

from __future__ import annotations

import json
from typing import Any, Callable

from ... import engine, shields
from ..shields_routes import api_routes
from . import answers
from .change_handlers import guarded, outcome, record
from .handlers import Call, served_to
from .scope import OWNER, VIEWER


def _context(call: Call, body: bytes = b"") -> shields.ShieldContext:
    request = call.request
    return api_routes.context(body, request.headers, api_routes.peer_of(request), engine.Wiring.of(request.app).config)


def _unavailable(call: Call, failed: engine.additions.Unavailable) -> Any:
    return answers.error(call.request, 503, "addon_unavailable", str(failed))


@served_to(OWNER, VIEWER)
def _additions(call: Call) -> Any:
    return answers.page(engine.additions.listing(call.ident, viewer=call.caller.scope != OWNER), None)


@served_to(OWNER, VIEWER)
def _addition(call: Call) -> Any:
    query = {name: value for name, value in call.query.items() if name != shields.V1_ADDITION_PARAM}
    try:
        found = engine.additions.read(call.ident, call.query.get(shields.V1_ADDITION_PARAM) or "", query, _context(call),
                                      viewer=call.caller.scope != OWNER)
    except engine.additions.NotServed as missing:
        return answers.error(call.request, 404, "not_found", str(missing))
    except engine.additions.BadParam as bad:
        return answers.error(call.request, 400, "invalid_request", str(bad), param=bad.param)
    except engine.additions.Unavailable as failed:
        return _unavailable(call, failed)
    return answers.ok(found)


def _change_addition(call: Call) -> Any:
    change = record(call, engine.models.AdditionChange)
    raw = json.dumps(dict(change.body), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) > shields.API_MAX_WRITE_BYTES:
        return answers.error(call.request, 413, "too_large", "the change is larger than the add-on reads")
    try:
        return outcome(call, engine.additions.change(call.ident, change.name, change.body, _context(call, raw)))
    except engine.additions.NotServed as missing:
        return answers.error(call.request, 404, "not_found", str(missing))
    except engine.additions.Unavailable as failed:
        return _unavailable(call, failed)


ADDITION_HANDLERS: dict[str, Callable[[Call], Any]] = {
    "shields.additions": guarded(_additions),
    "shields.addition": guarded(_addition),
    "shields.change_addition": guarded(_change_addition),
}

__all__ = ["ADDITION_HANDLERS"]
