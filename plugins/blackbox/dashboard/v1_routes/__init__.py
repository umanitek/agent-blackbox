"""``/api/v1``: the engine's versioned API, the one way an application reaches the engine (engine SDK design, P4;
DEC-262, DEC-283). Every route of the contract table (``engine.contract.ROUTES``) is mounted here and nowhere else.

Usage (``dashboard.server``, ``dashboard.command``)::

    v1_routes.register(app, swr)       # mounts the routes; builds the Engine and its instance id on app.state
    v1_routes.publish(app, port)       # once the port is BOUND: the key files and engine.json (G2, J15)
    session_gate.install(app, viewer_reads=v1_routes.viewer_old_read)   # the viewer key on the old routes (AS1)

Each request: the scope is resolved (``scope``: owner by the derived bearer, agent by the asking process, else
unidentified; S1), the route's scopes admit it or it is refused with the error envelope (``answers``), only then
is a POST's body read, under its route's cap (:func:`body_cap`; 413 ``too_large`` past it, ``request_body``), and a
served operation's handler (``handlers``) calls the Engine. A route the engine does not serve yet answers 501
``internal`` — never a made-up success — and an unknown v1 path 404 ``not_found``.

The read-only view's key on the OLD routes (``old_routes``: :data:`VIEWER_OLD_READS`, :func:`viewer_old_read`) is decided
beside the v1 scope it shares: the same process check and S1 finding, only the listed reads, each through
``engine.viewer`` (security review AS1).

No ``from __future__ import annotations``: FastAPI reads the endpoint's ``Request`` annotation at run time.
"""

import json
import logging
import os
import secrets
import time
from typing import Any
from urllib.parse import unquote

from ... import engine
from ...kernel import constants, query_values, session_token
from ...kernel.bounded_files import atomic_write
from ..request_body import read_bounded
from . import answers, browser_files, handlers, help_pages, idempotency, scope
from .addition_handlers import ADDITION_HANDLERS
from .old_routes import VIEWER_OLD_READS, viewer_old_read
from .change_handlers import CHANGE_HANDLERS
from .conversation_handlers import CONVERSATION_HANDLERS
from .file_handlers import FILE_HANDLERS
from .handlers import HANDLERS as READ_HANDLERS
from .network_handlers import NETWORK_HANDLERS
from .notification_handlers import NOTIFICATION_HANDLERS

#: Every operation the engine serves; every other route of the contract answers 501.
HANDLERS = {**READ_HANDLERS, **CHANGE_HANDLERS, **FILE_HANDLERS, **CONVERSATION_HANDLERS, **NETWORK_HANDLERS,
            **NOTIFICATION_HANDLERS, **ADDITION_HANDLERS}
#: Operations served by another route package's own handler, registered on ``app.state.v1_delegates``: the hook
#: runner's event is answered by the agent-hooks handler itself (its verdict threads, its DEC-144 proof of the
#: sending runner), so the v1 route judges and records exactly as ``/api/agent-hooks/event`` does. WHY no scope is
#: resolved for them: the contract opens them to every caller, and the handler proves its sender itself — a second
#: process lookup would only add to the hook's 6.5 s budget. Every ``internal`` row (the root helper's plans and
#: reports, design §14) is delegated too: the shield endpoint that answers it today answers it here, its
#: ``helper_link`` checks included (``dashboard.shields_routes.api_routes.HELPER_V1_TARGETS``); the helper proves
#: itself by its key on every call (a signed request for a plan, the v2 signature for a report), never by a scope.
DELEGATED = frozenset({"hooks.event"} | {route.operation for route in engine.contract.ROUTES if route.internal})

PREFIX = "/api/v1"
#: How long one caller lookup may take before the request is answered as an unidentified caller (could-not-tell).
#: WHY 2 s: a lookup reads the process table in milliseconds; seconds means a machine too loaded to tell anyone apart.
LOOKUP_SECONDS = 2.0
#: How many caller lookups run at once, on threads of their own: never more of the shared worker pool than this.
LOOKUPS_AT_ONCE = 8
#: The most of a POST body read on every route but the check's. WHY 1 MiB: above every inner cap a change has (the
#: shield API's and the approval gate's 256 KiB), so no change read before is refused now, and 16 times less than
#: the check's.
MAX_CHANGE_BODY_BYTES = 1024 * 1024
#: The routes that read more: a check carries a tool call's arguments (a long command, a file being written).
BODY_CAPS = {"check.run": handlers.MAX_BODY_BYTES}
#: The operations served now (the rest of the contract answers 501 until its part lands).
SERVED = frozenset(HANDLERS) | DELEGATED
RECORD_FILE = "engine.json"
logger = logging.getLogger(__name__)


def publish(app: Any, port: int) -> None:
    """Once the server holds *port*: write the change key and the read-only view's key (owner-only) and the engine
    record, and let the Engine sign proofs for this bound port. Never before: a second dashboard that fails to bind
    must not overwrite the running one's keys or record (G2)."""
    app.state.engine.port = int(port)
    session_token.write(app.state.change_token)
    session_token.write_viewer(engine.viewer_token(app.state.change_token))   # the read-only view's (DEC-332)
    record = {"api": "v1", "engine_version": constants.__version__, "port": int(port), "pid": os.getpid(),
              "started_at": int(time.time()), "instance_id": app.state.engine_instance}
    atomic_write(constants.blackbox_home() / RECORD_FILE, json.dumps(record) + "\n", mode=0o644)


async def _caller(request: Any, state: Any) -> scope.Caller:
    """*request*'s caller (``scope.resolve``) on a worker thread of the lookups' OWN (:data:`LOOKUPS_AT_ONCE` at most),
    within :data:`LOOKUP_SECONDS`; a lookup that does not answer by then is could-not-tell: UNIDENTIFIED, never a
    guessed scope (LES-159).

    WHY its own threads and a limit: the lookup reads the process table (on Linux every ``/proc/*/fd``) — on the event
    loop one slow lookup stopped every request (finding C) — and on the worker pool every handler shares, a flood of
    slow ones would fill it (the security review's Low on C). A lookup past its time is left to end by itself and holds
    its share until it does, so the flood stays bounded."""
    import anyio
    limiter = getattr(state, "v1_lookups", None)
    if limiter is None:
        limiter = state.v1_lookups = anyio.CapacityLimiter(LOOKUPS_AT_ONCE)
    with anyio.move_on_after(LOOKUP_SECONDS):
        return await anyio.to_thread.run_sync(scope.resolve, request, state.change_token, limiter=limiter,
                                              abandon_on_cancel=True)
    logger.warning("blackbox: a v1 caller lookup did not answer within %.1f s; answered as an unidentified caller",
                   LOOKUP_SECONDS)
    return scope.Caller(scope.UNIDENTIFIED, verified=False)


def body_cap(operation: str) -> int:
    """The most of a POST body *operation*'s route reads (:data:`BODY_CAPS`, else :data:`MAX_CHANGE_BODY_BYTES`)."""
    return BODY_CAPS.get(operation, MAX_CHANGE_BODY_BYTES)


def _endpoint(route: Any):
    """The endpoint of *route*: :func:`_answer`, and any error it raises answered 500 ``internal`` in the envelope.
    WHY: an uncaught error became Starlette's plain-text 500, and every client (the page's ``v1_client.js`` too)
    parses a v1 answer as JSON (the review of the v1 routes, finding D). The reason is logged, never answered."""
    from fastapi import Request

    async def endpoint(request: Request) -> Any:
        try:
            return await _answer(route, request)
        except Exception:
            logger.exception("blackbox: v1 %s failed", route.operation)
            return answers.error(request, 500, "internal", f"the engine could not answer {route.operation}; "
                                 "the reason is in its log")

    return endpoint


async def _answer(route: Any, request: Any) -> Any:
    """*request* to *route* answered (module doc): a delegate's answer, a refusal, or the handler's record."""
    from starlette.concurrency import run_in_threadpool
    state = request.app.state
    if route.operation in DELEGATED:
        # The read-only view's key reaches no delegated handler its row does not open to the view (each proves
        # its own sender, and none is the view's): refused as on every route not listing the view (DEC-332).
        refusal = scope.presents_viewer_key(request, state.change_token) and scope.admit(route, scope.Caller(scope.VIEWER))
        if refusal:
            return answers.error(request, *refusal)
        delegate = getattr(state, "v1_delegates", {}).get(route.operation)
        if delegate is None:
            return answers.error(request, 501, "internal", f"the engine does not serve {route.operation} yet")
        return await delegate(request)
    caller = await _caller(request, state)
    refusal = scope.admit(route, caller)
    if refusal:
        return answers.error(request, *refusal)
    handler = HANDLERS.get(route.operation)
    if handler is None:
        return answers.error(request, 501, "internal", f"the engine does not serve {route.operation} yet")
    body, more = b"", False
    if request.method == "POST":   # WHY after admit: a refused caller's body is never read (the review, finding B)
        body, more = await read_bounded(request.receive, body_cap(route.operation))
    if more:
        return answers.error(request, 413, "too_large", f"this route reads at most {body_cap(route.operation)} bytes")
    call = handlers.Call(request=request, caller=caller, front=state.engine, change_token=state.change_token,
                         instance_id=state.engine_instance, ident=unquote(request.path_params.get("id", "")),
                         query=dict(request.query_params), body=body,
                         started=getattr(state, "engine_started", 0.0))
    key = request.headers.get(idempotency.KEY_HEADER) if route.changes else None
    if key is None:
        return await run_in_threadpool(_answered, handler, call)
    return await _once(request, route, caller, key, body, lambda: _answered(handler, call))


def _answered(handler: Any, call: Any) -> Any:
    """*handler*'s answer to *call*; a query value it can not read (``kernel.query_values``: a page cursor that is not
    ASCII digits) is a 400 naming the parameter. WHY here: one answer for every handler, never a bare 500."""
    try:
        return handler(call)
    except query_values.BadQueryValue as bad:
        return answers.error(call.request, 400, "invalid_request", str(bad), param=bad.param)


#: The routes whose ``{id}`` is an agent instance's id, which holds a ``/`` for a sub-agent (``<agent>:<16 hex>/<12 hex>``).
_INSTANCE_ID = "/api/v1/agents/instances/{id}"
#: Every route whose ``{id}`` may hold a ``/``: an agent instance's, and a threat rule's (a URL indicator
#: ``ioc:url:https://…``, a scoped package ``dep:npm:@scope/name@1.0``; DEC-324).
_SLASHED_IDS = (_INSTANCE_ID, "/api/v1/threats/rules/{id}")


def _mounted_path(path: str) -> str:
    """*path* as the app mounts it: an ``{id}`` of :data:`_SLASHED_IDS` takes a ``/``. WHY: the SDKs send such an id
    ``%2F``-encoded, the server decodes it before routing, and a plain ``{id}`` then answered 404 (§17). The contract's
    own path (the spec, the clients) stays ``{id}``."""
    slashed = next((prefix for prefix in _SLASHED_IDS if path.startswith(prefix)), None)
    return path.replace(slashed, slashed[:-1] + ":path}", 1) if slashed else path


def _specific_first(route: Any) -> int:
    """Mounting order: an instance route with a suffix (``/actions``, ``/prompts``) before the bare one, which would
    otherwise take ``<id>/actions`` as an id."""
    return 0 if route.path.startswith(_INSTANCE_ID + "/") else 1


async def _once(request: Any, route: Any, caller: Any, key: str, body: bytes, apply: Any) -> Any:
    """A change sent with an Idempotency-Key: its first answer replayed, never applied twice (``idempotency``)."""
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import Response
    if not idempotency.valid(key):
        return answers.error(request, 400, "invalid_request", "Idempotency-Key is 8 to 128 letters, digits or _ . : -",
                             param="Idempotency-Key")
    # WHY the target: one key with the same body sent to another id (another agent, another ask) is another change
    target = request.url.path + ("?" + request.url.query if request.url.query else "")
    who = f"{caller.scope}:{caller.agent}"
    claim = await run_in_threadpool(idempotency.BOOK.claim, who, key, route.operation, body, target)
    if claim.reused:
        return answers.error(request, 409, "idempotency_key_reused",
                             "this Idempotency-Key was sent with another change; use a new key for a new change")
    if claim.busy:
        return answers.error(request, 503, "engine_unavailable",
                             "the first request with this Idempotency-Key is still being applied; ask again shortly")
    if claim.replay is not None:
        return Response(claim.replay.content, status_code=claim.replay.status, media_type="application/json",
                        headers={**answers.NO_CACHE, answers.REQUEST_ID_HEADER: answers.request_id(),
                                 idempotency.REPLAYED_HEADER: "true"})
    try:
        response = await run_in_threadpool(apply)
    except BaseException:
        idempotency.BOOK.settle(claim, 500, None)   # never kept: the same key may be sent again
        raise   # answered 500 internal in the envelope by the endpoint (_endpoint), as every other error
    idempotency.BOOK.settle(claim, response.status_code, getattr(response, "body", None))
    return response


def register(app: Any, _swr: Any = None) -> None:
    """Mount every v1 route on *app* and build its Engine (the port is set by :func:`publish`)."""
    from fastapi import Request

    # The app's own wiring when create_app built one (its settings reader, node clients and node probe, I2).
    app.state.engine = engine.Engine(home=constants.blackbox_home(), port=0, wiring=getattr(app.state, "wiring", None))
    app.state.engine_instance = "i-" + secrets.token_hex(6)
    app.state.engine_started = handlers.monotonic()   # the start window of a health proof before the port (handlers)
    for route in sorted(engine.contract.ROUTES, key=_specific_first):
        app.add_api_route(_mounted_path(route.path), _endpoint(route), methods=[route.method], include_in_schema=False)

    @app.middleware("http")
    async def _route_on_the_encoded_path(request: Request, call_next: Any) -> Any:
        # WHY: an id is ONE segment, sent percent-encoded (a scoped npm package "@scope/name", "a/b?c=d"). Routing on
        # the decoded path splits it at its "/" and no route matches; on the still-encoded path every "{id}" holds
        # the id whole, and the endpoint decodes it once (``unquote``). The contract's own segments are plain ASCII,
        # so they read the same either way.
        raw = request.scope.get("raw_path")
        if raw and request.scope.get("path", "").startswith(PREFIX + "/"):
            request.scope["path"] = raw.split(b"?", 1)[0].decode("latin-1")   # never the query, wherever a server puts it
        return await call_next(request)

    def help_page(code: str) -> Any:
        from fastapi.responses import HTMLResponse
        status, text = help_pages.page(code)
        return HTMLResponse(text, status_code=status, headers=answers.NO_CACHE)

    app.add_api_route("/docs/errors/{code}", help_page, methods=["GET"], include_in_schema=False)
    browser_files.register(app)   # the page speaks v1 itself through the TypeScript client's core (M2)

    async def unknown(request: Request, rest: str) -> Any:
        return answers.error(request, 404, "not_found", f"no v1 route {request.method} /api/v1/{rest}")

    app.add_api_route(PREFIX + "/{rest:path}", unknown, methods=["GET", "POST", "PUT", "DELETE", "PATCH"],
                      include_in_schema=False)


__all__ = ["BODY_CAPS", "DELEGATED", "MAX_CHANGE_BODY_BYTES", "PREFIX", "RECORD_FILE", "SERVED", "VIEWER_OLD_READS", "body_cap",
           "publish", "register", "viewer_old_read"]
