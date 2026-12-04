"""The gate in front of every route that can turn protection down, and the app's approval routes.

:class:`Gate` is ASGI middleware placed INNERMOST — after the dashboard's browser boundary, so
only a request that already carries the dashboard's token can be held (an unauthenticated one is
refused by the boundary and raises no dialog). For a gated route (``approvals.gated``):

* not weakening → applied at once (strengthening is never delayed);
* weakening, approved before with this exact body → applied, once;
* weakening otherwise → held, answered **428** ``{"ok": false, "approval": {...}, "errors": [why]}``.
  A paired companion app sees it, asks the person in a native dialog and answers with its key.

Routes (the POSTs behind the boundary's token):
``GET  /api/companion/approvals``           ``{"paired": bool, "confirm_here": bool, "waiting": [held …]}``
``POST /api/companion/approvals/pair``      ``{"key": hex, "proof": hex?}`` — the companion app's key
``POST /api/companion/approvals/answer``    ``{"id", "approve": bool, "proof": hex}`` — the app's native dialog
``GET  /api/approvals/{id}``              ``{"id", "state": "waiting" | "approved" | "gone"}`` — a page that held
                                          a change sends it again once approved (owner decision 7)
``POST /api/approvals/confirm``           ``{"id"}`` — the dashboard page's path: the system's password
                                          prompt (``approvals.system_prompt``), at most once per request
``GET  /approvals.js``                    the page script: a held answer shows "Confirm with your
                                          password", then the same request is sent again

Pattern: **Proxy** (protection proxy) around the dashboard's own routes.

WHY no ``from __future__ import annotations`` here: FastAPI reads the route functions'
annotations at runtime, and ``Request`` is imported inside :func:`register`.
"""


import json
from pathlib import Path
from typing import Any, Awaitable, Callable

from ... import approvals
from ...approvals import Approvals

#: The most of a gated request's body read (the dashboard's settings bodies are small).
MAX_BODY_BYTES = 256 * 1024
#: The answer to a change that waits for the person's approval.
HELD_STATUS = 428
NOT_PAIRED = "Turning protection down needs your confirmation: confirm it with your password, or in a paired companion app."
def not_paired() -> str:
    """What a held change says with no companion app: on a Linux machine without a password
    dialog, how to confirm it from the person's own terminal (KI-659)."""
    if approvals.terminal.needed():
        return f"Turning protection down needs your confirmation: {approvals.terminal.HOW}, or confirm it in a paired companion app."
    return NOT_PAIRED


ASK = "Waiting for your confirmation in your companion app (or confirm it with your password)."
#: The page script (served at ``/approvals.js``; it lives with the dashboard's other static files).
SCRIPT = Path(__file__).resolve().parents[1] / "static" / "approvals.js"

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]


class Gate:
    """``app.add_middleware``-style ASGI middleware (``Gate(app, store=…, current=…)``)."""

    def __init__(self, app: Any, store: Approvals, current: Callable[[], approvals.Current] = approvals.Current.read) -> None:
        self.app, self.store, self.current = app, store, current

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        route = scope.get("path", "")
        if scope.get("type") != "http" or scope.get("method") != "POST" or not approvals.gated(route):
            await self.app(scope, receive, send)
            return
        # A body the gate can not judge is REFUSED here, never passed on: the route's own parser is
        # more lenient (json.loads(bytes) reads UTF-16/32, and the route reads past MAX_BODY_BYTES),
        # so a UTF-16 or padded body used to reach it unjudged and turn protection down with no
        # approval (FIX-PENDING-429f33, pentest 2026-12-03). Fail closed: unknown takes the protective branch.
        body, more = await _read(receive)
        if more:
            await _json(send, 413, {"ok": False, "errors": [f"a change to protection is at most {MAX_BODY_BYTES} bytes"]})
            return
        try:
            payload = json.loads(body.decode("utf-8-sig") or "{}")
        except (UnicodeDecodeError, ValueError, RecursionError):
            await _json(send, 400, {"ok": False, "errors": ["a change to protection must be a JSON body in UTF-8"]})
            return
        from starlette.concurrency import run_in_threadpool
        reasons = await run_in_threadpool(lambda: approvals.reasons(route, payload, self.current()))
        if not reasons or self.store.consume(route, body):
            await self.app(scope, _replay(body, False), send)
            return
        held = self.store.hold(route, body, reasons)
        message = ASK if self.store.paired() else not_paired()
        await _json(send, HELD_STATUS, {"ok": False, "approval": held.as_json(), "errors": [message, *reasons]})


async def _read(receive: Receive) -> tuple[bytes, bool]:
    chunks, size = [], 0
    while True:
        message = await receive()
        chunk = message.get("body", b"")
        chunks.append(chunk)
        size += len(chunk)
        if size > MAX_BODY_BYTES:
            return b"".join(chunks), True
        if not message.get("more_body"):
            return b"".join(chunks), False


def _replay(body: bytes, more: bool, receive: Receive | None = None) -> Receive:
    sent = {"done": False}

    async def replay() -> dict[str, Any]:
        if not sent["done"]:
            sent["done"] = True
            return {"type": "http.request", "body": body, "more_body": more}
        # The rest of a body too large to judge comes from the client as it arrives.
        return await receive() if receive is not None else {"type": "http.disconnect"}
    return replay


async def _json(send: Send, status: int, content: dict[str, Any]) -> None:
    raw = json.dumps(content).encode("utf-8")
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"cache-control", b"no-store"),
                            (b"content-length", str(len(raw)).encode())]})
    await send({"type": "http.response.body", "body": raw})


def register(app: Any, _swr: Any = None, store: Approvals | None = None) -> None:
    """Add the approval routes and place :class:`Gate` innermost on *app* (before it starts).
    *store* defaults to ``approvals.STORE`` (the dashboard's one store; tests pass their own)."""
    from fastapi import Request
    from fastapi.responses import FileResponse, JSONResponse
    from starlette.concurrency import run_in_threadpool
    from starlette.middleware import Middleware

    store = store if store is not None else approvals.STORE
    # WHY append to user_middleware instead of add_middleware: add_middleware puts a layer
    # OUTSIDE the ones already there, i.e. before the browser boundary's token check — then an
    # unauthenticated request could raise dialogs. Starlette builds the stack from this list,
    # first = outermost, when the app starts.
    app.user_middleware.append(Middleware(Gate, store=store))

    @app.get("/api/companion/approvals")
    def approvals_waiting() -> Any:
        return JSONResponse({"paired": store.paired(), "confirm_here": approvals.system_prompt.available(),
                             "confirm_in_terminal": approvals.terminal.needed(),
                             "waiting": [held.as_json() for held in store.waiting()]}, headers={"Cache-Control": "no-store"})

    @app.get("/approvals.js")
    def approvals_script() -> Any:
        return FileResponse(str(SCRIPT), media_type="application/javascript", headers={"Cache-Control": "no-store"})

    @app.post("/api/approvals/confirm")
    async def approvals_confirm(request: Request) -> Any:
        """The page's "Confirm with your password": the system prompt, once per held request."""
        body = await _small_json(request)
        held = next((item for item in store.waiting() if item.id == str(body.get("id") or "")), None)
        if held is None or not store.mark_prompted(held.id):
            return JSONResponse({"ok": False, "error": "nothing to confirm (unknown, expired or already asked)"}, status_code=409)
        if not await run_in_threadpool(approvals.system_prompt.confirm, held.reasons):
            return JSONResponse({"ok": False, "error": "not confirmed: protection stays on"}, status_code=403)
        return JSONResponse({"ok": store.approve_confirmed(held.id)})

    for more_routes in (_register_terminal, _register_state):   # blackbox approve's routes; a held change's state
        more_routes(app, store)

    @app.post("/api/companion/approvals/pair")
    async def approvals_pair(request: Request) -> Any:
        body = await _small_json(request)
        ok = store.pair(str(body.get("key") or ""), str(body.get("proof") or ""))
        return JSONResponse({"ok": ok}, status_code=200 if ok else 403)

    @app.post("/api/companion/approvals/answer")
    async def approvals_answer(request: Request) -> Any:
        body = await _small_json(request)
        ok = store.answer(str(body.get("id") or ""), body.get("approve") is True, str(body.get("proof") or ""))
        return JSONResponse({"ok": ok}, status_code=200 if ok else 403)


def _register_state(app: Any, store: Approvals) -> None:
    """``GET /api/approvals/{id}``: where one held change is (``Approvals.state``) — a page polls it
    and sends the change again once it is approved, so one press finishes it (owner decision 7)."""
    from fastapi.responses import JSONResponse

    @app.get("/api/approvals/{request_id}")
    def approval_state(request_id: str) -> Any:
        return JSONResponse({"id": request_id, "state": store.state(request_id)}, headers={"Cache-Control": "no-store"})


def _register_terminal(app: Any, store: Approvals) -> None:
    """``blackbox approve``'s two routes (KI-659): a one-time challenge for one held request, then
    its approval only when root wrote the challenge (``approvals.terminal.proved``)."""
    from fastapi import Request
    from fastapi.responses import JSONResponse

    @app.post("/api/approvals/terminal-challenge")
    async def approvals_terminal_challenge(request: Request) -> Any:
        """``blackbox approve``'s first step: a one-time challenge for one held request (KI-659)."""
        body = await _small_json(request)
        nonce = store.challenge(str(body.get("id") or ""))
        if nonce is None:
            return JSONResponse({"ok": False, "error": "nothing to confirm (unknown, expired or already asked)"}, status_code=409)
        return JSONResponse({"ok": True, "nonce": nonce, "folder": str(approvals.terminal.ROOT_FOLDER)})

    @app.post("/api/approvals/terminal-confirm")
    async def approvals_terminal_confirm(request: Request) -> Any:
        """Its second step: approved only when root wrote the challenge (``terminal.proved``)."""
        body = await _small_json(request)
        folder = approvals.terminal.ROOT_FOLDER
        ok = store.confirm_from_terminal(str(body.get("id") or ""), lambda rid, nonce: approvals.terminal.proved(folder, rid, nonce))
        return JSONResponse({"ok": ok} if ok else {"ok": False, "error": "not confirmed: protection stays on"}, status_code=200 if ok else 403)


async def _small_json(request: Any) -> dict[str, Any]:
    raw = await request.body()
    try:
        value = json.loads(raw[:4096].decode("utf-8") or "{}")
    except (UnicodeDecodeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}
