"""The gate in front of every route that can turn protection down, and the app's approval routes.

:class:`Gate` is ASGI middleware placed INNERMOST — after the dashboard's browser boundary, so
only a request that already carries the dashboard's token can be held (an unauthenticated one is
refused by the boundary and raises no dialog). For a gated route (``approvals.gated``):

* invalid → refused here, **400** with its problems: the route never reads it again;
* weakening in more words than the person can be shown whole → refused here, **413**: never asked in part;
* not weakening → applied at once (strengthening is never delayed);
* weakening, approved before with this exact body and the same whole meaning (``Verdict.meaning``) → applied, once;
* weakening otherwise → held, answered **428** ``{"ok": false, "approval": {...}, "errors": [why]}``.
  A paired companion app sees it, asks the person in a native dialog and answers with its key.

The change is judged and applied inside one ``shields.one_resolution`` and one
``attach.one_discovery`` block: every path and every agent in it is the same one to the judge, to the
person and to the route that writes it.

Routes (the POSTs behind the boundary's token):
``GET  /api/companion/approvals``           ``{"paired": bool, "confirm_here": bool, "waiting": [held …]}``
``POST /api/companion/approvals/pair``      ``{"key": hex, "proof": hex?}`` — the companion app's key; a
                                          FIRST key is held (428, like a weakening change) until the
                                          person confirms it, then the same POST pairs it; so is a
                                          fresh key while one is paired, unless the pinned app sends it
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
from typing import Any, Awaitable, Callable, Optional

from ... import approvals, attach, notify, shields
from ...approvals import Approvals
from ..request_body import Receive, read_bounded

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


#: Two different keys ask to be the first paired app: neither is confirmed (``Approvals.contested``).
CONTESTED = ("Two different apps ask to pair: neither can be confirmed. Close the one you do not know; "
             "its request expires, then confirm the other, checking its key fingerprint matches the app's.")
ASK = "Waiting for your confirmation in your companion app (or confirm it with your password)."
#: The page script (served at ``/approvals.js``; it lives with the dashboard's other static files).
SCRIPT = Path(__file__).resolve().parents[1] / "static" / "approvals.js"

Scope = dict[str, Any]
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
        body, more = await read_bounded(receive, MAX_BODY_BYTES)
        if more:
            await _json(send, 413, {"ok": False, "errors": [f"a change to protection is at most {MAX_BODY_BYTES} bytes"]})
            return
        try:
            payload = json.loads(body.decode("utf-8-sig") or "{}")
        except (UnicodeDecodeError, ValueError, RecursionError):
            await _json(send, 400, {"ok": False, "errors": ["a change to protection must be a JSON body in UTF-8"]})
            return
        with shields.one_resolution(), attach.one_discovery():
            await self._judged(scope, body, payload, send)

    async def _judged(self, scope: Scope, body: bytes, payload: Any, send: Send) -> None:
        """Refuse, hold or apply the change *payload* (its exact bytes: *body*)."""
        from starlette.concurrency import run_in_threadpool
        route = scope["path"]
        decision = await run_in_threadpool(lambda: approvals.decide(route, payload, body, self.store, self.current()))
        if decision.outcome == approvals.decision.REFUSED:
            await _json(send, 400, {"ok": False, "errors": list(decision.problems)})
        elif decision.outcome == approvals.decision.TOO_LONG:
            await _json(send, 413, {"ok": False, "errors": [approvals.system_prompt.TOO_LONG]})
        elif decision.outcome == approvals.decision.APPLY:
            await self.app(scope, _replay(body, False), send)
        elif decision.outcome == approvals.decision.HELD and decision.held is not None:
            await _json(send, HELD_STATUS, _held_body(self.store, decision.held))
        else:   # fail closed: a decision the gate does not know is never applied (owner review of I1)
            await _json(send, 500, {"ok": False, "errors": ["Blackbox could not decide this change, so it was not made."]})


def _held_body(store: Approvals, held: approvals.Held) -> dict[str, Any]:
    return {"ok": False, "approval": held.as_json(), "errors": [ASK if store.paired() else not_paired(), *held.reasons]}


def held_answer(store: Approvals, request_id: str) -> dict[str, Any]:
    """The gate's 428 body for the change *request_id*, for a route that holds one through the engine; without the
    approval when it was answered or ran out in between (the caller sends its change again)."""
    held = next((each for each in store.waiting() if each.id == request_id), None)
    return _held_body(store, held) if held else {"ok": False, "errors": ["This change is no longer waiting: send it again."]}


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
    gate = approvals.Gate(lambda: store)   # the ONE pairing decision and status, v1's too
    # WHY append to user_middleware instead of add_middleware: add_middleware puts a layer
    # OUTSIDE the ones already there, i.e. before the browser boundary's token check — then an
    # unauthenticated request could raise dialogs. Starlette builds the stack from this list,
    # first = outermost, when the app starts.
    app.user_middleware.append(Middleware(Gate, store=store))

    _register_waiting(app, store, gate)

    @app.get("/approvals.js")
    def approvals_script() -> Any:
        return FileResponse(str(SCRIPT), media_type="application/javascript", headers={"Cache-Control": "no-store"})

    for more_routes in (_register_confirm, _register_terminal, _register_state):   # the page's prompt; blackbox approve; a state
        more_routes(app, store)

    store.companion.alarm = _record_other_program   # a refused program is recorded HIGH (DEC-317)

    @app.post("/api/companion/approvals/pair")
    async def approvals_pair(request: Request) -> Any:
        body = await _small_json(request)
        key, proof = str(body.get("key") or ""), str(body.get("proof") or "")
        caller = await run_in_threadpool(_caller, request, store)
        paired, held = gate.pair(key, proof, caller)   # held: a first key, a fresh one, or a re-signed app's
        if paired:
            return JSONResponse({"ok": True})
        if held is None:
            return JSONResponse({"ok": False, "error": approvals.UPDATE_THE_APP} if caller.outdated else {"ok": False},
                                status_code=403)
        return JSONResponse({"ok": False, "approval": held.as_json(), "errors": [not_paired(), *held.reasons]},
                            status_code=HELD_STATUS)

    @app.post("/api/companion/approvals/answer")
    async def approvals_answer(request: Request) -> Any:
        body = await _small_json(request)
        caller = await run_in_threadpool(_caller, request, store)
        ok = store.answer(str(body.get("id") or ""), body.get("approve") is True, str(body.get("proof") or ""), caller=caller)
        refused = {"ok": False, "error": approvals.UPDATE_THE_APP} if caller.outdated else {"ok": ok}
        return JSONResponse({"ok": ok} if ok else refused, status_code=200 if ok else 403)


def _register_waiting(app: Any, store: Approvals, gate: approvals.Gate) -> None:
    """The companion app's waiting list, with the pairing status v1's ``approvals.pairing`` gives (one ``Gate``)."""
    from fastapi.responses import JSONResponse

    @app.get("/api/companion/approvals")
    def approvals_waiting() -> Any:
        status = gate.pairing()
        return JSONResponse({"paired": status.paired, "confirm_here": status.confirm_here,
                             "confirm_in_terminal": status.confirm_in_terminal,
                             "waiting": [held.as_json() for held in store.waiting()]}, headers={"Cache-Control": "no-store"})


def _caller(request: Any, store: Approvals) -> approvals.Caller:
    """The process behind *request*'s connection, checked by :func:`companion_caller`."""
    from ..session_gate import asker_of
    return companion_caller(asker_of(request), store)


def companion_caller(asker: Any, store: Approvals) -> approvals.Caller:
    """The ONE check of the process that pairs or answers as the companion app, for the pairing routes and v1's
    answer alike (the engine owner's review of S4 piece 4): *asker* (``agent_hooks.Asker``, None when no lookup was
    made) is judged by its running code, by pid, pinned by the start time its lookup read (AO1, AO3). A process an agent started (by any signal: ``Asker.acting_agent``), one
    whose parents could not be read, that runs automated or in an agent's scope, is never the companion app: it is
    checked as no program at all, which a pinned system refuses (DEC-314)."""
    from ... import agent_hooks
    from ...kernel import code_signing
    if not _persons_program(asker):
        return store.companion.caller(None)
    return store.companion.caller(code_signing.bundle_of(asker.program), asker.pid, asker.started,
                                  agent_hooks.process_started)


def _persons_program(asker: Any) -> bool:
    """True for a process that is placed (found, every signal about it read), that acts for no agent by any signal
    (``Asker.acting_agent``: its parents, its responsible process's parents, its sandbox scope) and does not run
    automated: the companion check and the notification deliverer both ask it."""
    return asker is not None and asker.placed and not asker.acting_agent and not asker.automated and bool(asker.program)


def deliverer(asker: Any) -> Optional[notify.Deliverer]:
    """The process behind *asker* as the one that would show Blackbox's notices (``engine.notifications``), None when it
    can not be told apart from others: not the person's own program, or no start time (its pid is used again later)."""
    if not _persons_program(asker) or asker.started is None:
        return None
    return notify.Deliverer(asker.pid, float(asker.started), asker.program)


def is_companion(asker: Any, store: Approvals) -> bool:
    """True when *asker* is the companion app the person paired (it holds the pin): they confirmed it already."""
    return companion_caller(asker, store).holds is True


def _record_other_program(program: str, why: str) -> None:
    """Record HIGH that a program which is not the pinned companion app tried to pair or answer."""
    from ... import audit
    finding = {"identifier": "blackbox-companion-other-program", "category": "escalation", "severity": "high",
               "title": "A program that is not your companion app tried to approve changes", "tool_name": "blackbox-api",
               "confirmed": True, "source": "custom"}
    audit.record(event="approvals.companion_other_program", findings=[finding],
                 detail={"program": program[:512], "why": why})


def _register_confirm(app: Any, store: Approvals) -> None:
    """``POST /api/approvals/confirm``: the page's "Confirm with your password" — the system prompt,
    once per held request; a prompt that could not be shown gives the claim back (BB-025)."""
    from fastapi import Request
    from fastapi.responses import JSONResponse
    from starlette.concurrency import run_in_threadpool

    @app.post("/api/approvals/confirm")
    async def approvals_confirm(request: Request) -> Any:
        """The page's "Confirm with your password": the system prompt, once per held request."""
        body = await _small_json(request)
        held = next((item for item in store.waiting() if item.id == str(body.get("id") or "")), None)
        if held is not None and store.contested(held.id):
            return JSONResponse({"ok": False, "error": CONTESTED}, status_code=409)
        if held is None or not store.mark_prompted(held.id):
            return JSONResponse({"ok": False, "error": "nothing to confirm (unknown, expired or already asked)"}, status_code=409)
        outcome = await run_in_threadpool(approvals.system_prompt.ask, held.reasons)
        if outcome == approvals.system_prompt.NOT_SHOWN:   # no attempt was made: the claim goes back (BB-025)
            store.release_prompt(held.id)
            return JSONResponse({"ok": False, "error": "no password prompt can be shown on this machine: "
                                 + approvals.terminal.HOW}, status_code=503)
        if outcome != approvals.system_prompt.CONFIRMED:
            return JSONResponse({"ok": False, "error": "not confirmed: protection stays on"}, status_code=403)
        return JSONResponse({"ok": store.approve_confirmed(held.id)})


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
        if store.contested(str(body.get("id") or "")):
            return JSONResponse({"ok": False, "error": CONTESTED}, status_code=409)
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
