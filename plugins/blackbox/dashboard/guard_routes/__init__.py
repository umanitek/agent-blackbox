"""The verdict a runtime that is not Hermes asks for before each tool call (2026-11-20).

* ``POST /api/guard/verdict`` ``{"tool_name": str, "args": object | str, "cwd": str}`` →
  ``{"findings": [...], "blocked": [identifier], "decision": str, "message": str, "notes": [str]}`` —
  :func:`guard.tool_call_verdict`: the same checks a Hermes agent's hook runs (verified threat
  graph, protected paths, every shield, kill list, local overrides); ``notes`` say what could not
  be checked (a lockfile too large to read), for the asker to record on its session.
* ``POST /api/guard/after`` — the same body, AFTER the tool ran → the same answer shape from
  :func:`guard.after_tool_call_verdict`: the packages an install added to its lockfile (a verified
  one that landed is a critical flag whose advice names the removal). Never blocks (KI-602).

WHY: the OpenClaw plugin carried its own copy of the checks, and the copy fell behind — a real
OpenClaw agent installed a package the verified graph lists as malware and read a wallet key
while Hermes blocked both on the same machine. Asking here means one implementation judges both.
Nothing is recorded by this route; the asking runtime records the finding under its own agent.

Who may ask: a local process, without the change token (``dashboard.session_gate.OPEN_CHANGES``: the
agent-side callers carry none — BB-PENDING-d11842: OpenClaw took it from ``/api/session``, which gives it to
paired browsers only, so every verdict ask was refused). A web page is still refused by the boundary's Origin
check (KI-028 / LES-006); the route judges and records nothing, so an agent asking learns only what its own
hook would tell it. The body is bounded (:data:`MAX_BODY_BYTES`): a call too large (413) or not readable (400) was not
judged, and the asker refuses it. A broken Blackbox answers 503 and the asker falls back to its own checks.
"""

# No ``from __future__ import annotations`` here: FastAPI must see the handler's ``Request``
# annotation as the class itself, and that class is imported inside ``register``.
import json
import logging

from ...kernel import path_spelling
from typing import Any, Callable

logger = logging.getLogger(__name__)

NO_CACHE = {"Cache-Control": "no-store"}
#: The largest request read: a tool call's arguments (a long command, a file being written).
MAX_BODY_BYTES = 16 * 1024 * 1024
#: The longest tool name kept; of a longer one its two ends (an MCP server chooses its tools' names).
MAX_TOOL_NAME_CHARS = 120
#: The longest working folder accepted (where a relative script or lockfile is looked for).
MAX_CWD_CHARS = 500

Cache = Callable[..., Any]


#: The folder a token-free caller's call is judged in (security review V2): its process's own working folder, narrowed
#: to the body's only inside it; "" when not known (the one rule, kernel.path_spelling).
folder_of = path_spelling.narrowed_folder


def register(app: Any, swr: Cache) -> None:
    """Add the verdict route to *app* (called once by the dashboard; *swr* is not used —
    a verdict is never cached)."""
    from fastapi import Request
    from fastapi.concurrency import run_in_threadpool
    from fastapi.responses import JSONResponse

    from ... import guard
    from .. import session_gate

    async def answer(request: Request, judge: Callable[..., Any], what: str) -> Any:
        raw = await request.body()
        if len(raw) > MAX_BODY_BYTES:
            return JSONResponse({"error": "request too large"}, status_code=413, headers=NO_CACHE)
        try:
            body = json.loads(raw.decode("utf-8-sig") or "{}")
        except (ValueError, RecursionError):
            return JSONResponse({"error": "body must be JSON"}, status_code=400, headers=NO_CACHE)
        tool_name = body.get("tool_name") if isinstance(body, dict) else None
        if not isinstance(tool_name, str) or not tool_name.strip():
            return JSONResponse({"error": "tool_name must be a string"}, status_code=400, headers=NO_CACHE)
        if len(tool_name) > MAX_TOOL_NAME_CHARS:
            half = MAX_TOOL_NAME_CHARS // 2
            tool_name = tool_name[:half - 1] + "…" + tool_name[-half:]
        asked = body.get("cwd") if isinstance(body.get("cwd"), str) else ""
        # Who asks, from the connection (security review V3); the body's agent or pid are never believed.
        asker = await run_in_threadpool(session_gate.asker_of, request)
        try:
            # Off the event loop: one call that takes long to judge must not keep every other answer waiting.
            # act=False: a caller with no token only learns a verdict; no snapshot is taken or taken back (V1, V2).
            verdict = await run_in_threadpool(judge, tool_name=tool_name, args=body.get("args"), agent=asker.agent,
                                              cwd=folder_of(asker.cwd, asked[:MAX_CWD_CHARS]), act=False)
        except Exception:   # health: allow BLE001 -- any failure is "could not tell": 503, the asker uses its own checks
            logger.warning("blackbox dashboard: could not judge a %s call %s for another runtime", tool_name[:40], what,
                           exc_info=True)
            return JSONResponse({"error": "verdict unavailable"}, status_code=503, headers=NO_CACHE)
        return JSONResponse(verdict, headers=NO_CACHE)

    @app.post("/api/guard/verdict")
    async def guard_verdict(request: Request) -> Any:
        return await answer(request, guard.tool_call_verdict, "before it runs")

    @app.post("/api/guard/after")
    async def guard_after(request: Request) -> Any:
        return await answer(request, guard.after_tool_call_verdict, "after it ran")
