"""The coding agents Blackbox protects through their own hooks (``agent_hooks``), over HTTP.

* ``GET  /api/agent-hooks`` → ``{"agents": [AgentRow…], "kinds": [...]}`` — every coding agent
  found here or hooked, with its honest state and its recent sessions (hashed ids only).
* ``POST /api/agent-hooks/event`` — one event from the hook runner: a ``pre_tool`` answered with
  the guard's verdict ``{"decision": "allow" | "block", "message"}`` first, on its own threads
  (:data:`HOOK_THREADS`), and recorded right after on the recorder thread (KI-552). 400 for a
  malformed event; 503 when it could not be judged here. The runner then judges the event itself
  (``agent_hooks.protect.judge_here``): a tool call, a prompt or a tool's output is judged locally,
  a tool call not judged in time is refused, and any other event goes on unjudged.
* ``POST /api/agent-hooks/protection`` ``{"kind": <agent id>, "enabled": bool}`` — install or
  remove an agent's hooks (Protect / Stop protecting, on the dashboard or in a companion app).

Both POSTs pass the app-wide browser boundary (Host + Origin), so a web page cannot reach them; the
protection change also needs the change token (``dashboard.session_gate``), an event needs none: any
local program can send one, so an event is RECORDED only when
the agent's own hook runner holds the connection it came in on (DEC-144, ``agent_hooks.Sender``);
any other is answered and counted, never kept as the agent's activity. While "Protect new agents automatically" is on, a background sweep
hooks a newly installed agent — or a config home a running agent uses — within
:data:`OBSERVE_SECONDS` and repairs every hook every :data:`SWEEP_SECONDS` (``agent_hooks.sweep``). Whatever that
setting says, the hook watch (``agent_hooks.keep_hooks``) puts back a hook of Blackbox's removed or
changed outside Blackbox, and records it as a HIGH finding, every :data:`OBSERVE_SECONDS`. The instance views (live tree, history, one
instance, profiles) are in :mod:`.instances`.
"""

# No ``from __future__ import annotations`` here: FastAPI must see the handlers' ``Request``
# annotation as the class itself.
import asyncio
import json
import logging
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from typing import Any, Callable, Mapping

from ...kernel.config import hook_payload_limit_mb
from ..request_body import read_bounded

logger = logging.getLogger(__name__)

NO_CACHE = {"Cache-Control": "no-store"}
#: The largest request read by the routes other than the hook event.
MAX_BODY_BYTES = 1024 * 1024
#: Room for an event's own fields (agent, session, model, sandbox profile…) beside the payload's content.
EVENT_ENVELOPE_BYTES = 64 * 1024


def event_limit_bytes() -> int:
    """The largest hook event read: the pre-tool payload limit the person chose
    (``hook_payload_limit_mb``, the same one the runner reads) plus :data:`EVENT_ENVELOPE_BYTES`.
    WHY one limit: an event the runner read whole but this route refused was taken for "the
    dashboard did not answer" and judged by the runner's fallback instead."""
    return hook_payload_limit_mb() * 1024 * 1024 + EVENT_ENVELOPE_BYTES
#: A full sweep (hooks repaired, every agent re-checked) at least this often.
SWEEP_SECONDS = 300.0
#: How often the cheap look runs: the process observer (``agent_hooks.tracking.observe_now`` — a
#: running agent that names a config home Blackbox has not hooked) and which agents are on this
#: machine (a few file checks and PATH lookups). Either is hooked at once, not at the next full
#: sweep.
OBSERVE_SECONDS = 5.0
_FIRST_LOOK_SECONDS = 20.0

#: The threads that answer hook events — the agents' hot path — kept apart from the shared pool
#: that serves pages, long-polls (the live view, the notifications feed hold a thread for up to
#: 25 s each) and reads. WHY (KI-552): under 40 events a second the shared pool was full, and a
#: hook waited for a free thread longer than for its verdict.
HOOK_THREADS = 8
_verdicts = ThreadPoolExecutor(max_workers=HOOK_THREADS, thread_name_prefix="blackbox-hook-verdict")

Cache = Callable[..., Any]
_sweeper: dict[str, Any] = {"thread": None}


def should_sweep(present: frozenset[str], seen: frozenset[str] | None, since_last: float) -> bool:
    """True when the agents on this machine changed since the last sweep (one was installed or
    removed), or the last sweep is :data:`SWEEP_SECONDS` old. WHY (E2E 2026-11-21): a coding agent
    installed after Blackbox stayed unhooked — unprotected — for up to five minutes."""
    return present != seen or since_last >= SWEEP_SECONDS


class _Sweeper:
    """The background look, one :meth:`step` every :data:`OBSERVE_SECONDS`: the process observer
    looks (a running agent's moved config home is learned), then the agents are hooked when a
    home was learned, the agents on this machine changed, or the last full sweep is
    :data:`SWEEP_SECONDS` old. Pattern: a small **State** holder for the loop, so one step can be
    run and checked on its own."""

    def __init__(self) -> None:
        self.seen: frozenset[str] | None = None
        self.last = float("-inf")
        self.runner_installed = False

    def step(self) -> bool:
        """One look; True when it swept."""
        import time

        from ... import agent_hooks
        if not self.runner_installed:
            # WHY here, once per engine (engine SDK U4): the runner's lookup and judge-here.json are what OpenClaw's
            # listener proof asks, and a machine with only OpenClaw has no hooked install to write them. The engine
            # composes attach and agent_hooks (attach may not import agent_hooks), so it calls the hooked install's
            # own writer: one writer of the runner's folder, whichever agent is protected.
            try:
                agent_hooks.install_runner()
                self.runner_installed = True
            # WHY every exception (security review AX1): any failure here — a full disk, a damaged judge-here.json
            # that does not decode — must never end the round before the hook watch below, or the tamper watch,
            # present() and the alarms would stop for as long as the engine runs; it is tried again next look.
            except Exception:   # health: allow BLE001 -- the hook watch below must run whatever went wrong here
                logger.warning("blackbox dashboard: the hook runner's files could not be written", exc_info=True)
        agent_hooks.tracking.observe_now()
        present = agent_hooks.present()
        # A config home learned since the last look (a hook event or a running agent named it)
        # is hooked now, not at the next full sweep.
        swept = False
        if agent_hooks.tracking.new_profiles() or should_sweep(present, self.seen, time.monotonic() - self.last):
            agent_hooks.sweep()
            _sandbox_what_is_new()
            self.seen, self.last = present, time.monotonic()
            swept = True
        # Every look, whatever "Protect new agents automatically" says: a hook of Blackbox's that was
        # removed or changed outside Blackbox is said (HIGH) and put back within OBSERVE_SECONDS
        # (security finding 2026-11-24, Linux round L4: 90 s later nothing had been put back).
        agent_hooks.keep_hooks()
        # The threat graph not answering is said once per episode (L8, BB-LINUX-PENDING-7227a5's silent part).
        from .. import sync_meter
        sync_meter.lookup_alarm.check()
        return swept


def _sandbox_what_is_new() -> None:
    """An agent installed since is sandboxed from its next start (BB-363): the sweep has just hooked it. One already running
    stays as it started."""
    from ... import shields
    if added := shields.sandbox_new_agents():
        logger.info("blackbox dashboard: %s will start inside the agent sandbox", ", ".join(added))


def _sweep_forever() -> None:
    stop = threading.Event()
    sweeper = _Sweeper()
    wait = _FIRST_LOOK_SECONDS
    while not stop.wait(wait):
        wait = OBSERVE_SECONDS
        try:
            sweeper.step()
        except Exception:   # health: allow BLE001 -- a sweep that fails tries again next round
            logger.warning("blackbox dashboard: the agent hooks sweep failed", exc_info=True)


def _sender(scope: Mapping[str, Any]) -> Any:
    """The connection a hook event came in on (``agent_hooks.Sender``): the event is recorded only
    when the agent's own hook runner holds it (DEC-144) — the token is no secret from a local
    program. Judged while the connection is still open, before the answer is sent."""
    from ... import agent_hooks
    return agent_hooks.Sender(*(_port(scope.get(side)) for side in ("client", "server")))


def _port(address: Any) -> int:
    """The port of an ASGI ``client`` / ``server`` address; 0 when there is none."""
    port = address[1] if isinstance(address, (tuple, list)) and len(address) == 2 else 0
    return port if isinstance(port, int) and port > 0 else 0


def _also(app: Any) -> None:
    """The instance views' routes, and the sweep (once per process)."""
    from .instances import register as register_instances
    register_instances(app)
    if _sweeper["thread"] is None:
        _sweeper["thread"] = threading.Thread(target=_sweep_forever, name="blackbox-agent-hooks-sweep", daemon=True)
        _sweeper["thread"].start()


def _agent_rows() -> list[dict[str, Any]]:
    """Every agent row, with whether File Shield's sandbox still starts it. WHY: an agent's hook
    switch and its sandbox are two layers with two switches; the list says both, or "off" reads
    as unprotected while the agent still runs sandboxed (FIX-0581). Stopping the hooks says so
    before the person confirms (``approvals.weakening``)."""
    from ... import agent_hooks
    from ...shields import sandboxed_agents
    sandboxed = sandboxed_agents()
    return [{**asdict(row), "sandboxed": row.id in sandboxed} for row in agent_hooks.rows()]


#: What the status page says where this OS has no lookup to prove the dashboard to the hooks with (DEC-176).
IDENTITY_NOT_CHECKED = "dashboard identity not checked on this system"


def dashboard_identity() -> dict[str, Any]:
    """Whether the hooks prove that what answers on the dashboard's port is this dashboard (DEC-176):
    ``{"checked": bool, "note": str, "judged_here": {reason: {count, last}}}`` — checked only where the
    OS has a lookup (Linux today); *judged_here* counts the calls the hooks judged themselves, and why."""
    from ... import agent_hooks

    checked = sys.platform in agent_hooks.RUNNER_LOOKUPS
    return {"checked": checked, "note": "" if checked else IDENTITY_NOT_CHECKED, "judged_here": agent_hooks.unverified.dashboard_counts()}


def _also_v1_hooks_event(app: Any, route: Callable[[Any], Any]) -> Callable[[Any], Any]:
    """*route*'s decorator, which also makes the handler answer the v1 contract's ``hooks.event``
    (``/api/v1/hooks/event``, ``v1_routes.DELEGATED``): the hook runner sends there first, and to
    ``/api/agent-hooks/event`` only on an engine older than v1. One handler, so both judge and record alike."""
    def decorate(handler: Any) -> Any:
        app.state.v1_delegates = {**getattr(app.state, "v1_delegates", {}), "hooks.event": handler}
        return route(handler)
    return decorate


async def _body(request: Any, limit: int = MAX_BODY_BYTES) -> Any:
    """*request*'s JSON body, read no further than *limit* bytes (ValueError past it, or when it is not JSON).
    WHY read_bounded, not ``request.body()``: that holds the whole body before its size is known, and the v1 hook
    event is open to every caller (DASH3)."""
    raw, more = await read_bounded(request.receive, limit)
    if more:
        raise ValueError("request too large")
    return json.loads(raw.decode("utf-8-sig") or "{}")


def register(app: Any, swr: Cache) -> None:
    """Add the agent-hooks routes to *app* and start the sweep (once per process)."""
    from fastapi import Request
    from fastapi.concurrency import run_in_threadpool
    from fastapi.responses import JSONResponse

    from ... import agent_hooks

    @app.get("/api/agent-hooks")
    def agent_hooks_list() -> Any:
        return JSONResponse({"agents": _agent_rows(), "kinds": list(agent_hooks.KINDS),
                             "dashboard_identity": dashboard_identity()}, headers=NO_CACHE)

    @_also_v1_hooks_event(app, app.post("/api/agent-hooks/event"))
    async def agent_hooks_event(request: Request) -> Any:
        body: Any = None
        try:
            body = await _body(request, event_limit_bytes())
            # The verdict on the hook threads (off the event loop and the shared pool); the
            # bookkeeping follows on the recorder thread after the agent has its answer.
            answer = await asyncio.get_running_loop().run_in_executor(_verdicts, agent_hooks.answer_event, body, _sender(request.scope))
            return JSONResponse(answer, headers=NO_CACHE)
        except (ValueError, RecursionError) as exc:
            return JSONResponse({"error": str(exc)[:200]}, status_code=400, headers=NO_CACHE)
        except Exception:   # health: allow BLE001 -- "could not judge": 503, the runner judges it locally
            agent = body.get("agent") if isinstance(body, dict) else ""
            if agent in agent_hooks.KINDS:
                agent_hooks.note_error(agent)
            logger.warning("blackbox dashboard: an agent hook event could not be checked", exc_info=True)
            return JSONResponse({"error": "could not check the event"}, status_code=503, headers=NO_CACHE)

    @app.post("/api/agent-hooks/protection")
    async def agent_hooks_protection(request: Request) -> Any:
        try:
            body = await _body(request)
        except (ValueError, RecursionError) as exc:
            return JSONResponse({"error": str(exc)[:200]}, status_code=400, headers=NO_CACHE)
        kind, enabled = body.get("kind") if isinstance(body, dict) else None, body.get("enabled") if isinstance(body, dict) else None
        if kind not in agent_hooks.KINDS or not isinstance(enabled, bool):
            return JSONResponse({"error": "kind must be a known agent and enabled true or false"}, status_code=400, headers=NO_CACHE)
        result = await run_in_threadpool(agent_hooks.set_protection, kind, enabled)
        return JSONResponse(result, status_code=200 if result["ok"] else 400, headers=NO_CACHE)

    _also(app)
