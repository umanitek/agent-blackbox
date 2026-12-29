"""``GET`` / ``POST /api/shields/{shield_id}/api/{name}`` — a shield's own endpoints.

The routes never name a shield: they look the endpoint up through ``shields.call_api`` and hand
it a :class:`~....shields.ShieldContext` built here from what only the dashboard may use — the
verified graph's network lists (``ruleset.network_indicators``) and its file fingerprints
(``lookup_hashes``), Blackbox's assistant (the one
runner, ``dashboard/assistant/runner.py``) and the current Block/Audit mode.

The root helper's v1 rows (``/api/v1/helper/...``, design §14) are answered here too, by the same ``read`` /
``write`` (:data:`HELPER_V1_TARGETS`, registered on ``app.state.v1_delegates``); a v1 plan read must also be the
helper's signed request (``shields.helper_link.require_signed_plan_request``).

A write is a POST, so the app-wide browser boundary already demands the session token
(KI-028 / LES-006) — but for the endpoints whose handler proves its caller (``session_gate.OPEN_CHANGES``:
the helper's reports, the sandbox broker); its body is capped at ``shields.API_MAX_WRITE_BYTES`` before it is
parsed. Answers are never cached: shield endpoints serve live data.
"""

# No ``from __future__ import annotations`` here: FastAPI must see the handlers' ``Request``
# annotation as the class itself, and that class is imported inside ``register``.
import json
import re
import sys
from dataclasses import dataclass
from typing import Any, Callable, Optional

from ... import agent_hooks, approvals, engine, guard, ruleset, shields
from ...kernel import threat_ids
from ...kernel.constants import DEFAULT_DASHBOARD_PORT
from .. import lifecycle, sync_meter
from ..request_body import read_bounded
from ..assistant import runner as assistant_runner
from .plan_graph import PlanGraph

NO_CACHE = {"Cache-Control": "no-store"}
#: How often the PATH-block guard looks (DEC-265, BB-107). WHY this pace (a security bound, LES-141): with the shell
#: startup files open, an agent that undid Blackbox's block lets the NEXT agent started from a terminal run outside the
#: sandbox; the guard puts it back within this many seconds, and at each session start. Each look costs a few small
#: reads (about 0.05 ms measured), so it is never slowed to save work.
PATH_GUARD_SECONDS = 2.0
#: The process's one reading of the threat graph for the helper's plan (looked up at each reading, so a test's fake is used).
_PLAN_GRAPH = PlanGraph(lambda: ruleset.network_indicators(), lambda: sync_meter.current_state())
_NAME = re.compile(shields.API_NAME_PATTERN)
_SHIELD_ID = re.compile(r"[a-z][a-z0-9-]{0,31}")


def ask_assistant(message: str, settings: Optional[Callable[[], Any]] = None) -> shields.AssistantAnswer:
    """One turn of Blackbox's assistant, as the record a shield receives (*settings*: the app's settings reader)."""
    payload, status = assistant_runner.ask(message, settings=settings)
    if status == 200 and payload.get("ok", True):
        return shields.AssistantAnswer(ok=True, answer=str(payload.get("answer") or ""))
    return shields.AssistantAnswer(ok=False, error=str(payload.get("error") or "Blackbox could not answer."),
                                   needs_model=bool(payload.get("needs_model") or payload.get("model_problem")))


def lookup_hashes(hashes: list) -> tuple:
    """Which of these SHA-256 fingerprints the verified graph lists (a feed may store a hash
    bare or as ``sha256:<hex>``), and whether every one could be asked."""
    asked: dict[str, str] = {}
    for sha in hashes:
        for spelling in (sha, f"sha256:{sha}"):
            asked[threat_ids.ioc_identifier("hash", spelling)] = sha
    found, why = ruleset.peek().verified_subset_answer(asked)
    return frozenset(asked[identifier] for identifier in found if identifier in asked), not why


def finding_owners() -> Any:
    """The agent tracker's resolver for findings rows, as the shields' own record (KI-588)."""
    owner_of = agent_hooks.owners.finding_owners()

    def resolve(row: Any) -> Any:
        found = owner_of(row)
        return shields.InstanceRef(found.agent, found.instance, found.sub_agent) if found is not None else None

    return resolve


def owner_of_pid(pid: int) -> Any:
    """The agent instance a process belongs to by its ancestry (KI-605), as the shields' own record."""
    found = agent_hooks.owners.of_pid(pid)
    return shields.InstanceRef(found.agent, found.instance, found.sub_agent, found.folder) if found is not None else None


def sandboxed_runs() -> list:
    """The live sandboxed agents and the profile each started in, as the shields' own record."""
    return [shields.RunningAgent(run.agent, run.instance, run.pid, run.profile) for run in agent_hooks.owners.sandboxed_runs()]


def peer_of(request: Any) -> Optional[shields.Peer]:
    """The connection *request* came in on, so a broker names the asking process from the socket,
    never from what the request says about itself (review 2026-11-27). None when unknown."""
    client = getattr(request, "client", None)
    if client is None or not client.host or not client.port:
        return None
    return shields.Peer(str(client.host), int(client.port), int(request.url.port or DEFAULT_DASHBOARD_PORT))


def context(body: bytes = b"", headers: Any = None, peer: Optional[shields.Peer] = None,
            settings: Optional[Callable[[], Any]] = None) -> shields.ShieldContext:
    """The context one shield endpoint call receives (*body* / *headers* / *peer*: the request's own; *settings*:
    the app's settings reader, ``engine.Wiring.config`` — a fresh wiring's when None)."""
    return shields.ShieldContext(
        peer=peer,
        request_body=body,
        request_headers={str(name).lower(): str(value) for name, value in dict(headers or {}).items()},
        network_indicators=ruleset.network_indicators,
        network_indicators_now=lambda: ruleset.network_indicators(wait=False),
        plan_graph=_PLAN_GRAPH.now,
        graph_reachable=ruleset.graph_reachable,
        graph_sync_state=sync_meter.current_state,
        ask_assistant=lambda message: ask_assistant(message, settings),
        lookup_hashes=lookup_hashes,
        blocking=engine.Wiring.settings_now(settings).mode == "block",
        finding_owners=finding_owners,
        tool_call_verdict=lambda tool, args, agent="": guard.tool_call_verdict(tool_name=tool, args=args, agent=agent),
        owner_of_pid=owner_of_pid,
        launch_folder_of_pid=agent_hooks.launch_folder,
        sandboxed_runs=sandboxed_runs,
    )


def _valid(shield_id: str, name: str) -> bool:
    return bool(_SHIELD_ID.fullmatch(shield_id) and _NAME.fullmatch(name))


def _ask_on_refusal(seen: agent_hooks.RefusalSeen) -> None:
    """Observer: a sandbox refusal an agent's hook saw may ask the person (sandbox permissions)."""
    shields.permission_refused(seen.kind, seen.name, seen.agent, seen.instance, seen.folder, seen.pid)


def _guard_at_session_start(begun: agent_hooks.SessionStart) -> None:
    """At each agent session start: the PATH block put right, and the OS asked whether the agent's process really runs
    in the sandbox — HERE, outside every sandbox, about the hook process named while its request was open (never a pid
    a body names; a hook inside the sandbox could not ask)."""
    shields.guard_path_block()
    shields.check_agent_session(begun.agent, begun.session, begun.pid, begun.started)


def _keep_path_block(app: Any) -> None:
    """Blackbox's PATH block is kept in force on a beat and at each agent session start (DEC-265): see PATH_GUARD_SECONDS."""
    lifecycle.run_in_background(app, name="blackbox-path-guard", passes=sys.maxsize, pause_s=PATH_GUARD_SECONDS,
                                calls=[shields.guard_path_block])
    agent_hooks.on_session_start(_guard_at_session_start)
    agent_hooks.refuse_sessions_with(shields.session_refusal)


def register(app: Any) -> None:
    """Adds the two routes to *app*, and holds a loosening of the agents' Homebrew installs
    (``agent_packages``) and of the sandbox permissions (``agent_sandbox``) for the person's approval."""
    approvals.SECTION_JUDGES[shields.PACKAGE_INSTALLS] = shields.package_installs_weakening
    approvals.SECTION_JUDGES[shields.AGENT_SANDBOX] = shields.agent_sandbox_weakening
    agent_hooks.on_sandbox_refusal(_ask_on_refusal)
    # A refusal's note says how the agent goes on once the person allows it (DEC-257): asked now, or at the next start.
    agent_hooks.answer_retry_with(shields.permission_retry_route)
    agent_hooks.name_folder_rules_with(shields.folder_rule_on)   # and names the person's folder rule when that is why
    _keep_path_block(app)
    # A sandboxed run's refused Docker connect is judged by the profile it started with: this
    # process runs OUTSIDE the sandbox and sees the live socket, never the mask (KI-685).
    agent_hooks.answer_hidden_sockets_with(shields.run_hides_socket)
    # The root helper's git-config events are judged by the guard's .git/config watch, against its snapshot (DEC-218).
    shields.judge_git_config_with(guard.git_config_outside_change)
    _register_endpoints(app, engine.Wiring.of(app).config)   # the app's settings reader (I2)


@dataclass(frozen=True)
class HelperTarget:
    """The shield endpoint a root helper v1 row is answered by: ``/api/shields/{shield}/api/{name}``."""

    shield: str
    name: str


#: Each root helper v1 row (``engine.contract``, tag ``helper``, design §14) and the shield endpoint that answers it.
#: The Rust helper's ``V1_ROUTES`` table pairs the same paths (a drift test holds both to this).
HELPER_V1_TARGETS = {
    "helper.plan.network": HelperTarget("network-shield", "enforcement"),
    "helper.plan.files": HelperTarget("file-shield", "watch-plan"),
    "helper.plan.system": HelperTarget("network-shield", "system-plan"),
    "helper.report.network": HelperTarget("network-shield", "enforcer-report"),
    "helper.report.files": HelperTarget("file-shield", "file-report"),
    "helper.report.system": HelperTarget("network-shield", "system-report"),
    "helper.report.incident": HelperTarget("network-shield", "incident-collection"),
}


def _refused(refusal: shields.ShieldApiError) -> Any:
    """A shield endpoint's refusal in its own shape, ``{"error": "<message>"}``. WHY not the v1 envelope, also on the
    root helper's v1 rows this module answers (:func:`_delegate`): the root helper reads this shape, and an installed
    helper is not updated with the engine, so the shape stays (decided in the 1.10 review)."""
    from fastapi.responses import JSONResponse
    return JSONResponse({"error": refusal.message}, status_code=refusal.status, headers=NO_CACHE)


def _register_endpoints(app: Any, settings: Callable[[], Any]) -> None:
    """The two shield endpoint routes, and the root helper's v1 rows answered by the very same code (:func:`_delegate`)."""
    from fastapi import Request
    from fastapi.responses import JSONResponse, Response
    from starlette.concurrency import run_in_threadpool

    def answer(shield_id: str, method: str, name: str, data: Any, raw: bytes = b"", headers: Any = None,
               peer: Optional[shields.Peer] = None) -> Any:
        if not _valid(shield_id, name):
            return JSONResponse({"error": "unknown shield endpoint"}, status_code=404, headers=NO_CACHE)
        try:
            result = shields.call_api(shield_id, method, name, context(raw, headers, peer, settings), data)
            if isinstance(result, shields.RawAnswer):   # signed bytes: sent exactly as built
                return Response(content=result.body, media_type="application/json", headers={**NO_CACHE, **dict(result.headers)})
            return JSONResponse(result, headers=NO_CACHE)
        except shields.ShieldApiError as refusal:
            return _refused(refusal)

    def read(shield_id: str, name: str, request: Request) -> Any:
        return answer(shield_id, "GET", name, dict(request.query_params), headers=request.headers, peer=peer_of(request))

    async def write(shield_id: str, name: str, request: Request) -> Any:
        raw, more = await read_bounded(request.receive, shields.API_MAX_WRITE_BYTES)   # never held whole (DASH3)
        if more:
            return JSONResponse({"error": "request too large"}, status_code=413, headers=NO_CACHE)
        try:
            body = json.loads(raw.decode("utf-8-sig") or "{}")
        except (ValueError, RecursionError):
            return JSONResponse({"error": "body must be JSON"}, status_code=400, headers=NO_CACHE)
        if not isinstance(body, dict):
            return JSONResponse({"error": "body must be a JSON object"}, status_code=400, headers=NO_CACHE)
        # WHY the thread pool: an endpoint may take minutes (an assistant answer); run in
        # this async route directly it would stall every other request of the dashboard.
        return await run_in_threadpool(answer, shield_id, "POST", name, body, raw, request.headers, peer_of(request))

    app.add_api_route("/api/shields/{shield_id}/api/{name}", read, methods=["GET"])
    app.add_api_route("/api/shields/{shield_id}/api/{name}", write, methods=["POST"])
    delegates = {route.operation: _delegate(route, HELPER_V1_TARGETS[route.operation], read, write)
                 for route in engine.contract.ROUTES if route.internal}
    app.state.v1_delegates = {**getattr(app.state, "v1_delegates", {}), **delegates}


def _delegate(route: Any, target: HelperTarget, read: Callable[..., Any], write: Callable[..., Any]) -> Callable[[Any], Any]:
    """The v1 handler of one root helper row (``dashboard.v1_routes.DELEGATED``): the old shield endpoint's own
    ``read`` / ``write``, with the request's exact bytes, headers and peer — so a v1 row can never skip the shield's
    ``helper_link`` checks (a report's v2 signature stays the shield's own first step). A plan read must also be the
    helper's signed request (design §14.2.5), checked against the ROUTE's canonical path, never the request's
    spelling (LES-105), before the plan is built."""
    from starlette.concurrency import run_in_threadpool

    if route.method == "POST":
        return lambda request: write(target.shield, target.name, request)

    def signed_read(request: Any) -> Any:
        try:
            shields.helper_link.require_signed_plan_request(request.headers, "GET", route.path, request.query_params)
        except shields.ShieldApiError as refusal:
            return _refused(refusal)
        return read(target.shield, target.name, request)

    async def plan(request: Any) -> Any:
        return await run_in_threadpool(signed_read, request)

    return plan
