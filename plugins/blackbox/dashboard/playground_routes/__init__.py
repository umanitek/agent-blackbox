"""The dashboard's Playground: sandbox mode's panel and its two API routes (2026-10-21).

* ``GET /playground.js`` — the panel script (draws ``#playground-root``, sets the
  page's sandbox colour);
* ``GET /api/playground`` — sandbox mode on/off, sharing on/off, this node's own
  sandbox tests and the graph's sandbox lane (what every member shared there);
* ``GET /api/playground/graph`` and ``GET /api/playground/threat`` — the sandbox lane in
  the Community graph's own response shapes; in sandbox mode the dashboard's Community
  tab reads these instead of ``/api/graph`` / ``/api/threat`` (display only);
* ``GET /api/playground/local`` — this node's sandbox tests as findings rows, as local
  activity and as Agent activity entries; in sandbox mode the dashboard lists them beside
  the real findings, in the Local tab and in Agent activity, tagged SANDBOX, and alerts on
  new ones the way it alerts on real findings (product decision, 2026-10-27) — counts stay the real ones;
* ``POST /api/playground/run`` ``{"kind": "domain"}`` — run one sandbox test
  (:func:`playground.run_test`); 409 with a plain reason when it cannot run;
* ``GET /api/playground/wallets`` — the shields' wallet tests for this machine (every
  wallet found here, generated seed phrases and keys; never a generated secret);
* ``POST /api/playground/wallets/run`` ``{"id": "vault:metamask:…"}`` — run one through the
  real check, local only (:func:`playground.run_wallet_test`); 409 with the reason.

The POST is a state change, so the app-wide browser boundary already demands
the session token on it (KI-028 / LES-006); nothing here bypasses that.
"""

# No ``from __future__ import annotations``: FastAPI must see a handler's ``Request`` annotation as the class itself,
# and that class is imported inside ``register`` (as ``shields_routes.api_routes`` does).

from pathlib import Path
from typing import Any, Callable, Optional

#: The panel script, kept with the dashboard's other static files (``dashboard/static/``).
SCRIPT = Path(__file__).resolve().parents[1] / "static" / "playground.js"
NO_CACHE = {"Cache-Control": "no-store"}

Cache = Callable[..., Any]
#: Reads the sandbox lane for a config: the node itself, or (in the routes) the dashboard's cache.
LaneReader = Callable[[Any], Any]
#: How old a cached sandbox lane may be (LES-040: a recurring node query is cached — the panel
#: polls every 5 s per tab and Hermes Desktop every 4 s; a member's new test shows within this).
LANE_TTL_SECONDS = 10.0


#: Reads the Blackbox settings: the app's ``engine.Wiring.config`` (a fresh wiring's when None).
Settings = Callable[[], Any]


def _read_now(cfg: Any) -> Any:
    from ... import playground
    return playground.read_lane(cfg)


def state_payload(lane_of: LaneReader = _read_now, settings: Optional[Settings] = None) -> dict[str, Any]:
    """Everything the panel draws, in one read."""
    from ... import engine, playground

    cfg = engine.Wiring.settings_now(settings)
    view = lane_of(cfg) if cfg.community_sandbox else None
    return {
        "sandbox": cfg.community_sandbox,
        "sharing": cfg.community_enabled,
        "graph": cfg.context_graph_id,
        "kinds": list(playground.KINDS),
        "run_budget_s": playground.RUN_BUDGET_S,   # the panel's own wait for one test is a little longer
        "tests": playground.recent_tests(limit=20) if cfg.community_sandbox else [],
        "lane": _safe_lane(view.to_dict()) if view is not None else {"graph": cfg.context_graph_id, "readable": False,
                                                                     "agents": 0, "entries": []},
    }


# The lane is what OTHER members wrote: every string in it is sanitized like the community tier's
# (``ruleset.browse_page.safe_text`` — stripped, clamped, defanged; identifiers verbatim but stripped), never served raw.

def _safe_lane(lane: dict[str, Any]) -> dict[str, Any]:
    from ...ruleset import browse_page
    lane["entries"] = [{**entry, "identifier": browse_page.safe_identifier(entry["identifier"]),
                        "reporter": browse_page.safe_text(entry["reporter"], 64), "severity": browse_page.safe_text(entry["severity"], 16),
                        "fields": [(browse_page.safe_text(key, 64), browse_page.safe_text(value, 300)) for key, value in entry["fields"]]}
                       for entry in lane["entries"]]
    return lane


def _safe_detail(detail: dict[str, Any]) -> dict[str, Any]:
    from ...ruleset import browse_page
    out = {browse_page.safe_text(key, 64): (browse_page.safe_text(value, 300) if isinstance(value, str) else value) for key, value in detail.items()}
    out["identifier"] = browse_page.safe_identifier(detail["identifier"])
    if "sandboxReporters" in detail:
        out["sandboxReporters"] = [browse_page.safe_text(reporter, 64) for reporter in detail["sandboxReporters"]]
    return out


def _sandbox_view(lane_of: LaneReader, settings: Optional[Settings] = None) -> Any:
    """The sandbox lane when sandbox mode is on, else an empty unreadable view."""
    from ... import engine, playground

    cfg = engine.Wiring.settings_now(settings)
    return lane_of(cfg) if cfg.community_sandbox else playground.LaneView(cfg.context_graph_id, False, ())


def graph_payload(q: str, category: str, ecosystem: str, offset: int, limit: int,
                  lane_of: LaneReader = _read_now, settings: Optional[Settings] = None) -> dict[str, Any]:
    """The sandbox lane as a Community graph page."""
    from ... import playground

    from ...ruleset import browse_page

    page = playground.graph.graph_page(_sandbox_view(lane_of, settings), q=q, category=category, ecosystem=ecosystem,
                                       offset=offset, limit=limit)
    page["threats"] = [{**threat, "identifier": browse_page.safe_identifier(threat["identifier"]), "name": browse_page.safe_text(threat["name"]),
                        "severity": browse_page.safe_text(threat["severity"], 16)} for threat in page["threats"]]
    return page


def threat_payload(identifier: str, lane_of: LaneReader = _read_now, settings: Optional[Settings] = None) -> dict[str, Any]:
    """One sandbox threat as a Community threat detail."""
    from ... import playground

    return _safe_detail(playground.graph.threat_detail(_sandbox_view(lane_of, settings), identifier))


def _emptied(value: Any, keys: frozenset[str]) -> Any:
    from ... import audit
    return audit.without(value, keys)


def local_payload(settings: Optional[Settings] = None, *, show: Callable[[Any, frozenset[str]], Any] = _emptied
                  ) -> dict[str, Any]:
    """This node's sandbox tests for the findings table and the Local tab (empty outside sandbox mode). *show(value,
    keys)*: the route's gate for the person's conversation, as the real activity reads gate it
    (``activity_routes.shown``, BB-134); by default it is emptied, and the Local tab's evidence and commands too."""
    from ... import audit, engine, playground

    if not engine.Wiring.settings_now(settings).community_sandbox:
        return {"sandbox": False, "findings": [], "audit": [],
                "local": {"sessions": [], "sessionCount": 0, "threatCount": 0}}
    payload = {"sandbox": True, "findings": playground.recent_tests(limit=100), "audit": playground.sandbox_audit(),
               "local": playground.sandbox_activity()}
    return {**show({key: payload[key] for key in ("findings", "audit")}, audit.CONVERSATION_KEYS), "sandbox": True,
            "local": show(payload["local"], audit.CONVERSATION_KEYS | audit.QUOTING_KEYS)}


def _gate(request: Any) -> Callable[[Any, frozenset[str]], Any]:
    """The real activity reads' gate (``activity_routes.shown``) for this request, on this route."""
    from ..activity_routes import shown
    return lambda value, keys: shown(request, "/api/playground/local", value, keys)


def run_payload(body: Any) -> tuple[int, dict[str, Any]]:
    """(status, body) for one POST: 200 with the result, 409 with the reason it cannot run."""
    from ... import playground

    kind = str(body.get("kind") or "") if isinstance(body, dict) else ""
    try:
        return 200, {"ok": True, "result": playground.run_test(kind).to_dict()}
    except playground.PlaygroundRefused as exc:
        return 409, {"ok": False, "error": str(exc)}


def wallet_list_payload(settings: Optional[Settings] = None) -> dict[str, Any]:
    """The wallet tests the panel lists (empty outside sandbox mode)."""
    from ... import engine, playground

    return {"tests": playground.wallet_tests() if engine.Wiring.settings_now(settings).community_sandbox else []}


def wallet_run_payload(body: Any) -> tuple[int, dict[str, Any]]:
    """(status, body) for one wallet test: 200 with the result, 409 with the reason it cannot run."""
    from ... import playground

    test_id = str(body.get("id") or "") if isinstance(body, dict) else ""
    try:
        return 200, {"ok": True, "result": playground.run_wallet_test(test_id).to_dict()}
    except playground.PlaygroundRefused as exc:
        return 409, {"ok": False, "error": str(exc)}


def _cached_lanes(swr: Cache) -> LaneReader:
    """The sandbox lane read through *swr*: one node query per graph per :data:`LANE_TTL_SECONDS`."""
    from ... import playground

    def cached_lane(cfg: Any) -> Any:
        graph = cfg.context_graph_id
        view = swr(f"playground:lane:{graph}", lambda: playground.read_lane(cfg), None, LANE_TTL_SECONDS)
        return view if view is not None else playground.LaneView(graph, False, ())   # first read still in flight
    return cached_lane


def register(app: Any, swr: Cache) -> None:
    """Add the panel script and the Playground routes to *app*. The sandbox lane is read through
    *swr* (the dashboard's stale-while-revalidate node cache): one node query per graph per
    :data:`LANE_TTL_SECONDS`, however many tabs poll — never one per request."""
    from fastapi import Body, Query, Request
    from fastapi.responses import FileResponse, JSONResponse
    from ... import engine

    settings = engine.Wiring.of(app).config   # the app's settings reader (I2)
    cached_lane = _cached_lanes(swr)

    @app.get("/playground.js")
    def playground_script() -> Any:
        return FileResponse(str(SCRIPT), media_type="application/javascript", headers=NO_CACHE)

    @app.get("/api/playground")
    def playground_state() -> Any:
        return JSONResponse(state_payload(cached_lane, settings), headers=NO_CACHE)

    @app.get("/api/playground/graph")
    def playground_graph(q: str = Query(""), category: str = Query(""), ecosystem: str = Query(""),
                         offset: int = Query(0), limit: int = Query(200)) -> Any:
        return JSONResponse(graph_payload(q, category, ecosystem, offset, limit, cached_lane, settings), headers=NO_CACHE)

    @app.get("/api/playground/local")
    def playground_local(request: Request) -> Any:
        return JSONResponse(local_payload(settings, show=_gate(request)), headers=NO_CACHE)

    @app.get("/api/playground/threat")
    def playground_threat(identifier: str = Query(..., min_length=1)) -> Any:
        return JSONResponse(threat_payload(identifier, cached_lane, settings), headers=NO_CACHE)

    # A plain (sync) handler: FastAPI runs it in its thread pool, so a test that waits
    # up to ~90 s for its share never blocks the dashboard. The body is a plain dict
    # (the request itself is not needed here).
    @app.post("/api/playground/run")
    def playground_run(body: dict[str, Any] = Body(default={})) -> Any:
        status, payload = run_payload(body)
        return JSONResponse(payload, status_code=status, headers=NO_CACHE)

    @app.get("/api/playground/wallets")
    def playground_wallets() -> Any:
        return JSONResponse(wallet_list_payload(settings), headers=NO_CACHE)

    @app.post("/api/playground/wallets/run")
    def playground_wallet_run(body: dict[str, Any] = Body(default={})) -> Any:
        status, payload = wallet_run_payload(body)
        return JSONResponse(payload, status_code=status, headers=NO_CACHE)
