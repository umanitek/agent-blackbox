"""What Blackbox recorded on this machine: ``GET /api/findings`` (the threats it flagged, newest first),
``/api/audit`` (the full agent-activity trail) and ``/api/local-activity`` (sessions → tool calls → threats,
rebuilt from this machine's own logs, never the node). Each answer carries the current mode. Moved out of
``server.create_app`` as is (engine SDK I3: ``create_app`` only composes).

The person's conversation in those rows (a finding's ``context``, every tool call's input and output; in the Local
graph, a threat's ``evidence`` and a tool call's command too) goes only to Blackbox's own page (a paired browser that no agent started, as ``/api/session`` asks: X2),
only while the conversation-text switch allows it (``engine.conversation.allows``, the one decision v1's reads take),
and only after its audit row is written (``engine.conversation.page_read``): any other caller — another holder of the
session token too, whatever the switch says — gets it emptied, the rows kept whole, and reads conversation through
v1, checked and audited (BB-134, review CI1/CI2). v1's Local graph read never sends it.

Usage::

    activity_routes.register(app)
"""

# No ``from __future__ import annotations``: FastAPI must see a handler's ``Request`` annotation as the class itself,
# and that class is imported inside ``register`` (as ``shields_routes.api_routes`` does).

from typing import Any


def shown(request: Any, route: str, value: Any, keys: frozenset[str]) -> Any:
    """*value* as *request*'s caller may see it on *route* (module doc): whole for Blackbox's own page while the switch
    allows and the read's audit row is written, else with *keys* emptied."""
    from ... import audit, engine
    from .. import session_gate
    count = audit.holding(value, keys)
    if not count:
        return value
    # WHY the asker too: the cookie alone is not the page (X2, as /api/session asks); a process an agent started may
    # hold a copied cookie and the token.
    page = session_gate.paired_browser(request) and session_gate.asker_of(request).may_pair
    if page and engine.conversation.allows(dashboard_page=True) and engine.conversation.page_read(route, count):
        return value
    return audit.without(value, keys)


def register(app: Any) -> None:
    """Add the three activity reads to *app* (a FastAPI app); the mode comes from the app's wiring."""
    from fastapi import Query, Request

    from ... import audit, engine
    from ...kernel.config import mode_answer

    wiring = engine.Wiring.of(app)

    @app.get("/api/findings")
    def findings(request: Request, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0)) -> Any:
        items = shown(request, "/api/findings", audit.read_findings(limit=limit, offset=offset), audit.CONVERSATION_KEYS)
        return {
            "mode": mode_answer(wiring.config()),
            "findings": items,
            "total": audit.count_findings(),
        }

    @app.get("/api/audit")
    def audit_events(request: Request, limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)) -> Any:
        """Full agent-activity trail: session lifecycle + API + tool-call events."""
        items = shown(request, "/api/audit", audit.read_audit(limit=limit, offset=offset), audit.CONVERSATION_KEYS)
        return {
            "mode": mode_answer(wiring.config()),
            "entries": items,
            "total": audit.count_audit(),
        }

    @app.get("/api/local-activity")
    def local_activity(request: Request, sessions: int = Query(60, ge=1, le=200)) -> Any:
        """Local threat activity as sessions -> tool calls -> threats.

        Reconstructed from this machine's event logs, never the DKG node.
        """
        data = shown(request, "/api/local-activity", audit.read_local_activity(max_sessions=sessions),
                     audit.CONVERSATION_KEYS | audit.QUOTING_KEYS)
        return {"mode": mode_answer(wiring.config()), **data}
