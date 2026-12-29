"""``GET /api/graph-status``: the counts and the configuration the dashboard's status card draws, and how the
verified graph's sync is going (its state, what it is doing now, Blackbox's readiness). The node's own sync probe
is read through the dashboard's stale-while-revalidate cache, so a slow node never makes the poll wait. Moved out
of ``server.create_app`` as is (engine SDK I3: ``create_app`` only composes).

Usage::

    graph_status.register(app, swr, node_reachable)
"""

from __future__ import annotations

from typing import Any, Callable

from ... import audit
from ...kernel.config import mode_answer
from ...kernel.node_probe import node_sync_probe
from ...sync import meter   # the sync's progress (moved from here: DEC-PENDING-3d1ae9)
from .. import direct_reads


def status_payload(wiring: Any, _swr: Callable[..., Any], _node_reachable: Callable[[Any], bool]) -> Any:
    """``GET /api/graph-status``'s answer (*wiring*: the app's; *_swr*: the node-read cache; *_node_reachable*: its probe)."""
    from fastapi.responses import JSONResponse   # late, as every route package: the web extra may be missing
    cfg = wiring.config()
    result = direct_reads.status(cfg)
    if isinstance(result, JSONResponse):
        return result
    rs, counts = result
    # Catch-up state must stay independent from the potentially expensive
    # SWM sightings COUNT. Otherwise a busy store can hide the live
    # queued/running state (and therefore the dashboard loader) for minutes.
    g = _swr(meter.SYNC_PROBE_KEY, lambda: node_sync_probe(cfg, reachable=_node_reachable(cfg)),
             {"node_reachable": False, "catchup": {}, "subscribed": True}, ttl=meter.SYNC_PROBE_TTL_SECONDS)
    sightings = 0
    progress = meter.graph_progress(cfg, rs, counts, g, still_arriving=lambda: meter.verified_graph_still_arriving(cfg))
    public, community, connection = progress["public"], progress["community"], progress["connection"]
    return {
        "mode": mode_answer(cfg),
        "context_graph_id": cfg.context_graph_id,
        "dkg_url": cfg.dkg_url,
        "dkg_home": cfg.dkg_home,
        "dkg_bin": cfg.dkg_bin,
        "node_reachable": g["node_reachable"],
        "sync_interval": cfg.sync_interval,
        **direct_reads.metadata(cfg, rs),
        # moves on a pulse (not a VM sync): the page reloads the Community tab on it (FIX-0038)
        "community_version": progress["community_version"],
        "ruleset": counts,
        "curated": public,
        "community": community,
        "sightings": sightings,
        "findings_logged": audit.count_findings(),
        "findings_critical": audit.count_findings("critical"),
        "connection": connection,
        "sync_progress": progress["sync_progress"],
    }


def register(app: Any, swr: Callable[..., Any], node_reachable: Callable[[Any], bool]) -> None:
    """Add ``GET /api/graph-status`` to *app*; *swr* is the dashboard's node-read cache, *node_reachable* its probe."""
    from ... import engine

    wiring = engine.Wiring.of(app)

    @app.get("/api/graph-status")
    def graph_status() -> Any:
        return status_payload(wiring, swr, node_reachable)


__all__ = ["register", "status_payload"]
