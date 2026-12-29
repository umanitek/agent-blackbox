"""The dashboard's verified-sync meter route: ``GET /api/verified-sync``, one cached reading per
``meter.CACHE_SECONDS``, fed to ``meter.WATCH`` and carrying the sync's phase.

The meter itself (what it reads and how it combines the three numbers) is ``sync.meter``; this module
registers its route and answers the dashboard process's own questions about it (:func:`current_state`,
:func:`first_sync_state`). Registered by :func:`.server.create_app` through
:func:`register_sync_meter_routes` → ``GET /api/verified-sync``.
"""

from __future__ import annotations

import logging
from dataclasses import asdict
from typing import Any, Callable, Optional

from ...sync import meter   # the meter itself (moved from here: DEC-PENDING-3d1ae9)
from . import lookup_alarm   # the finding when the threat graph cannot answer (L8)

logger = logging.getLogger(__name__)


def register_sync_meter_routes(app: Any, *, load_config: Callable[[], Any],
                               node_reachable: Callable[[Any], bool],
                               verified_rules: Callable[[Any], int],
                               count_reader: Optional[meter.DownloadCountReader] = None,
                               graph_ready: Optional[Callable[[Any], bool]] = None) -> Callable[[], dict[str, Any]]:
    """Add ``GET /api/verified-sync`` to *app* (a FastAPI app); returns the handler.

    The reading is the process's meter (``sync.meter.MeterReader``, registered here as the process's own with
    ``use_reader`` so the engine reads the same one): it feeds ``WATCH`` and carries the sync's phase.
    *node_reachable* is the server's cached liveness probe (never blocks); *verified_rules* maps cfg → the compiled
    verified-rule count; *count_reader* (default: a new background ``DownloadCountReader``) holds the node's
    downloaded count, read only while *graph_ready* (default *node_reachable*, BB-124). Readings are cached for ``meter.CACHE_SECONDS`` behind one lock, so concurrent polls trigger one node
    query, not one each.
    """
    reader = meter.MeterReader(counts=count_reader)
    meter.use_reader(reader)

    @app.get("/api/verified-sync")
    def verified_sync() -> dict[str, Any]:
        return asdict(reader.reading(load_config, node_reachable, verified_rules, graph_ready))

    _READER.handler = verified_sync
    return verified_sync


class _ReaderHolder:
    """The dashboard's one registered ``/api/verified-sync`` handler (one dashboard per process)."""

    handler: Optional[Callable[[], dict[str, Any]]] = None


_READER = _ReaderHolder()


def current_state() -> str:
    """The meter's ``state`` now (``synced`` / ``syncing`` / ``unknown`` / ``counting`` / ``unavailable``), from the
    cached reading (at most one node query per ``meter.CACHE_SECONDS``); ``unavailable`` before the
    dashboard registered the meter or when it cannot be read. Shield pages ask this."""
    if _READER.handler is None:
        return "unavailable"
    try:
        return str(_READER.handler().get("state") or "unavailable")
    except Exception as exc:   # health: allow BLE001 -- a page never breaks on the meter
        logger.debug("blackbox: sync meter unreadable for a shield page: %s", exc)
        return "unavailable"


def first_sync_state() -> str:
    """:meth:`SyncProgressWatch.first_sync` for the health checks, after one meter reading when this
    process has not read the meter yet — the first health poll of a fresh dashboard comes before the
    page's first meter poll, and an unread watch said "" (no sync running), so a first sync in progress
    showed "UNPROTECTED: run blackbox sync --wait" (KI-475). Reads the meter at most once per process."""
    if not meter.WATCH.observed and _READER.handler is not None:
        try:
            _READER.handler()
        except Exception as exc:   # health: allow BLE001 -- a meter that cannot be read leaves the health check as it was
            logger.debug("blackbox: sync meter unreadable for the health check: %s", exc)
    return meter.WATCH.first_sync()


__all__ = ["current_state", "first_sync_state", "lookup_alarm", "register_sync_meter_routes"]
