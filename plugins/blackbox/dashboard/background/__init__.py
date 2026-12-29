"""The dashboard's background work, started and stopped with the app: the agent rescanner, the automatic
verified-graph sync (:mod:`.ruleset_loop`) and, when the dashboard manages it, the Agent Blackbox backend
(:mod:`.runtime`). Moved out of ``server.create_app`` as is (engine SDK I3: ``create_app`` only composes).

Usage::

    background_work = background.install(app, manage_blackbox)   # .runtime (the backend), .rescan (the sweep)
"""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from typing import Any

from . import entry_reports
from .ruleset_loop import ruleset_sync_loop
from .runtime import BlackboxRuntime

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Background:
    """What the routes read of the background work: the backend's supervisor and the agent sweep."""

    runtime: BlackboxRuntime
    rescan: Any   # attach.AgentRescan


def install(app: Any, manage_blackbox: bool) -> Background:
    """Build the background work for *app* and start / stop it with the app's lifecycle."""
    from ... import attach, engine
    from .. import lifecycle

    wiring = engine.Wiring.of(app)
    stopping = {"stop": False}   # the background loops' "shutting down" flag
    rescan = attach.AgentRescan(stopped=lambda: stopping["stop"], report=entry_reports.record)
    runtime = BlackboxRuntime(managed=manage_blackbox)

    @lifecycle.on_startup(app)
    def _start_rescanner() -> None:
        threading.Thread(target=rescan.loop, name="blackbox-rescan", daemon=True).start()
        logger.info("blackbox rescan: background thread started")
        threading.Thread(target=ruleset_sync_loop, args=(wiring, lambda: stopping["stop"]), name="blackbox-ruleset-sync",
                         daemon=True).start()
        logger.info("blackbox automatic graph sync: background thread started")
        runtime.start()

    @lifecycle.on_shutdown(app)
    def _stop_rescanner() -> None:
        stopping["stop"] = True
        runtime.stop()

    return Background(runtime=runtime, rescan=rescan)


__all__ = ["Background", "BlackboxRuntime", "install", "ruleset_sync_loop"]
