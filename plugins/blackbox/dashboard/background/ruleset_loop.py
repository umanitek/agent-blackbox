"""The dashboard's automatic verified-graph sync: one daemon loop that refreshes the verified rows every
``sync_interval`` seconds (a period: the sync's own duration is deducted from the wait), sooner while the home has
no rules (KI-205) and at once when new verified assets appear. Moved out of ``server.create_app`` as is (engine SDK
I3).

Usage::

    threading.Thread(target=ruleset_sync_loop, args=(wiring, stopped), daemon=True).start()
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable

from ... import ruleset, sync
from ...sync import meter

logger = logging.getLogger(__name__)

_RULESET_EMPTY_RETRY_SEC = 10.0
_RULESET_MIN_RETRY_SEC = 5.0


def ruleset_sync_loop(wiring: Any, stopped: Callable[[], bool]) -> None:
    """Keep verified VM threat rows network-synced while the dashboard runs.

    ``sync_interval`` is a period, not a post-sync sleep: the sync's own
    duration is deducted from the wait so a refresh *starts* every
    ``sync_interval`` seconds even when the sync itself is slow."""
    last_total: Any = None
    growth = ruleset.GrowthWatch.for_config(wiring.config)   # new verified assets: refresh now, not hourly
    first_cfg = wiring.config()   # KI-205: a never-compiled home refreshes soon, not in an hour
    initial_interval = meter.sync_timing.initial_sync_delay(first_cfg, ruleset.peek(first_cfg), _RULESET_MIN_RETRY_SEC, _RULESET_EMPTY_RETRY_SEC)
    if meter.sync_timing.wait_or_wake(initial_interval, stopped, lambda: growth.check() and ruleset.request_refresh_now(wiring.config())):
        return
    while not stopped():
        wait = _RULESET_EMPTY_RETRY_SEC
        started = time.monotonic()
        try:
            cfg = wiring.config()
            result = sync.run_once(lambda: cfg, ruleset)
            counts = result
            total = int(counts.get("total") or 0)
            public = int(counts.get("public") or 0)
            community = int(counts.get("community") or 0)
            elapsed = time.monotonic() - started
            wait = meter.sync_timing.next_sync_delay(cfg, ruleset.peek(cfg), elapsed, _RULESET_MIN_RETRY_SEC)
            if public == 0:
                wait = min(_RULESET_EMPTY_RETRY_SEC, wait)
            if total != last_total:
                logger.info(
                    "blackbox automatic graph sync: %d rule(s), %d public, %d community; next sync in %.0fs",
                    total,
                    public,
                    community,
                    wait,
                )
                last_total = total
            else:
                logger.debug(
                    "blackbox automatic graph sync: %d rule(s), %d public, %d community; next sync in %.0fs",
                    total,
                    public,
                    community,
                    wait,
                )
        except Exception as exc:  # health: allow BLE001 -- fail-open loop moved as is from server.create_app (I3): one bad turn never ends it
            logger.debug("blackbox automatic graph sync: iteration failed: %s", exc)
            wait = _RULESET_EMPTY_RETRY_SEC
        if meter.sync_timing.wait_or_wake(wait, stopped, lambda: growth.check() and ruleset.request_refresh_now(wiring.config())):
            return
