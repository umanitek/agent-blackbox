"""The community pulse beat (R16): between full refreshes, retry refused shares
and re-apply the community tier when the community graph changed — and with it
the curator tier's revocations (trust-and-threat-lab R4, D26: a reduction, so
it may ride the pulse; nothing that raises enforcement does).

The probe itself (``community.PULSE``) only answers "did the graph change?";
this module owns the BEAT — spawning at most one background thread, at most
every ``config.community_poll_interval`` seconds (0 disables) — and the
write-through onto the cached generation (disk + memory, under the refresh
lock, so every process picks it up on its next call). Called from
``refresh_cycle.get`` (every hook) and by the dashboard's health poll.

Usage: ``ruleset.pulse(cfg)`` → True when a probe was started.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Optional

from .. import community
from ..kernel import heavy_job
from ..kernel.context_thread import spawn_context_thread
from ..kernel.config import BlackboxConfig, load_blackbox_config, reads_graph_directly
from ..kernel.dkg_client import DkgClient
from . import community_tier, curator_tier, disk_cache, live, locks

logger = logging.getLogger(__name__)

_pulsing = False
_pulsing_since = 0.0
_pulsing_lock = threading.Lock()  # guards the spawn-one-background-pulse flag
#: A beat older than this is presumed wedged (a node call that never returned):
#: the next due pulse may start a fresh beat instead of waiting forever.
STUCK_BEAT_SECONDS = 300.0


def pulse(config: Optional[BlackboxConfig] = None) -> bool:
    """Start the beat if it is due; never blocks; returns whether a probe started."""
    global _pulsing, _pulsing_since
    config = config or load_blackbox_config()
    interval = float(getattr(config, "community_poll_interval", 0) or 0)
    # A heavy job loading the store (a DKG snapshot recovery, BB-120): no beat now. Asked BEFORE the slot is taken,
    # so the beat comes right after the job.
    if interval <= 0 or not config.context_graph_id or heavy_job.running() or not community.PULSE.due(interval):
        return False
    with _pulsing_lock:
        if _pulsing and time.time() - _pulsing_since < STUCK_BEAT_SECONDS:
            return False
        if _pulsing:
            logger.warning("blackbox: a community pulse beat has run for over %d s — starting a fresh one", int(STUCK_BEAT_SECONDS))
        _pulsing = True
        _pulsing_since = time.time()
    try:
        spawn_context_thread(target=_background_pulse, args=(config,), name="blackbox-pulse", daemon=True).start()
    except Exception:  # pragma: no cover
        with _pulsing_lock:
            _pulsing = False
        return False
    return True


def _background_pulse(config: BlackboxConfig) -> None:
    global _pulsing
    try:
        from . import refresh_cycle   # lazy: refresh_cycle imports this module

        # BB-098: lookups paused by a store that did not answer are re-measured on the beat, so the
        # pause ends when the store is back, not at the next agent action.
        live.remeasure(getattr(refresh_cycle.peek(config), "verified_scope", None))
        client = DkgClient.for_config(config)
        if reads_graph_directly(config):
            from .direct.community import refresh
            refresh(config, client)
            return
        # KI-216 / FIX-0039: the beat is the one path that ALWAYS runs on a node
        # (the heavy refresh fails outright on a node without the verified graph),
        # so membership — the verified graph's subscription with its shared memory —
        # lives here too. Membership rate-limits itself; a confirmed subscription
        # costs nothing per beat.
        community.ensure_community_subscription(client, config)
        refresh_cycle._retry_shares(client, config)
        cached = refresh_cycle.peek(config)
        # KI-208: a process with no probe yet compares against the fingerprint the
        # cached tier was applied at, so what arrived while nothing was beating is a change.
        changed = community.PULSE.changed(client, config, cached.community_fingerprint)
        # A process that just started (or a node whose first full refresh is an hour
        # away) baselines on reports that are ALREADY there: apply them once now
        # when the cached generation holds no community tier yet (bench finding
        # 2026-10-02: A's report never became matchable on B until a full refresh).
        empty_tier = not cached.community
        if changed or (community.PULSE.baselined_now and empty_tier and community.PULSE.report_count > 0):
            _reapply_community(config, client)
    except Exception as exc:  # pragma: no cover - fail open
        logger.debug("blackbox: community pulse failed: %s", exc)
    finally:
        with _pulsing_lock:
            _pulsing = False


def request_refresh_now(config: BlackboxConfig) -> bool:
    """Mark the cached generation due for a full refresh NOW and write it through
    (disk + memory, under the refresh lock), so the dashboard worker and every
    agent hook refresh on their next look (``Ruleset.refresh_due``). Called when
    :class:`.partitions.GrowthWatch` sees new verified assets on the node.
    False when a refresh holds the lock — it is reading the node already."""
    from . import refresh_cycle   # lazy: refresh_cycle imports this module

    with locks._ruleset_refresh_lock(blocking=False) as held:
        if not held:
            return False
        rs = refresh_cycle.peek(config).derive()   # the generation hooks read is never edited
        rs.refresh_due_at = time.time()
        disk_cache._write_cache(rs)
        refresh_cycle._memory.store(rs)
    logger.info("blackbox: new verified assets on the node — refreshing now instead of at the next scheduled sync")
    return True


def _reapply_community(config: BlackboxConfig, client: DkgClient) -> None:
    """Re-read the community tier onto the cached generation and write it
    through (disk + memory), so every process picks it up on its next call.
    Revocations are withdrawn first, in the full refresh's order (curator
    tier, then community). The work is done on a copy (``Ruleset.derive``) and
    installed when complete: the generation hooks are reading is never edited. Skipped when a full refresh holds the lock — it
    will read everything."""
    from . import refresh_cycle   # lazy: refresh_cycle imports this module

    with locks._ruleset_refresh_lock(blocking=False) as held:
        if not held:
            return
        live_rules = refresh_cycle.peek(config)
        rs = live_rules.derive()   # hooks keep reading live_rules while the node is read
        curator_tier.withdraw_revoked(rs, client, config)
        if rs.curator_revoked != live_rules.curator_revoked:
            refresh_cycle._memory.store(rs)   # a withdrawal is served now, not after the community read
            rs = rs.derive()
        community_tier.reapply_community_tier(rs, client, config)
        rs.community_fingerprint = community.PULSE.last_fingerprint   # KI-208: the baseline travels with the tier
        disk_cache._write_cache(rs)
        refresh_cycle._memory.store(rs)
        logger.info("blackbox: community tier re-applied on pulse (%d community rule(s))", len(rs.community))
