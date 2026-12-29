"""The verified-graph sync run in the background, and the local graph's status — what the dashboard's ``/api/sync``
and its automatic sync loop run, and what the engine's ``threats.sync`` / ``threats.status`` read (moved here from
``dashboard/server.py`` for the engine SDK, I1, with no behaviour change to the routes).

Usage::

    sync.start_background(load_config, ruleset)   # {"ok", "started", "busy"}: never two syncs at once
    sync.run_once(load_config, ruleset)            # one sync, waited for (the dashboard's loop)
    sync.threat_status(cfg, ruleset)               # GraphStatus(state, verified_rules, community_rules, last_sync)

A sync runs ``blackbox sync`` in a lowered-priority child process (``argv.network_sync_argv``), one per process at
a time (:data:`LOCK`). ``threat_status`` reads the sync's own record (``sync.state``): only ``done`` is ``synced``
(LES-159: the value that proves done, never "not running"); a running sync is ``syncing``, a ``partial`` one
``behind``, a ``failed`` one ``unavailable``, none ``unknown``.
"""

from __future__ import annotations

import logging
import subprocess
import threading
from dataclasses import dataclass
from typing import Any, Callable, Optional

from .. import state
from ..core_snapshot import CEILING_SECONDS as WAIT_CEILING_SECONDS
from .argv import network_sync_argv
from .person import person_sync

logger = logging.getLogger(__name__)
#: One background sync per process.
LOCK = threading.Lock()
_STATES = {"done": "synced", "running": "syncing", "partial": "behind", "failed": "unavailable"}


def ruleset_total(rs: Any) -> int:
    try:
        return sum(int(v) for v in rs.counts().values())
    except Exception:  # health: allow BLE001 -- moved as is: a ruleset that can not count counts as empty
        return 0


def graph_source_count(rs: Any, source: str) -> int:
    counter = getattr(rs, "graph_count", None)
    if callable(counter):
        return int(counter(source) or 0)
    return int(rs.source_count(source) or 0)


def community_rule_count(rs: Any) -> int:
    """THE number of community rules the local graph holds: the community tier's reports (``rs.community``), the
    number the community page and the sync meter's community tier show. Not ``graph_count("community")``: a
    materialised report is one rule, not two."""
    return len(getattr(rs, "community", {}) or {})


def ruleset_sync_counts(rs: Any) -> dict[str, int]:
    """The ruleset's ``total``, verified (``public``) and ``community`` rule counts, as a sync reports them."""
    public = graph_source_count(rs, "public")
    return {
        "total": max(ruleset_total(rs), public),
        "public": public,
        "community": community_rule_count(rs),
    }


def run_once(load_config: Any, ruleset_mod: Any, *, timeout: int = 3600) -> dict[str, Any]:
    """Fetch and verify the latest VM snapshot, once per dashboard process.

    The CLI owns the complete curator-pinned recovery protocol and publishes
    progress through ``sync_state``. Running it in a subprocess keeps a long
    network transfer isolated from the dashboard server while its status
    remains visible to every dashboard poll.
    """
    if not LOCK.acquire(blocking=False):
        cfg = load_config()
        return {"ok": True, "busy": True, **ruleset_sync_counts(ruleset_mod.peek(cfg))}
    try:
        completed = subprocess.run(
            network_sync_argv(timeout),
            stdin=subprocess.DEVNULL, capture_output=True,
            text=True,
            timeout=max(30, int(timeout), int(WAIT_CEILING_SECONDS)) + 60,   # the sync watches a moving load past --timeout
            check=False,
        )
        output = "\n".join(
            part.strip() for part in (completed.stdout, completed.stderr) if part.strip()
        )
        if completed.returncode != 0:
            logger.warning(
                "blackbox automatic graph sync exited %d: %s",
                completed.returncode,
                output[-2000:] or "no output",
            )
        else:
            logger.info("blackbox automatic graph sync completed: %s", output[-2000:] or "no output")
        cfg = load_config()
        counts = ruleset_sync_counts(ruleset_mod.peek(cfg))
        return {
            "ok": completed.returncode == 0,
            "busy": False,
            "returncode": completed.returncode,
            **counts,
        }
    except subprocess.TimeoutExpired:
        logger.warning("blackbox automatic graph sync exceeded %ds", int(timeout))
        cfg = load_config()
        return {
            "ok": False,
            "busy": False,
            "error": "automatic graph sync timed out",
            **ruleset_sync_counts(ruleset_mod.peek(cfg)),
        }
    finally:
        LOCK.release()


def start_background(load_config: Callable[[], Any], ruleset_mod: Any) -> dict[str, Any]:
    """Start the canonical verified network sync without blocking the caller."""
    if LOCK.locked():
        return {"ok": True, "started": False, "busy": True}

    def _manual_sync() -> None:
        try:
            run_once(load_config, ruleset_mod)
        except Exception as exc:  # pragma: no cover - fail open  # health: allow BLE001 -- moved as is: a failed background sync never reaches its starter
            logger.debug("blackbox: manual sync failed: %s", exc)

    threading.Thread(   # health: allow HX012 -- moved as is from the dashboard route; the sync is a child process
        target=_manual_sync,
        name="blackbox-manual-network-sync",
        daemon=True,
    ).start()
    return {"ok": True, "started": True, "busy": False}


def _seconds(value: Any) -> Optional[float]:
    """*value* as a time in seconds, or None when it is none (a record another build wrote may hold anything)."""
    try:
        return float(value) if value else None   # none, "" or 0: no time, as before
    except (TypeError, ValueError):
        return None


@dataclass(frozen=True)
class GraphStatus:
    """The local threat graph's *state* (synced, syncing, behind, unavailable or unknown: the LATEST run's; only a
    finished sync is synced), its verified and community rule counts, and when the last finished sync ended
    (``sync.state.finished_at``: kept while a later run fails or still runs; None when none has finished)."""

    state: str
    verified_rules: int
    community_rules: int
    last_sync: Optional[float] = None


def threat_status(cfg: Any, ruleset_mod: Any) -> GraphStatus:
    """The local threat graph's state (module doc) and its rule counts (engine SDK I1: a typed record)."""
    record = state.read_for_graph(cfg.context_graph_id)
    status = str(record.get("status") or "")
    synced_at = _seconds(state.finished_at(record))   # the last FINISHED sync's, kept across a later failure
    counts = ruleset_sync_counts(ruleset_mod.peek(cfg))
    # LES-159: a finished record is not "synced" while the node's first download is still arriving: a value it has
    # no row for yet was not checked, and the lookups say could-not-tell on the same evidence (BB-PENDING-702925)
    from ... import ruleset   # the package's entry (as core_snapshot reads it): ruleset_mod may be a caller's stand-in
    arriving = status == "done" and ruleset.live.first_load.still_loading(cfg.context_graph_id)
    return GraphStatus(state="syncing" if LOCK.locked() or arriving else _STATES.get(status, "unknown"),
                       verified_rules=int(counts["public"]), community_rules=int(counts["community"]), last_sync=synced_at)


__all__ = ["LOCK", "GraphStatus", "community_rule_count", "graph_source_count", "network_sync_argv", "person_sync", "ruleset_sync_counts", "run_once", "start_background",
           "threat_status"]
