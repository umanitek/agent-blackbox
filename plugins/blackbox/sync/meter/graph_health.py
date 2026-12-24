"""How the verified graph's sync is going, as the Graph status card says it: the verified tier's state
(:func:`_graph_sync_state`), the durable transfer's own progress (:func:`_dkg_durable_progress`) and Blackbox's
readiness verdict over both (:func:`_blackbox_sync_health`: ready, catching up, overdue or stalled). Pure functions
of what the route read. Moved out of ``dashboard/server.py`` as is (engine SDK I3).
"""

from __future__ import annotations

import time
import threading
from typing import Any, Callable, Mapping, Optional

from .. import state as sync_state
from ..background import community_rule_count, graph_source_count
from ..progress import read_durable_progress
from .activity import _sync_activity
from .sync_labels import _community_progress, _is_hidden_swm_catchup_error, not_subscribed_activity, verified_sync_label

_BLACKBOX_READY_PERCENT = 80.0
_BLACKBOX_MIN_OVERDUE_SEC = 10 * 60.0
_BLACKBOX_STALLED_SYNC_SEC = 10 * 60.0


def _dkg_durable_progress(dkg_home: str, context_graph_id: str) -> dict[str, Any]:
    """Read the latest resumable VM offset reported by the managed DKG."""
    return read_durable_progress(dkg_home, context_graph_id)


def _graph_sync_state(
    count: int,
    node_reachable: bool,
    catchup_status: str,
    *,
    settled: bool = False, still_arriving: bool = False,
) -> str:
    """Map queryable rows + DKG recovery state to an honest UI state; rules over a graph still arriving are "syncing", never "ready"."""
    if settled:
        # An authoritative snapshot can legitimately settle a tier at zero.
        return "ready"
    if node_reachable and (still_arriving or str(catchup_status or "").lower() in {"queued", "running"}):
        return "syncing"
    if str(catchup_status or "").lower() in {
        "failed",
        "cancelled",
        "denied",
        "unreachable",
        "deferred",
    }:
        return "incomplete"
    if int(count or 0) > 0:
        return "ready"
    if not node_reachable:
        return "unreachable"
    return "empty"


def _blackbox_sync_health(
    *,
    public: int,
    sync_interval: Any,
    activity: dict[str, Any],
    transfer: dict[str, Any],
    node_reachable: bool = True,
    now: Any = None,
) -> dict[str, Any]:
    """Describe whether Agent Blackbox needs a graph update.

    The DKG has no lightweight remote threat-count endpoint, so an idle node
    cannot honestly claim an exact percentage of the curator graph. During a
    transfer we can use the verified snapshot manifest progress; while idle we
    use the authoritative cross-process result and its age.
    """
    current_time = float(time.time() if now is None else now)
    interval = max(1.0, float(sync_interval or 1.0))
    overdue_after = max(_BLACKBOX_MIN_OVERDUE_SEC, interval * 2.0)
    activity_status = str(activity.get("status") or "idle").lower()
    transfer_status = str(transfer.get("status") or "").lower()
    raw_percent = activity.get("percent")
    try:
        percent = float(raw_percent) if raw_percent is not None else None
    except (TypeError, ValueError):
        percent = None

    base: dict[str, Any] = {
        "out_of_sync": False,
        "state": "ready",
        "reason": "fresh",
        "protection_available": int(public or 0) > 0,
        "coverage_percent": percent,
        "ready_percent": _BLACKBOX_READY_PERCENT,
        "overdue_after_seconds": int(overdue_after),
        "stalled_after_seconds": int(_BLACKBOX_STALLED_SYNC_SEC),
        "last_success_at": sync_state.finished_at(transfer),   # the last finished sync's, kept across a later failure
    }

    if not node_reachable:
        return {
            **base,
            "out_of_sync": int(public or 0) <= 0,
            "state": "node-offline",
            "reason": "local-node-offline",
        }

    if activity_status in {"running", "waiting"}:
        updated_at = activity.get("updated_at") or transfer.get("updated_at")
        try:
            stalled = (
                updated_at is not None
                and current_time - float(updated_at) > _BLACKBOX_STALLED_SYNC_SEC
            )
        except (TypeError, ValueError):
            stalled = False
        if stalled:
            below_threshold = percent is not None and percent < _BLACKBOX_READY_PERCENT
            return {
                **base,
                "out_of_sync": bool(below_threshold or int(public or 0) <= 0),
                "state": "sync-stalled",
                "reason": "sync-stalled",
            }
        below_threshold = percent is not None and percent < _BLACKBOX_READY_PERCENT
        no_protection_yet = int(public or 0) <= 0
        return {
            **base,
            "out_of_sync": bool(below_threshold or no_protection_yet),
            "state": "updating",
            "reason": "sync-progress",
        }

    if int(public or 0) <= 0:
        return {
            **base,
            "out_of_sync": True,
            "state": "needs-update",
            "reason": "no-local-threats",
        }

    if transfer_status == "failed" or activity_status == "failed":
        return {
            **base,
            # Keep the failure in status metadata, but do not show a prominent
            # warning while the last verified graph still protects the agent.
            "out_of_sync": False,
            "state": "update-failed",
            "reason": "last-sync-failed",
        }

    last_success = base["last_success_at"]
    if last_success is not None:
        try:
            age = max(0.0, current_time - float(last_success))
        except (TypeError, ValueError):
            age = 0.0
        if age > overdue_after:
            return {
                **base,
                # Staleness remains observable without alarming users while a
                # usable verified graph is still loaded.
                "out_of_sync": False,
                "state": "overdue",
                "reason": "last-success-overdue",
            }

    return base


def graph_progress(cfg: Any, rs: Any, counts: Mapping[str, Any], probe: Mapping[str, Any], *,
                   still_arriving: Callable[[], bool]) -> dict[str, Any]:
    """How the verified graph's sync is going, as ``GET /api/graph-status`` and v1's threat status say it: the
    public and community tier counts (``public``, ``community``), ``connection``, ``community_version`` (it moves on
    a pulse), ``total_rules`` and the ``sync_progress`` block: each tier's ``count``, ``state`` and ``label``, the
    catch-up, the authoritative transfer, the activity, Blackbox's readiness, the ruleset total and its age.

    *rs* / *counts* — ``ruleset.peek(cfg)`` and its ``counts()``; *probe* — the node's sync probe
    (``kernel.node_probe.node_sync_probe`` through the caller's cache: ``node_reachable``, ``catchup``,
    ``subscribed``); *still_arriving* — reads ``sync.meter.verified_graph_still_arriving(cfg)``, called only with no
    transfer running (as the dashboard's code did). Moved from the dashboard's ``graph_status`` as is."""
    g = probe
    public = graph_source_count(rs, "public")
    community = community_rule_count(rs)

    total_rules = sum(int(v or 0) for v in counts.values())
    catchup = g.get("catchup") if isinstance(g.get("catchup"), dict) else {}
    node_catchup_state = str(catchup.get("status") or "")
    catchup_result = catchup.get("result") if isinstance(catchup.get("result"), dict) else {}
    catchup_error = catchup.get("error") or catchup_result.get("error") or ""
    public_catchup_state = (
        "" if _is_hidden_swm_catchup_error(catchup_error) else node_catchup_state
    )
    catchup_state = node_catchup_state
    authoritative_sync = sync_state.read_for_graph(cfg.context_graph_id)
    authoritative_running = authoritative_sync.get("status") == "running"
    authoritative_done = authoritative_sync.get("status") == "done"
    if authoritative_running:
        authoritative_sync = {
            **authoritative_sync,
            **_dkg_durable_progress(cfg.dkg_home, cfg.context_graph_id),
        }
    # This count is measured from locally committed rows and can advance
    # ahead of the materialized ruleset cache during a large snapshot.
    if authoritative_running:
        try:
            public = max(public, int(authoritative_sync.get("public_entries") or 0))
        except (TypeError, ValueError):
            pass
    if authoritative_running:
        # The curator-pinned durable transfer is intentionally separate
        # from DKG's generic catch-up job. Keep the loader honest while a
        # partial but usable VM snapshot is being expanded in the
        # background.
        catchup_state = "running"
    elif authoritative_done and node_catchup_state.lower() not in {"queued", "running"}:
        # The curator transfer records both tiers, including a legitimate
        # zero-entry SWM.  Prefer that completed result over a stale generic
        # catch-up probe/connection hint.
        catchup_state = "done"
    public_state = (
        "syncing"
        if authoritative_running
        else _graph_sync_state(
            public,
            g["node_reachable"],
            public_catchup_state, still_arriving=still_arriving(),
            settled=(
                authoritative_done
                and public
                >= int(authoritative_sync.get("expected_public_entries") or public or 0)
            ),
        )
    )
    connection: dict[str, Any] = {}   # no join step in Blackbox: a public graph has no approval to wait for
    unsubscribed = bool(g["node_reachable"]) and g.get("subscribed") is False and not authoritative_running
    if unsubscribed:   # KI-215: never count minutes on a graph this node does not follow
        public_state = "not-subscribed"
    activity = not_subscribed_activity() if unsubscribed else _sync_activity(
        public=public,
        community=community,
        node_reachable=bool(g["node_reachable"]),
        catchup=catchup,
        connection=connection,
        transfer=authoritative_sync,
    )
    blackbox_health = _blackbox_sync_health(
        public=public,
        sync_interval=cfg.sync_interval,
        activity=activity,
        transfer=authoritative_sync,
        node_reachable=bool(g["node_reachable"]),
    )
    if activity["status"] in {"running", "waiting"}:
        if public_state == "empty":
            public_state = "syncing"

    return {
        "public": public,
        "community": community,
        "connection": connection,
        "community_version": getattr(rs, "community_fingerprint", "") or None,
        "total_rules": total_rules,
        "sync_progress": {
            "public": {
                "count": int(public or 0),
                "state": public_state,
                "label": verified_sync_label(public_state),
            },
            "community": _community_progress(cfg, rs, community),
            "catchup": {
                "status": catchup_state or "idle",
                "started_at": (
                    authoritative_sync.get("started_at")
                    if authoritative_sync.get("status") == "running"
                    else catchup.get("startedAt")
                ),
                "finished_at": catchup.get("finishedAt"),
            },
            "authoritative": authoritative_sync,
            "activity": activity,
            "blackbox": blackbox_health,
            "ruleset_total": total_rules,
            "age_seconds": max(0, int(time.time() - float(rs.synced_at or 0))) if rs.synced_at else None,
        },
    }


#: The node's sync probe is read through ONE stale-while-revalidate cache per process, under this key and TTL: the
#: dashboard's status card and v1's threat status ask the same cache, so the node is probed once per TTL, not twice.
SYNC_PROBE_KEY, SYNC_PROBE_TTL_SECONDS = "graph-sync-status", 4.0


class _NodeReads:
    cache: Optional[Any] = None
    lock = threading.Lock()


def use_node_reads(cache: Any) -> None:
    """Make *cache* (a ``kernel.node_probe.NodeReadCache``) the process's node-read cache: the dashboard registers its
    own when it builds its app, so its routes and v1 read one cache."""
    with _NodeReads.lock:
        _NodeReads.cache = cache


def node_reads() -> Any:
    """The process's node-read cache (:func:`use_node_reads`), made on first use when none was registered."""
    from ...kernel.node_probe import NodeReadCache, RepeatGate
    with _NodeReads.lock:
        if _NodeReads.cache is None:
            _NodeReads.cache = NodeReadCache(default_ttl=SYNC_PROBE_TTL_SECONDS, slow_seconds=10.0, log_gate=RepeatGate())
        return _NodeReads.cache

