"""Sync — keeping this node's copy of the verified threat graph current.

Owns the local DKG node's catch-up of Umanitek's verified graph and the
bookkeeping around it:

* :mod:`.state` — the last-sync record other surfaces read (status, dashboard).
* :mod:`.progress` — parses the node's durable catch-up progress (resume bookmark);
  :func:`read_durable_progress` and :func:`read_recovery_backlog` (how many
  verified assets the node still has to download) are re-exported for the dashboard.

* :func:`cmd_sync` — the ``blackbox sync`` command (internals: :mod:`.command`
  for the catch-up orchestration, :mod:`.managed_node` for the node process).

Usage: ``from ..sync import state as sync_state`` · ``from ..sync.progress import read_durable_progress``.
"""

from __future__ import annotations

import argparse

from pathlib import Path

from . import background, meter, node_service, progress, state
from .background import GraphStatus, community_rule_count, graph_source_count, person_sync, ruleset_sync_counts, run_once, start_background, threat_status
from .node_service import LAUNCHD_LABELS, SYSTEMD_UNITS, SYSTEM_UNIT_DIR, WINDOWS_TASKS
from .core_snapshot import CEILING_SECONDS as WAIT_CEILING_SECONDS   # the longest a moving sync is watched
from ..kernel import health
from ..kernel.config import load_blackbox_config
from ..kernel.dkg_client import DkgClient
from .command import cmd_sync as _sync_with_node
from .progress import read_durable_progress, read_recovery_backlog
from .read_front import add_read_front_parser
from .snapshot_readiness import defaults as snapshot_defaults, validate_requested_profile as validate_snapshot_profile

__all__ = [
    "LAUNCHD_LABELS",
    "SYSTEMD_UNITS",
    "SYSTEM_UNIT_DIR",
    "WAIT_CEILING_SECONDS",
    "WINDOWS_TASKS",
    "GraphStatus",
    "add_read_front_parser",
    "background",
    "cmd_sync",
    "community_rule_count",
    "disk_floor_check",
    "graph_source_count",
    "is_node_process",
    "memory_kill_check",
    "meter",
    "node_starting",
    "person_sync",
    "progress",
    "read_durable_progress",
    "read_recovery_backlog",
    "ruleset_sync_counts",
    "run_once",
    "snapshot_defaults",
    "start_background",
    "state",
    "store_damage",
    "store_fallback_check",
    "store_open",
    "threat_status",
    "unfinished_reason",
    "validate_snapshot_profile",
    "write_node_profile",
]


def node_starting(cfg) -> bool:
    """Whether Blackbox's DKG node is running but still inside its restart wait
    (``BLACKBOX_DKG_RUNTIME_WAIT_SECONDS``): health reports it starting, not stale."""
    from .managed_node import node_ready_wait_seconds
    from .node_process import node_starting as _starting

    return _starting(cfg, node_ready_wait_seconds())


def unfinished_reason(cfg) -> str:
    """Why the last verified-graph sync stopped before the graph was complete ("" = it did not):
    health's "sync did not finish" item (``state.unfinished_reason``). A failed or cut-short sync
    whose graph is nonetheless WHOLE in the rules — every verified asset compiled, nothing stopped
    early (``ruleset.verified_progress``) — is no unfinished sync: dev node 2026-12-03 said "did not
    finish: SNAPSHOT_UNAVAILABLE" beside 2815 of 2815 assets compiled (only the fast path failed)."""
    graph = getattr(cfg, "context_graph_id", "") or ""
    reason = state.unfinished_reason(graph)
    # A job the node ran and failed (it says why) leaves the node missing assets, whatever the
    # rules compiled from its list (BB-120): only a missing fast path is hidden below.
    if reason and graph and not reason.startswith("SNAPSHOT_RECOVERY_FAILED"):
        from .. import ruleset
        done = ruleset.verified_progress(graph) or {}
        total = int(done.get("assets_total") or 0)
        if total and int(done.get("assets_compiled") or 0) >= total and not done.get("stopped_early"):
            return ""
    return reason


def disk_floor_check(cfg) -> str:
    """Pause the node when the disk holding its store is nearly full, resume it once there is room
    (``store_repair.disk_floor.check``): "paused", "resumed" or ""."""
    from .store_repair.disk_floor import check

    return check(cfg)


def memory_kill_check(cfg) -> int:
    """How many processes the system killed for want of memory inside the node's cgroup (the node or
    its store) since the last check — 0 when none or this OS can not tell (``platform.memory_kills``).
    A kill that took the node's main process is counted from the parent cgroup, also while the node
    is not back yet (BB-044). The running count is kept by ``kernel.memory_kills`` (BB-028)."""
    from . import platform
    from ..kernel import memory_kills
    from .node_process import managed_daemon_pid

    pid = managed_daemon_pid(cfg)
    if pid is None:
        parent = memory_kills.parent_on_record()
        return memory_kills.note_stopped(platform.cgroup_kills(parent) if parent else None)
    seen = platform.memory_kills(pid)
    if seen is None:
        return 0
    parent = str(Path(seen[0]).parent)
    return memory_kills.note(*seen, process=pid, parent=parent, around=platform.cgroup_kills(parent))


def store_open(cfg) -> tuple[str, str] | None:
    """What is open about the port the node's store is on, and what to do (``store_port.exposure``), or
    None: for health, so `blackbox status` and the dashboard say it."""
    from .store_port import exposure

    return exposure(cfg.dkg_home)


#: In Blackbox's home: when the last fallback of the store's move was reported (``store_fallback_check``).
FALLBACK_REPORTED = "store-move-fallback-reported.json"


def store_fallback_check(cfg) -> str:
    """Why the move of the node's Blazegraph container gave up and its old container serves on the old,
    open port again, ONCE per such fallback (for a HIGH event on the dashboard's beat); "" otherwise.
    `blackbox status` and the dashboard say it for as long as it lasts (``store_open``)."""
    import json

    from ..kernel import constants
    from ..kernel.bounded_files import atomic_write, read_json_object
    from .store_port import fell_back

    back_on_old = fell_back(cfg.dkg_home)
    reported = constants.blackbox_home() / FALLBACK_REPORTED
    if back_on_old is None or (read_json_object(reported) or {}).get("at") == back_on_old[0]:
        return ""
    atomic_write(reported, json.dumps({"at": back_on_old[0]}))
    return back_on_old[1] or "the move did not succeed"


def store_damage(cfg) -> str:
    """Why the node's graph store will not open (a corruption error, e.g. after a full disk), or ""
    when it is not known to be damaged (``store_repair.damage``); ``blackbox sync --rebuild-store``
    is the one action that rebuilds it."""
    from .store_repair import damage

    return damage(cfg.dkg_home)


def is_node_process(cfg, pid: int) -> bool:
    """Whether *pid* is a live DKG daemon process of THIS installation. ``daemon.pid`` is only a
    hint (KI-312): ask this before signalling the number it holds."""
    from .node_process import is_managed_daemon

    return is_managed_daemon(cfg, pid)


def cmd_sync(args: argparse.Namespace) -> int:
    """``blackbox sync``. On a machine with no DKG node for Blackbox — a Hermes plugin-catalog
    install brings the plugin only — it says how to install one instead of waiting on a node that
    is not there (exit 2 with ``--wait``); otherwise :func:`.command.cmd_sync`.
    ``--node-profile-only``: :func:`write_node_profile` and nothing else. ``--rebuild-store``: the
    damaged graph store set aside and the node started empty (:func:`.store_repair.rebuild`)."""
    cfg = load_blackbox_config()
    if getattr(args, "node_profile_only", False):
        return write_node_profile(cfg)
    if getattr(args, "rebuild_store", False):
        from .store_repair import rebuild_command

        return rebuild_command(cfg)
    if not health.node_installed(cfg, DkgClient.for_config(cfg).reachable()):
        print("Blackbox setup has not run, so there is no DKG node and no threat graph to sync. "
              f"To {health.NODE_INSTALL_HINT}.")
        return 2 if getattr(args, "wait", False) else 0
    node_service.trim_error_log(Path(cfg.dkg_home))   # every sync, the dashboard's included
    return _sync_with_node(args)


def write_node_profile(cfg) -> int:
    """The managed DKG node's sync profile into its config.json — the profile every sync checks
    before a transfer — and nothing else: no transfer, no restart. The installer runs it
    (``blackbox sync --node-profile-only``) before the node's service first starts the node, so
    the first sync after an install finds it right and restarts nothing (KI-541, E2E full5
    2026-11-22). 0 when written or already right; 2 when this machine has no managed node."""
    from . import managed_node

    if not managed_node._uses_managed_dkg(cfg, argparse.Namespace(wait=True)) or not (Path(cfg.dkg_home) / "config.json").is_file():
        print("No Blackbox-managed DKG node here; nothing to write.")
        return 2
    changed = managed_node._set_persisted_dkg_sync_state(cfg)
    print("DKG node sync profile written." if changed else "DKG node sync profile already current.")
    return 0
