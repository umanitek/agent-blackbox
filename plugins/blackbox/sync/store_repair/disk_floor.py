"""Stop the node before it fills the disk, and start it again once there is room (FIX-0624, D-5).

A full disk corrupts the node's graph store (EF-037: it then never opens again) and breaks the
person's other apps (EF-036). :func:`check` runs on the dashboard's beat: the disk holding the
node's store (``cfg.dkg_home``) below ``kernel.node_pause.floor_bytes`` → the node is stopped through
its service (launchd ``bootout``, systemd ``stop``: the manager then does not start it by itself)
and the pause is marked; at the floor + the margin → started again through the service and the
mark cleared. No service registered (a node run by hand) → nothing is stopped: health still says
the disk is low through the store's own checks.

Pattern: **State** — running ⇄ paused, the mark is the state; every transition goes through the
service manager (FIX-0014: never stop or start behind its back).

Usage::

    check(cfg)   # "paused" | "resumed" | "" (nothing changed)
"""

from __future__ import annotations

import logging
import shutil
from pathlib import Path
from typing import Any, Callable, Optional

from ...kernel import node_pause
from .. import node_service

logger = logging.getLogger(__name__)

PAUSED, RESUMED = "paused", "resumed"
Usage = Callable[[str], Any]
ServiceFor = Callable[[Any], Optional[node_service.NodeService]]


def _existing(folder: Path) -> Path:
    """*folder*, or its nearest existing parent (a fresh install's store folder may not exist yet)."""
    while not folder.exists() and folder.parent != folder:
        folder = folder.parent
    return folder


def check(cfg: Any, *, usage: Usage = shutil.disk_usage, service_for: ServiceFor = node_service.registered) -> str:
    """Pause or resume the node for the disk holding its store (see the module doc)."""
    disk = usage(str(_existing(Path(cfg.dkg_home))))
    paused = bool(node_pause.reason())
    if not paused and node_pause.should_pause(disk.free, disk.total):
        service = service_for(cfg)
        if service is None or not service.stop_argv:
            logger.warning("blackbox: the disk holding the node's store is nearly full and no service runs the node to stop it")
            return ""
        done = service.stop()
        if done.returncode != 0:
            logger.warning("blackbox: stopping the node for the disk floor failed: %s", (done.stderr or done.stdout).strip()[:300])
            return ""
        node_pause.write(disk.free, disk.total)
        logger.warning("blackbox: the threat-graph node is paused: %s", node_pause.reason())
        return PAUSED
    if paused and node_pause.may_resume(disk.free, disk.total):
        service = service_for(cfg)
        if service is not None and service.restart().returncode != 0:
            return ""   # still paused: the next beat tries again
        node_pause.clear()
        logger.warning("blackbox: the threat-graph node is running again: the disk has room")
        return RESUMED
    return ""
