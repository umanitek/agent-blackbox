"""The operating-system seam of ``sync.node_service``: how the service registered for this install's
DKG node is found and reached — one module per OS (per-OS structure, KI-628): ``macos.py`` (the
LaunchAgent, ``launchctl``), ``linux.py`` (the systemd unit, ``systemctl``), ``unsupported.py``
elsewhere. ``model.py`` holds the shared names and :class:`NodeService`. Only this machine's module
is imported or copied (``kernel.os_layout``).

Pattern: **Strategy** (one module per OS) behind a **Facade** (this module).

Usage::

    from . import platform
    platform.registered(cfg, Path.home())      # NodeService or None
    platform.definitions(Path.home())          # what the node's service definitions say; None where it can not tell
    platform.service_for_unit("blackbox-dkg.service")
    platform.memory_kills(node_pid)            # (cgroup, OOM kills) on Linux; None where it can not tell
    platform.cgroup_kills(cgroup_folder)       # OOM kills one cgroup counts; None where it can not tell
"""

from __future__ import annotations

import sys

if sys.platform == "darwin":
    from .macos import cgroup_kills, definitions, memory_kills, registered, service_for_unit
elif sys.platform.startswith("linux"):
    from .linux import cgroup_kills, definitions, memory_kills, registered, service_for_unit
else:
    from .unsupported import cgroup_kills, definitions, memory_kills, registered, service_for_unit

__all__ = ["cgroup_kills", "definitions", "memory_kills", "registered", "service_for_unit"]
