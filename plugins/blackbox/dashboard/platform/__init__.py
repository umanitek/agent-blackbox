"""The operating-system seam of ``blackbox dashboard``'s start: whether the system's service manager should
start the dashboard instead of this process.

A dashboard started by hand (``blackbox dashboard``) while the system service runs it would replace the
service's own process (``command._replace_existing_dashboard``) and then run outside the service's limits and
restarts. Where an OS has such a service, its module hands the start to it and this process exits.

Contract, two functions per OS module. ``listener_marks(sockets) -> list[dict]``: the kernel's marks of the dashboard's
own listening sockets (Linux: inode and ``SO_COOKIE``) for its record, [] where the OS has none or one can not be read.
``start_through_service(port) -> str`` answers :data:`HANDED` when the
service manager now starts (or restarts) the dashboard and the caller must exit without touching the port, or
``"run-here: <why>"`` when the caller starts it itself. Never silently nothing (LES-160).

- ``linux.py``: the Linux Engineer's (when the dashboard's systemd unit is active and this process is not the
  unit's own — no ``INVOCATION_ID`` — restart through systemd and answer HANDED).
- ``macos.py``, ``windows.py``: no service runs the dashboard there yet; answer run-here.
- ``unsupported.py``: every other OS.

Pattern: **Strategy** (one module per OS); only this machine's module is imported (``kernel.os_layout``).

Usage::

    said = platform.start_through_service(port)
    if said == platform.HANDED:
        return 0          # the service starts it
"""

from __future__ import annotations

import sys

#: The answer that the system's service manager starts the dashboard and the caller exits.
HANDED = "handed"

if sys.platform.startswith("linux"):
    from .linux import listener_marks, start_through_service
elif sys.platform == "darwin":
    from .macos import listener_marks, start_through_service
elif sys.platform.startswith("win"):
    from .windows import listener_marks, start_through_service
else:
    from .unsupported import listener_marks, start_through_service

__all__ = ["HANDED", "start_through_service"]
