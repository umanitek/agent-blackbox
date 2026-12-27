"""The operating-system seam of Network Shield's monitor: every program the monitor runs to see
this machine is run here, one module per operating system (per-OS structure, product decision 2026-11-21).

The monitor's other modules parse and combine; they never run a program themselves (a guard in
``tests/plugins/test_blackbox_platform_layout.py`` holds that). Each function answers the
program's raw text, or ``None`` / ``""`` when this machine cannot be read that way, so a missing
tool degrades to "nothing seen", never to an error. Each module also names the kinds of remote
session its helper lists and can end (``LISTED_SESSIONS``, ``ENDABLE_SESSIONS``), and those it reports
as new before anyone signed in (``NEWS_BEFORE_SIGN_IN``).

``macos.py`` and ``linux.py`` implement them (Linux renders ``ss`` / ``ip`` into the macOS tools'
formats, so the parsers stay one); ``unsupported.py`` answers "nothing here" for an operating
system without a port yet. Only this machine's module is imported, and a copy of the plugin
carries only this machine's (``kernel.os_layout``). Porting = add ``windows.py`` with the same
functions and pick it below.

Pattern: **Strategy** (one module per OS) behind a **Facade** (this module).

Usage::

    from . import platform
    text = platform.connection_table()     # None: cannot read connections here
"""

from __future__ import annotations

import sys

if sys.platform == "darwin":
    from .macos import (ENDABLE_SESSIONS, LISTED_SESSIONS, NEWS_BEFORE_SIGN_IN, code_signature, connection_table,
                      listening_table, process_paths, process_table, routing_table, tailscale_status, traffic_unavailable)
elif sys.platform.startswith("linux"):
    from .linux import (ENDABLE_SESSIONS, LISTED_SESSIONS, NEWS_BEFORE_SIGN_IN, code_signature, connection_table,
                      listening_table, process_paths, process_table, routing_table, tailscale_status, traffic_unavailable)
else:
    from .unsupported import (ENDABLE_SESSIONS, LISTED_SESSIONS, NEWS_BEFORE_SIGN_IN, code_signature, connection_table,
                      listening_table, process_paths, process_table, routing_table, tailscale_status, traffic_unavailable)

__all__ = [
    "ENDABLE_SESSIONS", "LISTED_SESSIONS", "NEWS_BEFORE_SIGN_IN",
    "code_signature", "connection_table", "listening_table", "process_paths", "process_table", "routing_table",
    "tailscale_status", "traffic_unavailable",
]
