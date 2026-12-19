"""Health's word on a node's store that is not on one of its listed ports (``sync.store_port``).

Usage::

    alarms(("the DKG node's store ...", "run the Blackbox installer once"))   # [("security", ..., ...)]
    alarms(None)                                                              # []
"""

from __future__ import annotations

from typing import Optional


def alarms(exposure: Optional[tuple[str, str]]) -> list[tuple[str, str, str]]:
    """``(class, message, what to do)`` for an *exposure* (what is open, what to do); [] when there is none."""
    return [("security", *exposure)] if exposure else []
