"""Per-agent rate limits on what an agent may read of the threat graph (security review S6, R1): an agent asks about the
values it meets, it never sweeps the graph value by value to learn what is listed.

Usage::

    wait = limits.lookup_wait(caller.agent)   # 0: go on; else the seconds until the next lookup (answer 429)

The limit is keyed on the agent the engine resolved from the asking process (``scope.resolve``), never on a name
the caller gives (LES-105). A sliding window of :data:`WINDOW_SECONDS`; the owner is not limited.
"""

from __future__ import annotations

import math
import threading
import time
from collections import deque

#: The most threat lookups one agent makes in :data:`WINDOW_SECONDS`.
AGENT_LOOKUPS_PER_MINUTE = 120
WINDOW_SECONDS = 60.0
#: Each agent's recent lookup times (monotonic seconds).
LOOKUPS: dict[str, deque] = {}
_lock = threading.Lock()


def lookup_wait(agent: str) -> int:
    """0 when *agent* may look up one more value now (and counts it), else the whole seconds until it may."""
    now = time.monotonic()
    with _lock:
        seen = LOOKUPS.setdefault(agent, deque())
        while seen and now - seen[0] >= WINDOW_SECONDS:
            seen.popleft()
        if len(seen) >= AGENT_LOOKUPS_PER_MINUTE:
            return max(1, math.ceil(WINDOW_SECONDS - (now - seen[0])))
        seen.append(now)
        return 0


__all__ = ["AGENT_LOOKUPS_PER_MINUTE", "LOOKUPS", "WINDOW_SECONDS", "lookup_wait"]
