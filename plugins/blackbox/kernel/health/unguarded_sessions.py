"""Health's word on a Hermes session that runs without Blackbox (``agent_hooks.hermes_load.still_running``).

Usage::

    alarms((4242,))   # [("security", "Hermes is running without Blackbox (process 4242): …", "close that Hermes …")]
    alarms((), may_be=True)   # one that could not be named: said without a process
    alarms(())        # []
"""

from __future__ import annotations


def alarms(pids: tuple[int, ...], may_be: bool = False) -> list[tuple[str, str, str]]:
    """``(class, message, what to do)`` for the Hermes processes *pids* and for one that *may be* open besides them;
    [] when there are none."""
    unnamed = [("security", "a Hermes started during the upgrade may still run without Blackbox", "close it and start it again")] if may_be else []
    if not pids:
        return unnamed
    named = ", ".join(str(pid) for pid in pids)
    return [("security", f"Hermes is running without Blackbox (process {named}): nothing that session does is checked or recorded",
             "close that Hermes and start it again"), *unnamed]
