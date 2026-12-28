"""How an agent that runs without Blackbox is told: the finding's notice and the live view's, in the same words.

Hermes has words of its own. Its finding is read from its log (``agent_hooks.hermes_load``), which can also be of a Hermes
that was closed since, or that could not be told among those open: :data:`STATE`, the finding's own field, says which.

Usage::

    title, body = found(row, "Claude Code", "my-project")   # one audit finding row
    title, body = live("Claude Code", "claude-code")        # one row of the live view
"""

from __future__ import annotations

import os
from typing import Any, Mapping

from ..kernel.agent_hosts import HERMES_ID

#: The finding's field and its values (``agent_hooks.hermes_load``; notify does not import agent_hooks; a test holds them equal).
STATE, OPEN, MAY_BE_OPEN, REFUSED = "state", "open", "may-be-open", "refused"
_HERMES_RUNS = ("Hermes is running without Blackbox",
                "Nothing this Hermes session does is checked or recorded. Close it and start it again.")
_HERMES = {
    OPEN: _HERMES_RUNS,
    MAY_BE_OPEN: ("A Hermes may still run without Blackbox",
                  "Nothing that session does is checked or recorded. Close every Hermes you had open during the upgrade and start it again."),
    REFUSED: ("Hermes refuses to load Blackbox",
              "Nothing this Hermes session does is checked or recorded, and starting it again does not help. Open Blackbox to see what to do."),
    "": ("Hermes started without Blackbox",
         "Nothing that Hermes session did was checked or recorded. If it is still open, close it and start it again."),
}


def _profile(home: str) -> str:
    """" (profile work)" for a Hermes profile's home, "" for the main one: its folder's name says nothing to a person."""
    parent, name = os.path.split(home.rstrip("/\\"))
    return f" (profile {name[:80]})" if name and os.path.basename(parent) == "profiles" else ""


def found(row: Mapping[str, Any], name: str, project: str) -> tuple[str, str]:
    """``(title, body)`` for the finding *row* of the agent called *name*, at work in *project* ("" unknown)."""
    if str(row.get("framework") or HERMES_ID) == HERMES_ID:
        title, body = _HERMES.get(str((row.get("fields") or {}).get(STATE) or ""), _HERMES[""])
        return title + _profile(str(row.get("workspace") or "")), body
    return (f"{name} is running without Blackbox" + (f" in {project}" if project else ""),
            f"Blackbox sees none of what this {name} session does: {str(row.get('evidence') or 'it sent no hook event')[:300]}. "
            "Open Blackbox to see it.")


def live(name: str, agent: str, home: str = "") -> tuple[str, str]:
    """``(title, body)`` for a running *agent* the live view lists as unprotected (*home*: a Hermes one's)."""
    if agent == HERMES_ID:
        return _HERMES_RUNS[0] + _profile(home), _HERMES_RUNS[1]
    return f"{name} is running without Blackbox", f"A {name} process is running and Blackbox sees none of its actions. Open Blackbox to see why."


__all__ = ["MAY_BE_OPEN", "OPEN", "REFUSED", "STATE", "found", "live"]
