"""The public records of the activity trail through v1 (``activity.recent``): what the audit log saw, one entry per row,
newest first — the companion app's Activity screen.

* ``ActivityFinding`` — one finding an entry holds: its title (redacted on the way out).
* ``ActivityEntry`` — one entry: when, the hook event, the agent, the tool and its call id, the hook's decision and its
  findings. Never a prompt, a tool's input or output, a command or a file's contents: they have no field.

Standard library only, like ``records``; registered in ``models.MODELS`` by the package entry.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ActivityFinding:
    """One finding of an activity entry: its title (secrets removed)."""

    title: str = ""


@dataclass(frozen=True)
class ActivityEntry:
    """One entry of the activity trail. ``at`` is when (unix seconds; 0 when the row has no time), ``event`` the hook
    event (``pre_tool_call``, ``session_start``, ``flagged`` for a finding's own row, …), ``agent`` the agent that
    recorded it (``hermes``, ``claude-code``, …), ``tool`` and ``tool_call_id`` the tool call it is about ("" when none),
    ``decision`` what the hook decided ("" when it recorded none), ``finding_count`` how many findings the row holds
    and ``findings`` each one's title (at most ``engine.activity.MAX_FINDINGS``)."""

    at: float = 0.0
    event: str = ""
    agent: str = ""
    tool: str = ""
    tool_call_id: str = ""
    decision: str = ""
    finding_count: int = 0
    findings: tuple[ActivityFinding, ...] = ()


__all__ = ["ActivityEntry", "ActivityFinding"]
