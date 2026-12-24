"""The engine SDK's activity screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/overview/activity_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Mapping

from ..._record import _Record


@dataclass(frozen=True)
class ActivityFinding(_Record):
    """One finding of an activity entry: its title (secrets removed)."""

    title: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ActivityEntry(_Record):
    """One entry of the activity trail. ``at`` is when (unix seconds; 0 when the row has no time), ``event`` the hook event (``pre_tool_call``, ``session_start``, ``flagged`` for a finding's own row, …), ``agent`` the agent that recorded it (``hermes``, ``claude-code``, …), ``tool`` and ``tool_call_id`` the tool call it is about ("" when none), ``decision`` what the hook decided ("" when it recorded none), ``finding_count`` how many findings the row holds and ``findings`` each one's title (at most ``engine.activity.MAX_FINDINGS``)."""

    _NESTED: ClassVar[dict[str, type]] = {"findings": ActivityFinding}

    at: float = 0.0
    event: str = ''
    agent: str = ''
    tool: str = ''
    tool_call_id: str = ''
    decision: str = ''
    finding_count: int = 0
    findings: tuple[ActivityFinding, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["ActivityEntry", "ActivityFinding"]
