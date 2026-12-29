"""The public records of the overview through v1 (``overview.get``): is the machine protected right now, and what
Blackbox did today — the companion app's Overview screen.

* ``OverviewEnforcer`` — Network Shield's enforcer: is it running now, and what it stopped since it started.
* ``OverviewHealthItem`` — one health item, the same ``blackbox status`` prints and the dashboard shows.
* ``Overview`` — the screen's one read: today's checked actions, the enforcer, the health items and the ruleset's age.

Standard library only, like ``records``; registered in ``models.MODELS`` by the package entry.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from ..records import one_of


@dataclass(frozen=True)
class OverviewEnforcer:
    """Network Shield's enforcer (the system protection helper). ``running`` is true only while the helper is
    installed and its last report is fresh — measured from the report's age, never a saved flag; ``blocked_total`` is
    how many lookups it refused and ``firewall_dropped`` how many connections its firewall dropped, since it last
    started."""

    running: bool = False
    blocked_total: int = 0
    firewall_dropped: int = 0


@dataclass(frozen=True)
class OverviewHealthItem:
    """One health item: what is wrong (``message``) and what to do about it (``what_to_do``). ``kind`` is its class:
    ``action`` (the person should act), ``security`` or ``info`` (nothing to do, protection unchanged); ``red`` says
    whether a screen may show it red — never for ``info``."""

    message: str = ""
    what_to_do: str = ""
    red: bool = False
    kind: str = one_of("action", "security", "info", default="info")


@dataclass(frozen=True)
class Overview:
    """The overview. ``today_checked`` is how many agent actions Blackbox checked in the last 24 hours (a rolling
    window, counted exactly from the activity trail: a finding's own entry is not an action); ``enforcer`` is Network
    Shield's enforcer; ``items`` the health items, red ones first; ``ruleset_age`` the seconds since the threat ruleset
    was last synced (null when it never was)."""

    today_checked: int = 0
    enforcer: OverviewEnforcer = field(default_factory=OverviewEnforcer)
    items: tuple[OverviewHealthItem, ...] = ()
    ruleset_age: Optional[float] = None


__all__ = ["Overview", "OverviewEnforcer", "OverviewHealthItem"]
