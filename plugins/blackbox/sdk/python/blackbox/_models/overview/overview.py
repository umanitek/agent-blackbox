"""The engine SDK's overview screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/overview/overview_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from ..._record import _Record


@dataclass(frozen=True)
class OverviewEnforcer(_Record):
    """Network Shield's enforcer (the system protection helper). ``running`` is true only while the helper is installed and its last report is fresh — measured from the report's age, never a saved flag; ``blocked_total`` is how many lookups it refused and ``firewall_dropped`` how many connections its firewall dropped, since it last started."""

    running: bool = False
    blocked_total: int = 0
    firewall_dropped: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class OverviewHealthItem(_Record):
    """One health item: what is wrong (``message``) and what to do about it (``what_to_do``). ``kind`` is its class: ``action`` (the person should act), ``security`` or ``info`` (nothing to do, protection unchanged); ``red`` says whether a screen may show it red — never for ``info``."""

    message: str = ''
    what_to_do: str = ''
    red: bool = False
    kind: Literal["action", "security", "info"] | str = 'info'
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Overview(_Record):
    """The overview. ``today_checked`` is how many agent actions Blackbox checked in the last 24 hours (a rolling window, counted exactly from the activity trail: a finding's own entry is not an action); ``enforcer`` is Network Shield's enforcer; ``items`` the health items, red ones first; ``ruleset_age`` the seconds since the threat ruleset was last synced (null when it never was)."""

    _NESTED: ClassVar[dict[str, type]] = {"enforcer": OverviewEnforcer, "items": OverviewHealthItem}

    today_checked: int = 0
    enforcer: OverviewEnforcer = field(default_factory=OverviewEnforcer)
    items: tuple[OverviewHealthItem, ...] = ()
    ruleset_age: Optional[float] = None
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["Overview", "OverviewEnforcer", "OverviewHealthItem"]
