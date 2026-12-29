"""The overview through v1 (``overview.get``, owner only): the companion app's Overview screen.

Usage::

    record = overview.read(wiring)    # -> models.Overview

Every field comes from the reader the dashboard itself uses, never a second one:

* ``today_checked`` — ``audit.count_actions_since`` over the activity trail ``GET /api/audit`` serves
  (``audit.read_audit``'s cached list), the last :data:`TODAY_SECONDS`;
* ``enforcer`` — ``shields.front.enforcer_counts``: Network Shield's own overview reading (``enforcer_status.summary``);
* ``items`` and ``ruleset_age`` — ``Wiring.operator_health``: the reader the dashboard handed in beside
  ``GET /api/health`` (``dashboard.operator_health.reading``), the same ``kernel.health`` items ``blackbox status``
  prints. With no reader wired it raises ``wiring.HealthNotServed``: could not tell, never an empty list.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Optional

from .. import models

if TYPE_CHECKING:
    from ..wiring import Wiring

#: The window ``today_checked`` counts. WHY a rolling 24 hours, not a calendar day: it is what the Overview counted
#: from the old routes (actions since now minus a day), so the number on the screen does not change meaning.
TODAY_SECONDS = 24 * 60 * 60


def read(wiring: Wiring, now: Optional[float] = None) -> models.Overview:
    """The overview now (*now*: unix seconds, the clock when None)."""
    from ... import audit, shields
    from ...kernel import health
    items, ruleset_age = wiring.operator_health()
    enforcer = shields.front.enforcer_counts()
    since = (time.time() if now is None else now) - TODAY_SECONDS
    return models.Overview(
        today_checked=audit.count_actions_since(since),
        enforcer=models.OverviewEnforcer(running=enforcer.running, blocked_total=enforcer.blocked_total,
                                         firewall_dropped=enforcer.firewall_dropped),
        items=tuple(models.OverviewHealthItem(message=item.message, what_to_do=item.what_to_do, red=health.red(item),
                                              kind=item.klass.value) for item in items),
        ruleset_age=ruleset_age)


__all__ = ["TODAY_SECONDS", "read"]
