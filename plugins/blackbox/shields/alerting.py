"""Every engaged shield's alerts in one list — what ``notify`` turns into notifications.

A shield offers ``Shield.alerts`` (its own lock-screen-safe wording); this module asks each
ENABLED shield and merges the answers newest first. It also asks every shield's
``Shield.always_alerts`` WHATEVER its switch — a protection that can be in force with the shield
off (Network Shield's freeze; BB-411). Alerts are de-duplicated by key, so a protection offered
by both paths (the freeze, when the shield is on) is told once. A shield whose ``alerts`` or
``always_alerts`` raises costs only its own alerts (the others are still shown).

Usage::

    from .. import shields
    for alert in shields.alerts(limit=50): ...      # [ShieldAlert]
"""

from __future__ import annotations

import logging

from .contract import ShieldAlert

logger = logging.getLogger(__name__)
MAX_ALERTS = 200


def alerts(limit: int = 50) -> list[ShieldAlert]:
    """The alerts of every shield, newest first (at most *limit*): each enabled shield's ``alerts``, and every
    shield's ``always_alerts`` whatever its switch; de-duplicated by key so a both-paths alert is told once."""
    from .. import shields   # the registry is this package's entry; read when asked (it imports this module)
    found: list[ShieldAlert] = []
    for shield, mode in shields.snapshot().entries:
        for offer, on in ((shield.always_alerts, True), (shield.alerts, mode.enabled)):
            if offer is None or not on:
                continue
            try:
                found.extend(item for item in offer() if isinstance(item, ShieldAlert))
            except Exception:   # health: allow BLE001 -- one shield's fault costs only its own alerts
                logger.debug("blackbox: shield %s alerts failed", shield.id, exc_info=True)
    by_key: dict[str, ShieldAlert] = {}
    for item in sorted(found, key=lambda item: -item.ts):
        by_key.setdefault(item.key, item)
    return list(by_key.values())[:max(0, min(limit, MAX_ALERTS))]
