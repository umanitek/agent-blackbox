"""The overview's namespace of a client (``bb.overview``), the owner's: is this machine protected right now, and what
Blackbox did today. Split out of :mod:`blackbox.namespaces` by the size alarm; use it through ``bb.overview``, never
from here.

Usage::

    now = bb.overview.get()                  # Overview
    print(now.today_checked, now.enforcer.running, now.ruleset_age)
    for item in now.items:
        print("!" if item.red else "-", item.message, "—", item.what_to_do)
"""

from __future__ import annotations

from .. import models
from ..namespaces import _Namespace, _op


class Overview(_Namespace):
    """The overview: the agent actions checked in the last 24 hours, Network Shield's enforcer, the health items
    ``blackbox status`` prints and the threat ruleset's age (seconds; None when it was never synced)."""

    def get(self) -> models.Overview:
        return self._get(_op("overview.get"), models.Overview)


__all__ = ["Overview"]
