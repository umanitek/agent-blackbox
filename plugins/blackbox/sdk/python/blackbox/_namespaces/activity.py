"""The activity trail's namespace of a client (``bb.activity``), the owner's: what the audit log saw, newest first.
Split out of :mod:`blackbox.namespaces` by the size alarm; use it through ``bb.activity``, never from here.

Usage::

    page = bb.activity.recent(limit=50)      # Page[ActivityEntry]: .items, .next_cursor, .total
    for entry in page.items:
        print(entry.at, entry.event, entry.tool, entry.finding_count, [f.title for f in entry.findings])
"""

from __future__ import annotations

from typing import Optional

from .. import models
from ..namespaces import Page, _Namespace, _op


class Activity(_Namespace):
    """The activity trail: each hook event's time, agent, tool and call id, the hook's decision and its findings'
    titles — never a prompt, a tool's input or output, or a command."""

    def recent(self, *, limit: int = 20, cursor: Optional[str] = None) -> Page[models.ActivityEntry]:
        """One page, newest first; ``total`` is how many entries there are in all."""
        return self._list(_op("activity.recent"), models.ActivityEntry, limit=limit, cursor=cursor)


__all__ = ["Activity"]
