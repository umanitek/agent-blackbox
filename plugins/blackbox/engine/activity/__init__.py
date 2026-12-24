"""The activity trail through v1 (``activity.recent``): the companion app's Activity screen.

Usage::

    items, next_cursor, total = activity.recent(limit=20, cursor=None)   # -> models.ActivityEntry, newest first

It reads what the dashboard's ``GET /api/audit`` reads — ``audit.read_audit`` (the merged, cached feed) and its count
``audit.count_audit`` — one typed row at a time (``audit.ActivityRow``: never the row's arguments, result or
conversation snapshot). :func:`entry` maps a row onto the record; every text passes through the audit redactor
(``audit.sanitize_text``) and its cap on the way out, so a row written without it (another agent's log, an older
build) still comes out redacted.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Optional

from ...kernel.query_values import page_offset
from .. import models
from ..verdicts import MAX_TOOL_CALL_ID

if TYPE_CHECKING:   # imported lazily inside the functions: the contract's readers must not load the audit package
    from ... import audit

#: The most entries one page holds.
MAX_PAGE = 200
#: The longest event word, agent, tool name, decision and finding title kept (a call id: a Finding's own cap,
#: ``verdicts.MAX_TOOL_CALL_ID``, so an entry and its findings name a call alike), and the most titles an entry holds.
MAX_EVENT, MAX_AGENT, MAX_TOOL, MAX_DECISION, MAX_TITLE = 64, 120, 200, 32, 300
MAX_FINDINGS = 50


def entry(row: audit.ActivityRow) -> models.ActivityEntry:
    """The public record of one activity row: each text redacted and capped."""
    from ... import audit
    clean = audit.sanitize_text
    return models.ActivityEntry(
        at=row.at, event=clean(row.event, MAX_EVENT), agent=clean(row.framework, MAX_AGENT),
        tool=clean(row.tool_name, MAX_TOOL), tool_call_id=clean(row.tool_call_id, MAX_TOOL_CALL_ID)[:MAX_TOOL_CALL_ID],
        decision=clean(row.decision, MAX_DECISION), finding_count=row.finding_count,
        findings=tuple(models.ActivityFinding(title=clean(title, MAX_TITLE)) for title in row.finding_titles[:MAX_FINDINGS]))


def recent(limit: int, cursor: Optional[str]) -> tuple[tuple[models.ActivityEntry, ...], Optional[str], int]:
    """A page of the trail, newest first: its entries, where the next page starts (None: none) and how many there are
    in all. *cursor* is the offset a previous page answered ("" or None: the start; anything but ASCII digits raises
    ``kernel.query_values.BadQueryValue``)."""
    from ... import audit
    limit = max(1, min(int(limit), MAX_PAGE))
    offset = page_offset(cursor)
    rows = audit.read_audit(limit=limit + 1, offset=offset)
    following = str(offset + limit) if len(rows) > limit else None
    return tuple(entry(audit.ActivityRow.of(row)) for row in rows[:limit]), following, audit.count_audit()


__all__ = ["MAX_FINDINGS", "MAX_PAGE", "entry", "recent"]
