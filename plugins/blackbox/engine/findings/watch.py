"""The watch suggestion for one stored finding occurrence (``GET /api/v1/findings/occurrences/{id}/watch``, DEC-324).

The findings dialog offers "Watch this": a watch rule (``watch``: the person's hosts and packages to watch before
blocking) pre-filled from the finding. The suggestion is computed HERE, from the finding the audit log stored under
the occurrence's id, so the page never sends a finding — its conversation included — back to the engine.

Usage::

    found = findings.watch_suggestion(occurrence)   # None: no such occurrence (404)
    found.suggested, found.kind, found.value, found.note
"""

from __future__ import annotations

from typing import Optional

from .. import models
from ..conversation import OCCURRENCE

#: What a stored finding answers when it names nothing to watch.
NOTHING = models.WatchSuggestion(suggested=False)


def watch_suggestion(occurrence: str) -> Optional[models.WatchSuggestion]:
    """The watch rule *occurrence*'s finding suggests, ``NOTHING`` when it names no host or package (or it is a watch
    rule's own finding), None when there is no such occurrence. The owner's."""
    from ... import audit, watch
    row = audit.finding_by_occurrence(occurrence) if OCCURRENCE.fullmatch(occurrence or "") else None
    if row is None:
        return None
    found = audit.FindingRow.of(row)
    offered = watch.suggest({"identifier": found.identifier, "fields": found.fields, "matched": found.matched,
                             "title": found.title})
    if not offered:
        return NOTHING
    return models.WatchSuggestion(suggested=True, kind=str(offered.get("kind") or ""), value=str(offered.get("value") or ""),
                                  note=str(offered.get("note") or ""))


__all__ = ["NOTHING", "watch_suggestion"]
