"""The FakeEngine's event log: what ``GET /api/v1/events`` reads — ordered, trimmed, resumable, gaps said out loud.

Usage::

    log = EventLog(released)                 # released: set when the engine stops (wakes waiting long-polls)
    log.emit("finding", "f-1", "a title")    # -> models.Event, cursor "<epoch>.<seq>"
    log.after(cursor, kinds="finding", wait=5)   # -> {"items": [Event, ...], "next_cursor": "<epoch>.<seq>"}
    log.reset()                              # a new epoch: every older cursor gets a gap

A cursor whose epoch is gone, or whose place was trimmed (at most ``max_events`` kept), gets ONE ``gap`` event
first — never a silent skip; the gap comes whatever ``kinds`` were asked. ``"now"`` answers no items
and the head as ``next_cursor``.
"""

from __future__ import annotations

import re
import secrets
import threading
import time

from .. import models


#: The kinds a real engine sends: the contract's ``Event.kind`` (read from the generated record, so the two can not
#: drift; Python keeps a postponed annotation with either quote), without ``gap``, which a reader gets and nobody sends.
KINDS = frozenset(re.findall(r"""['"]([^'"]+)['"]""", str(models.Event.__annotations__["kind"]))) - {"gap"}
#: How a closing event closed, as the contract's ``Event.outcome`` names them ("" on every other kind).
OUTCOMES = frozenset(re.findall(r"""['"]([^'"]*)['"]""", str(models.Event.__annotations__["outcome"])))


class EventLog:
    """The events of one fake engine, newest last."""

    def __init__(self, released: threading.Event, max_events: int = 1000):
        self.max_events = max_events
        self._released = released
        self._events: list[tuple[int, models.Event]] = []
        self._epoch, self._seq = "e" + secrets.token_hex(3), 0
        self._new_event = threading.Condition()

    def emit(self, kind: str, ref: str = "", summary: str = "", outcome: str = "") -> models.Event:
        """Append one event (the oldest beyond ``max_events`` are dropped) and wake long-polls. A kind a real engine
        never sends (:data:`KINDS`) raises ValueError: a test must not pass on events no Blackbox gives."""
        if kind not in KINDS:
            raise ValueError(f"a real Blackbox never sends an event of kind {kind!r}; it sends {sorted(KINDS)}")
        if outcome not in OUTCOMES:
            raise ValueError(f"a real Blackbox never sends the outcome {outcome!r}; it sends {sorted(OUTCOMES)}")
        with self._new_event:
            self._seq += 1
            event = models.Event(cursor=f"{self._epoch}.{self._seq}", kind=kind, at=time.time(), ref=ref,
                                 summary=summary, outcome=outcome)
            self._events = [*self._events, (self._seq, event)][-self.max_events:]
            self._new_event.notify_all()
        return event

    def reset(self) -> None:
        with self._new_event:
            self._epoch, self._seq, self._events = "e" + secrets.token_hex(3), 0, []

    def wake(self) -> None:
        """Let every waiting long-poll answer now (the engine is stopping)."""
        with self._new_event:
            self._new_event.notify_all()

    def after(self, cursor: str, kinds: str, wait: float) -> dict:
        """The events after *cursor*: a gap first when its epoch is gone or its place was trimmed; waits up to
        *wait* seconds (at most 25) for the next when there is none."""
        wanted = set(filter(None, kinds.split(",")))
        with self._new_event:
            page = self._page_after(cursor, wanted)
            if not page["items"] and cursor != "now" and wait > 0 and not self._released.is_set():
                self._new_event.wait(min(wait, 25.0))
                page = self._page_after(cursor, wanted)
            return page

    def _page_after(self, cursor: str, wanted: set) -> dict:
        head = f"{self._epoch}.{self._seq}"
        if cursor == "now":
            return {"items": [], "next_cursor": head}
        epoch, _, seq_text = cursor.partition(".")
        start, gap = (int(seq_text) if seq_text.isdigit() else 0), None
        oldest = self._events[0][0] if self._events else self._seq + 1
        if cursor and epoch != self._epoch:
            start, gap = 0, (cursor, f"{self._epoch}.0")
        elif start < oldest - 1:
            start, gap = oldest - 1, (cursor or f"{self._epoch}.0", f"{self._epoch}.{oldest - 1}")
        items = [event for seq, event in self._events if seq > start and (not wanted or event.kind in wanted)]
        if gap:
            items.insert(0, models.Event(cursor=gap[1], kind="gap", at=time.time(), gap_from=gap[0], gap_to=gap[1],
                                         summary="events behind this cursor can no longer be read"))
        return {"items": items, "next_cursor": head}


__all__ = ["EventLog"]
