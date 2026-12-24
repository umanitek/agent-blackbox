"""``bb.events``: what happens in the engine, in order, resumable, with every loss said out loud (design §5.4).

Usage::

    for event in bb.events.stream(cursor=saved):      # blocks, waiting for the next events (long-poll);
                                                       # `async for` works too (the poll runs in a worker thread)
        handle(event)
        saved = event.cursor                          # keep it: a new stream resumes right after it

    sub = bb.events.on("finding", print)               # the same in a background thread
    sub.cursor; sub.gaps; sub.cancel()

    bb.events.read(cursor="now")                       # one page; "now": only what happens from here on

A cursor is ``<epoch>.<seq>``. ``kinds`` keeps only those kinds, but a gap always comes. When events behind a cursor can no longer be read — the engine kept only the
newest, or its log was reset (a new epoch) — the next page starts with ONE ``gap`` event (``gap_from``,
``gap_to``): an event is never lost silently. A stream hands the gap to you like any event; a
subscription calls its handler for it when it listens to "gap" or "*", and otherwise keeps it in ``gaps`` and
logs a warning. While the engine is away the stream waits and resumes from the same cursor.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from typing import AsyncIterator, Callable, Iterable, Iterator, Optional

from . import errors, models
from .namespaces import _Namespace, _op
from .pages import Page, _page

PATH = _op("events.read").path   # from the generated route table (S1)
#: The longest an engine holds one long-poll (the engine caps it too), and the pause after a failed poll.
MAX_WAIT_SECONDS, AWAY_PAUSE_SECONDS = 25, 1.0
NOW = "now"
GAP = "gap"
log = logging.getLogger("blackbox.events")


#: What an events page says when asked to page itself: the log never ends, so its cursor is followed by a stream.
FOLLOW_EVENTS = ("the event log never ends: follow it with bb.events.stream(cursor=cursor), or ask "
                 "bb.events.read(cursor=page.next_cursor)")

class EventStream:
    """An endless, resumable iterator of events. ``cursor`` is where the next page starts; ``close()`` ends it
    (after the poll in flight, at most ``wait`` seconds)."""

    def __init__(self, connection, cursor: Optional[str], kinds: Optional[Iterable[str]], wait: float):
        self._c, self.cursor = connection, cursor
        self._kinds = ",".join(kinds) if kinds else None
        self._wait = max(0.0, min(float(wait), MAX_WAIT_SECONDS))
        self._closed = threading.Event()

    def close(self) -> None:
        self._closed.set()

    def _page(self) -> Optional[Page[models.Event]]:
        query = {name: value for name, value in (("cursor", self.cursor), ("kinds", self._kinds),
                                                 ("wait", str(self._wait))) if value}
        try:
            return _page(self._c.request("GET", PATH, query=query, timeout=self._wait + self._c.options.timeout),
                         models.Event)
        except (errors.EngineNotRunning, errors.EngineTimeout, errors.EngineConnectionLost):
            self._closed.wait(AWAY_PAUSE_SECONDS)   # the engine is away: wait, then ask again from the same cursor
            return None

    async def _pages(self) -> AsyncIterator[models.Event]:
        while not self._closed.is_set():
            page = await asyncio.to_thread(self._page)   # the poll waits in a worker thread, never on the loop
            for event in (page.items if page else ()):
                self.cursor = event.cursor
                yield event
                if self._closed.is_set():
                    return
            if page is not None:
                self.cursor = page.next_cursor or self.cursor

    def __aiter__(self) -> AsyncIterator[models.Event]:
        """``async for event in stream``: the same stream for asyncio code."""
        return self._pages()

    def __iter__(self) -> Iterator[models.Event]:
        while not self._closed.is_set():
            page = self._page()
            if page is None:
                continue
            for event in page.items:
                self.cursor = event.cursor
                yield event
                if self._closed.is_set():
                    return
            self.cursor = page.next_cursor or self.cursor


class Subscription:
    """Events of one kind handed to a function in a background thread. A gap goes to the handler when it
    listens to "gap" or "*"; otherwise it is kept in ``gaps`` and logged as a warning — never dropped."""

    def __init__(self, stream: EventStream, kind: str, handler: Callable[[models.Event], object]):
        self._stream, self.kind, self._handler = stream, kind, handler
        self.gaps: list[models.Event] = []
        # A plain daemon thread: the client imports nothing of Hermes, and a subscription must never keep a
        # program from exiting.
        self._thread = threading.Thread(target=self._run, name=f"blackbox-events-{kind}", daemon=True)   # health: allow HX012 -- a standalone client: no Hermes profile scope to carry
        self._thread.start()

    @property
    def cursor(self) -> Optional[str]:
        return self._stream.cursor

    def cancel(self) -> None:
        self._stream.close()

    def _run(self) -> None:
        for event in self._stream:
            if self.kind in (event.kind, "*"):
                try:
                    self._handler(event)
                except Exception:   # a handler's failure is the handler's; the subscription goes on
                    log.exception("blackbox: an events handler failed on %s %s", event.kind, event.cursor)
            elif event.kind == GAP:
                self.gaps.append(event)
                log.warning("blackbox: events from %s to %s can no longer be read", event.gap_from, event.gap_to)


class Events(_Namespace):
    """What happens in the engine, in order (an agent sees only its own asks)."""

    def read(self, *, cursor: Optional[str] = None, kinds: Optional[Iterable[str]] = None,
             wait: float = 0) -> Page[models.Event]:
        """One page after *cursor* (None: the oldest kept; "now": only what comes next). Raises when the
        engine is away (a stream waits instead)."""
        query = {name: value for name, value in (("cursor", cursor), ("kinds", ",".join(kinds) if kinds else None),
                                                 ("wait", str(min(float(wait), MAX_WAIT_SECONDS)))) if value}
        return _page(self._c.request("GET", PATH, query=query, timeout=float(wait) + self._c.options.timeout),
                     models.Event, instead=FOLLOW_EVENTS)

    def stream(self, *, cursor: Optional[str] = None, kinds: Optional[Iterable[str]] = None,
               wait: float = MAX_WAIT_SECONDS) -> EventStream:
        """Every event after *cursor*, forever (iterate it; ``close()`` ends it)."""
        return EventStream(self._c, cursor, kinds, wait)

    def on(self, kind: str, handler: Callable[[models.Event], object], *, cursor: Optional[str] = NOW,
           wait: float = MAX_WAIT_SECONDS) -> Subscription:
        """Call *handler* with every event of *kind* ("*": all) from *cursor* on ("now" by default)."""
        kinds = None if kind == "*" else (kind,)   # the engine sends a gap whatever kinds were asked for
        return Subscription(EventStream(self._c, cursor, kinds, wait), kind, handler)


__all__ = ["GAP", "MAX_WAIT_SECONDS", "NOW", "EventStream", "Events", "Subscription"]
