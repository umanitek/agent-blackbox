"""What a namespace call answers besides a record: a :class:`Page` of a list, and a :class:`Change`.

Usage::

    page = bb.findings.recent(limit=20)          # Page[Finding]: .items, .next_cursor, .total
    for finding in page.iter_all():              # every item, asking for the next pages as it goes
        ...
    async for finding in page.aiter_all():       # the same from the async client, off the event loop
    change = bb.settings.update(mode="audit")    # Change: applied at once, or held for the person
    if not change.applied:
        change = change.wait(timeout=120)        # resends the same change once the person said yes

WHY a module of their own: they are the answer shapes every namespace shares (and the event stream's pages),
not one namespace's operations.
"""

from __future__ import annotations

import asyncio
import threading
import time
from dataclasses import dataclass, field
from typing import AsyncIterator, Callable, Generic, Iterator, Optional, TypeVar

from . import errors, models
from ._record import NOT_THE_CONTRACT
from .transport import Answer

Record = TypeVar("Record")
#: How often ``Change.wait`` asks how the person answered.
POLL_SECONDS = 0.5


@dataclass(frozen=True)
class Page(Generic[Record]):
    """One page of a list: its records, and the cursor of the next page (None: this is the last)."""

    items: tuple[Record, ...]
    next_cursor: Optional[str] = None
    #: How many there are in all, when the engine can tell it exactly (the owner's findings); else None.
    total: Optional[int] = None
    #: Asks the same list again from a cursor (set by the namespace that read this page).
    _fetch: Optional[Callable[[str], Page[Record]]] = field(default=None, repr=False, compare=False)
    #: What to do instead, for a page with a cursor that this page can not follow itself (an events page).
    _instead: str = field(default="", repr=False, compare=False)

    def next_page(self) -> Optional[Page[Record]]:
        """The next page of the same list, or None when this is the last one. A page holding a cursor it can not
        follow (an events page: the log never ends; a change's answer) raises :class:`PageNotFollowable` saying
        what to do instead, never None: None would read as "that was all"."""
        if self.next_cursor is None:
            return None
        if self._fetch is None:
            raise PageNotFollowable(self._instead or "this page was not read from a list the client can ask again")
        return self._fetch(self.next_cursor)

    async def anext_page(self) -> Optional[Page[Record]]:
        """:meth:`next_page` for the async client, asked in a worker thread, never on the event loop."""
        return await asyncio.to_thread(self.next_page)

    def iter_all(self) -> Iterator[Record]:
        """Every item from this page on, asking for each next page as the last one runs out (auto-paging). An
        engine that gives a cursor twice raises :class:`errors.EngineError` instead of looping forever."""
        page: Optional[Page[Record]] = self
        seen: set[str] = set()
        while page is not None:
            yield from page.items
            if page.next_cursor in seen:
                raise errors.EngineError(f"the engine gave the cursor {page.next_cursor!r} twice")
            if page.next_cursor is not None:
                seen.add(page.next_cursor)
            page = page.next_page()

    async def aiter_all(self) -> AsyncIterator[Record]:
        """:meth:`iter_all` for the async client: each next page is asked in a worker thread, never on the loop."""
        pages = self.iter_all()
        done = object()
        while (item := await asyncio.to_thread(next, pages, done)) is not done:
            yield item  # type: ignore[misc]


@dataclass(frozen=True)
class Change(Generic[Record]):
    """The result of a change: ``applied`` with the new ``value``, or held with its ``approval``."""

    applied: bool
    value: Optional[Record] = None
    approval: Optional[models.Approval] = None
    #: True when the engine answered this change's FIRST outcome again (its Idempotency-Key was seen): not applied twice.
    replayed: bool = False
    _ask: Optional[Callable[[str], models.Approval]] = None
    _resend: Optional[Callable[[], Change[Record]]] = None

    def wait(self, *, timeout: float = 120.0, poll_every: float = POLL_SECONDS) -> Change[Record]:
        """Wait for the person: resend the same change once they said yes and return it applied;
        :class:`errors.ApprovalDenied` / :class:`errors.ApprovalExpired` when they said no or it ran
        out; this held change again when *timeout* passes first."""
        if not self.waits:
            return self
        deadline, pause = time.monotonic() + timeout, threading.Event()
        while True:
            done = self._next()
            if done is not None:
                return done
            if time.monotonic() >= deadline:
                return self
            pause.wait(poll_every)

    @property
    def waits(self) -> bool:
        """Whether there is a person's answer to wait for (held, and this client can ask and resend)."""
        return not self.applied and None not in (self.approval, self._ask, self._resend)

    def _next(self) -> Optional[Change[Record]]:
        """One ask (the async client's wait runs it in a worker thread): the change resent and applied once the person
        said yes, ApprovalDenied / ApprovalExpired when they said no or it ran out, None while it still waits."""
        assert self.approval is not None and self._ask is not None and self._resend is not None
        state = self._ask(self.approval.id).state
        if state == "approved":
            return self._resend()
        if state == "denied":
            raise errors.ApprovalDenied(f"the person refused: {self.approval.summary}")
        if state == "expired":
            raise errors.ApprovalExpired(f"nobody answered in time: {self.approval.summary}")
        return None


class PageNotFollowable(RuntimeError):
    """This page holds a cursor the page itself can not follow; the message says what to do instead (for events:
    ``bb.events.stream()``, or ``read(cursor=page.next_cursor)``). A use of the client, not an engine failure."""


def _page(answer: Answer, record: type, fetch: Optional[Callable[[str], Page]] = None, *,
          instead: str = "") -> Page:
    """*answer*'s list as a :class:`Page` of *record*; *fetch* asks the same list from a cursor (auto-paging),
    *instead* says what to do for a page with a cursor and no *fetch*."""
    body = answer.body
    items = body.get("items") if isinstance(body, dict) else None
    if not isinstance(body, dict) or not isinstance(items, (list, type(None))):   # never an empty page made up
        raise errors.EngineError(f"{NOT_THE_CONTRACT}: a list answer that is not {{\"items\": [...]}}")
    total = body.get("total")
    return Page(tuple(record.from_json(item) for item in items or ()), body.get("next_cursor"),
                total if isinstance(total, int) and not isinstance(total, bool) else None, _fetch=fetch,
                _instead=instead)


__all__ = ["POLL_SECONDS", "Change", "Page", "PageNotFollowable"]
