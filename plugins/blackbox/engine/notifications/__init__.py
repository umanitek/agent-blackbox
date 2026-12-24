"""The engine's notifications entries (engine SDK: a companion app's move onto v1, contract item 6; DEC-298): the ONE
feed both deliverers read, the delivery lease, the delivered cursor, the notifier and its test, as public records.
``Engine.notifications`` is this module.

Usage::

    engine.notifications.feed(since=None, limit=100, wait=0)         # -> models.NotificationFeed
    engine.notifications.lease(models.LeaseRequest(holder="companion", seconds=30), by, companion)   # -> Outcome
    engine.notifications.mark_delivered(models.DeliveredMark(seq=7), by, companion)                  # -> Outcome
    engine.notifications.notifier(); engine.notifications.allow(); engine.notifications.send_test()

The dashboard's ``/api/notifications/*`` routes and v1 both answer through these (``notify``'s entry): the feed after the
delivered cursor unless ``since`` is given, held up to :data:`MAX_WAIT_SECONDS` when nothing is new; a lease claim that
takes the lease over from any holder, capped at ``notify``'s 120 s, 0 giving it up; a cursor that only moves forward; a
test notification only on an installed Blackbox, through the notifier's own seam. A lease without a holder, or for
seconds that are not a finite number, is refused (``models.BadRecord``, the handler's 400). The policy is read and
changed with the settings (``configuration``), judged as the dashboard's Save.

Who may silence Blackbox (security sweep item 6): while a lease runs the plugin's own notifier shows nothing, and a
notice behind the cursor is never shown, so together they hide every security notice. *by* is the process that asks
(``notify.Deliverer``; None when it can not be told apart from others) and *companion* answers whether it is the app the
person paired. That app, and a process the person confirmed before, claim and mark at once; any other process's claim, or
a mark that passes notices nobody has shown, is held for the person (``approvals.silencing``, an :class:`Outcome` with the
approval), and None raises :class:`CallerUnverified`. Giving the lease up, and a mark that passes nothing unshown, apply
at once for anybody: nothing is hidden by them.
"""

from __future__ import annotations

import math
import time
from dataclasses import asdict
from typing import TYPE_CHECKING, Any, Callable, Mapping, Optional

from .. import models
from ..changes import Outcome, through_approvals

if TYPE_CHECKING:
    from ... import notify

#: The longest a feed read waits for a new notice (the old long-poll's bound).
MAX_WAIT_SECONDS = 25.0
#: The most characters of a lease holder's name kept (the old route's cut).
MAX_HOLDER_CHARS = 40
#: The notices one feed read answers when no limit is given.
DEFAULT_LIMIT = 100


def _notice(row: Mapping[str, Any]) -> models.Notice:
    """One feed row (``notify.rows``) as the public record: every field kept, its ``ts`` as ``at``."""
    text = {name: str(row.get(name) or "") for name in ("category", "kind", "level", "title", "body", "detail", "agent",
                                                         "agent_name", "instance", "project", "held", "delivery")}
    return models.Notice(id=str(row.get("id") or ""), seq=int(row.get("seq") or 0), at=float(row.get("ts") or 0),
                         deliver=bool(row.get("deliver", True)), **text)


def feed(*, since: Optional[int] = None, limit: int = DEFAULT_LIMIT, wait: float = 0.0) -> models.NotificationFeed:
    """The notices after *since* (default: after the delivered cursor, what nobody has shown yet), oldest first, at most
    *limit* (``notify`` caps it); with *wait* seconds, held until the feed passes that point or the time is up."""
    from ... import notify
    after = notify.delivered() if since is None else int(since)
    seconds = min(max(float(wait), 0.0), MAX_WAIT_SECONDS)
    if seconds and after >= notify.top():
        notify.wait(after, seconds)
    return models.NotificationFeed(top=notify.top(), delivered=notify.delivered(), holder=notify.holder(),
                                   notices=tuple(_notice(row) for row in notify.rows(max(after, 0), int(limit))))


class CallerUnverified(PermissionError):
    """The asking process can not be told apart from others, so the person could not confirm it (the handler's 403)."""

    def __init__(self) -> None:
        super().__init__("Blackbox could not tell which program asks, so it may not show or skip the notifications")


#: Whether the asking process is the companion app the person paired. A call, not a value: it reads a code signature.
IsCompanion = Callable[[], bool]


def _may_show(by: notify.Deliverer, companion: IsCompanion) -> bool:
    """True when the person already lets *by* show the notices; the paired app is remembered, so it is checked once."""
    from ... import notify
    if not notify.deliverer_allowed(by):
        if not companion():
            return False
        notify.allow_deliverer(by)
    return True


def lease(request: models.LeaseRequest, by: Optional[notify.Deliverer], companion: IsCompanion) -> Outcome:
    """*request.holder* shows the feed for *request.seconds* (``notify.claim``: capped, 0 gives it up), held for the
    person unless they let *by* before (module doc). The outcome's value is a ``models.NotificationLease``."""
    from ... import approvals, notify
    holder = request.holder[:MAX_HOLDER_CHARS]
    if not holder:
        raise models.BadRecord("holder is required", param="holder")
    if not math.isfinite(request.seconds):
        raise models.BadRecord("seconds must be a finite number", param="seconds")

    def claim() -> models.NotificationLease:
        granted = notify.claim(holder, request.seconds)
        return models.NotificationLease(holder=notify.holder(), seconds=float(granted),
                                        until=time.time() + granted if granted else None, delivered=notify.delivered())

    def confirmed_claim() -> models.NotificationLease:
        notify.allow_deliverer(by)
        return claim()

    if request.seconds <= 0:
        return Outcome(value=claim())
    if by is None:
        raise CallerUnverified()
    if _may_show(by, companion):
        return Outcome(value=claim())
    return through_approvals(approvals.SHOW_NOTICES_ROUTE, asdict(by), confirmed_claim)


def mark_delivered(mark: models.DeliveredMark, by: Optional[notify.Deliverer], companion: IsCompanion) -> Outcome:
    """The feed is shown up to *mark.seq*, held for the person when that skips notices nobody has shown and they did not
    let *by* show them (module doc). The outcome's value is a ``models.DeliveredCursor``."""
    from ... import approvals, notify
    seq = min(mark.seq, notify.top())   # what is there now: an approval never covers a notice raised after it was asked

    def move() -> models.DeliveredCursor:
        return models.DeliveredCursor(delivered=notify.mark_delivered(seq))

    if not notify.unshown(seq):
        return Outcome(value=move())
    if by is None:
        raise CallerUnverified()
    if _may_show(by, companion):
        return Outcome(value=move())
    return through_approvals(approvals.SKIP_NOTICES_ROUTE, {**asdict(by), "seq": seq}, move)


def _state(status: Any) -> models.NotifierState:
    return models.NotifierState(kind=str(status.kind), available=bool(status.available),
                                permission=str(status.permission), detail=str(status.detail),
                                settings=str(status.settings), settings_label=str(status.settings_label),
                                can_ask=bool(status.can_ask), screen_hidden=bool(status.screen_hidden))


def notifier() -> models.NotifierState:
    from ... import notify
    return _state(notify.notifier_status())


def allow() -> models.NotifierState:
    """The person's click: the system asks them whether Blackbox may notify them (only when it has not asked yet)."""
    from ... import notify
    return _state(notify.request_permission())


def send_test() -> models.NotificationTest:
    from ... import notify
    delivery = notify.send_test()
    return models.NotificationTest(sent=delivery.reached_system,
                                   delivery=models.NotificationDelivery(outcome=str(delivery.outcome),
                                                                        detail=str(delivery.detail)),
                                   notifier=_state(notify.notifier_status()))


__all__ = ["DEFAULT_LIMIT", "MAX_HOLDER_CHARS", "MAX_WAIT_SECONDS", "CallerUnverified", "allow", "feed", "lease", "mark_delivered",
           "notifier", "send_test"]
