"""The notifications namespace of a client (``bb.notifications``): the feed a companion app shows, the delivery lease,
the delivered cursor and the notifier, split out of ``namespaces`` by the size alarm.

Usage::

    lease = bb.notifications.lease("my-app", 30)  # this app shows the notifications for 30 s (renew before it ends)
    if not lease.applied:                          # the first claim waits for the person; Blackbox shows them meanwhile
        lease.wait()
    feed = bb.notifications.feed(wait=25)          # what nobody has shown yet, waiting up to 25 s for one
    for notice in feed.notices:
        show(notice.title, notice.body)            # lock-screen safe; notice.detail is for inside the app
    bb.notifications.mark_delivered(feed.top)      # shown up to here (the cursor never moves back)
    bb.notifications.lease("my-app", 0)            # done: the plugin's own notifier takes over

Every call is the owner's. The policy (mutes, quiet hours, details) is read and changed with ``bb.settings``.
"""

from __future__ import annotations

import dataclasses
from typing import Optional

from .. import models
from ..pages import Change
from ..namespaces import _Namespace, _op


def policy_body(policy: models.NotificationPolicyChange | models.NotificationPolicy) -> dict:
    """``settings.update``'s ``notifications``: a change with only the fields it names; a policy as read, whole."""
    named = {item.name: getattr(policy, item.name) for item in dataclasses.fields(policy) if item.name != "extra"}
    return {name: list(value) if isinstance(value, tuple) else value for name, value in named.items() if value is not None}


class Notifications(_Namespace):
    """The notifications feed, the delivery lease, the delivered cursor and the notifier."""

    def feed(self, *, since: Optional[int] = None, limit: int = 100, wait: float = 0) -> models.NotificationFeed:
        """The notices after *since* (default: after the delivered cursor, what nobody has shown yet), oldest first, at
        most *limit*; with *wait* seconds (at most 25), the engine answers once one arrives or the time is up."""
        return self._get(_op("notifications.feed"), models.NotificationFeed, since=since, limit=limit,
                         wait=wait or None)

    def lease(self, holder: str, seconds: float) -> Change[models.NotificationLease]:
        """*holder* (this app's name) shows the notifications for *seconds* (at most 120; 0 gives the lease up): the
        plugin's own notifier is silent meanwhile. A later claim by another app takes the lease over.
        The first claim waits for the person (``Change.approval``) unless this is the companion app they paired; once
        they confirmed it, this process renews at once. While it waits, Blackbox goes on showing the notifications."""
        return self._change(_op("notifications.lease"), {"holder": holder, "seconds": seconds}, models.NotificationLease)

    def mark_delivered(self, seq: int) -> Change[models.DeliveredCursor]:
        """The feed is shown up to *seq*; the cursor moves forward only, never past the feed's top. From a program that
        may not show the notifications, passing one nobody has shown waits for the person."""
        return self._change(_op("notifications.delivered"), {"seq": seq}, models.DeliveredCursor)

    def notifier(self) -> models.NotifierState:
        return self._get(_op("notifications.notifier"), models.NotifierState)

    def test(self) -> models.NotificationTest:
        """Hand one harmless notification to the system now; ``sent`` only when the system took it."""
        return models.NotificationTest.from_json(self._send(_op("notifications.test"), body={}).body)

    def allow(self) -> models.NotifierState:
        """The person asked to be notified (call it from their click): the system asks them once."""
        return models.NotifierState.from_json(self._send(_op("notifications.allow"), body={}).body)
