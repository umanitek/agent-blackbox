"""The two changes by which Blackbox's notices stop reaching the person: another program shows them in its place, and
notices nobody has shown are marked as shown. Both are judged like a detection switched off (security sweep item 6).

Neither route is served over HTTP: they are what ``engine.notifications`` judges a claim and a cursor mark AS
(``engine.changes.through_approvals``), from v1 and from the old ``/api/notifications/*`` routes alike. The engine asks
only when the change needs the person (a process they have not confirmed; notices nobody has shown), so each judge
always answers a reason. The body names the PROCESS (``pid``, ``started``, ``program``, read from the kernel), never
only the name it gives itself: an approval binds these bytes, so it lets that one process and no other (LES-105).

Usage::

    judge(SHOW_NOTICES_ROUTE, {"pid": 41, "started": 1000.0, "program": "/opt/app/app"}, current)   # one reason
"""

from __future__ import annotations

from typing import Any, Mapping

from ..kernel.display_safety import Worded, named

#: A program shows Blackbox's notices instead of Blackbox's own notifier (``engine.notifications.lease``).
SHOW_NOTICES_ROUTE = "/api/notifications/shown-by"
#: Notices nobody has shown are marked as shown, up to ``seq`` (``engine.notifications.mark_delivered``).
SKIP_NOTICES_ROUTE = "/api/notifications/skip"


def _program(body: Mapping[str, Any]) -> str:
    return str(body.get("program") or "a program that could not be named")


def show_notices(body: Mapping[str, Any], _current: Any) -> list[str]:
    program = _program(body)
    return [Worded(f"Let {named(program)} show Blackbox's notifications: Blackbox itself stays silent while it does, "
                   "security notices included", [program])]


def skip_notices(body: Mapping[str, Any], _current: Any) -> list[str]:
    program = _program(body)
    return [Worded(f"Let {named(program)} mark Blackbox's notifications as shown: the ones not shown yet, security "
                   "notices included, never reach your screen", [program])]


__all__ = ["SHOW_NOTICES_ROUTE", "SKIP_NOTICES_ROUTE", "show_notices", "skip_notices"]
