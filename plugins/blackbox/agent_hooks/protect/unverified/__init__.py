"""Hook events no hook runner was proven to send (DEC-144): answered, never recorded, only counted.

``POST /api/agent-hooks/event`` takes the dashboard's token, and any local program can get that
token. So the route records an event only when ``observe.sent_by_runner`` proves the agent's own
hook runner holds the connection it came in on. Any other event still gets its verdict — a
refusal still refuses, and answering stays fail-open — but nothing of it is kept as the agent's
activity: no state, session, sandboxed mark, audit row, instance or remembered answer, so such an
event does not make an agent read connected, sandboxed or done (LES-142). The limit of the proof
(a process the real agent started can still run the installed runner) is in ``observe/sender.py``.
One kind is recorded all the same, never as the proven agent: a copy of the agent Blackbox can not place (:mod:`.unplaced`).
It is counted per agent in
:data:`FILE`, and logged, so a program posting in an agent's name is seen (LES-226).

The mirror case (DEC-176): an event the hook runner judged itself because what answered on the
dashboard's port was not proven to be Blackbox's dashboard. Its record carries the runner's reason
(:func:`dashboard_reason`), which :func:`note_dashboard` only COUNTS, as unconfirmed, in
:data:`DASHBOARD_FILE`: the record can come through the hook spool, which a sandboxed agent can
write, so it is never evidence (review of 0147ed3d6d). The finding that a program holds the
dashboard's port is raised by the dashboard from its own observation (``dashboard.command``).

Usage::

    answer = unverified.answer("claude-code", verdict)   # the answer; the count follows on the recorder
    unverified.counts()                                  # {"claude-code": {"count": 3, "last": 1765..., "reason": "argv[0] …"}}
    unverified.dashboard_counts()                        # {"not-ours": {"count": 1, "last": …}, …}: runner reports, unconfirmed
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Mapping

from ....kernel import constants
from ....kernel.bounded_files import read_json_object, write_json_object
from .. import recorder
from . import unplaced as unplaced   # agent_hooks.rows reads it through this package

logger = logging.getLogger(__name__)

#: Per agent, how many such events came and when the last one did.
FILE = ("agent-hooks", "unverified-senders.json")
_lock = threading.Lock()


def answer(agent: str, verdict: Mapping[str, Any], reason: str = "") -> dict[str, Any]:
    """The answer to an event no runner was proven to send, as any event's answer but never
    ``recorded``; counted after it, on the recorder thread, with *reason* — which condition of the proof
    failed (``observe.origin_of``, BB-074)."""
    recorder.submit(lambda: _count(agent, reason))
    return {**told(verdict), "recorded": False}


def told(verdict: Mapping[str, Any]) -> dict[str, Any]:
    """What the hook is told of *verdict*: the decision, a refusal's message, how many findings."""
    blocked = verdict.get("decision") == "block"
    return {"decision": "block" if blocked else "allow", "message": verdict.get("message", "") if blocked else "",
            "findings": len(verdict.get("findings") or [])}


def counts() -> dict[str, Any]:
    """Every agent's count of such events (``{}`` when none came)."""
    return read_json_object(constants.blackbox_home().joinpath(*FILE)) or {}


#: The most of one reason kept (it names paths and a few parent commands).
MAX_REASON_CHARS = 600


def _count(agent: str, reason: str = "") -> None:
    reason = reason[:MAX_REASON_CHARS]
    with _lock:
        data = counts()
        row = data.get(agent) if isinstance(data.get(agent), dict) else {}
        data[agent] = {"count": int(row.get("count", 0)) + 1, "last": time.time(), "reason": reason}
        write_json_object(constants.blackbox_home().joinpath(*FILE), data, what="the count of unproven hook senders")
    logger.warning("blackbox agent hooks: an event in %s's name came from a process that is not its hook runner; not recorded (%s)",
                   agent, reason or "no reason given")


#: Why the runner judged events itself, as the runner reported it: counted per reason, unconfirmed (DEC-176).
DASHBOARD_FILE = ("agent-hooks", "unproven-dashboard.json")
#: The reasons an event can carry (``protect.identity``: NOT_OURS, COULD_NOT_TELL; repeated there, stdlib-only).
NOT_OURS, COULD_NOT_TELL = "not-ours", "could-not-tell"


def dashboard_reason(body: Mapping[str, Any]) -> str:
    """The reason an event's body carries for being judged by the runner itself ("" for none)."""
    reason = body.get("dashboard_unproven")
    return reason if reason in (NOT_OURS, COULD_NOT_TELL) else ""


def dashboard_counts() -> dict[str, Any]:
    """Per reason, how many events the runner REPORTED judging itself and when the last one came (unconfirmed)."""
    return read_json_object(constants.blackbox_home().joinpath(*DASHBOARD_FILE)) or {}


def note_dashboard(agent: str, reason: str) -> None:
    """Count one event the runner reported judging itself for *reason*: a count only, never a finding."""
    if not reason:
        return
    with _lock:
        data = dashboard_counts()
        row = data.get(reason) if isinstance(data.get(reason), dict) else {}
        data[reason] = {"count": int(row.get("count", 0)) + 1, "last": time.time()}
        write_json_object(constants.blackbox_home().joinpath(*DASHBOARD_FILE), data, what="the count of unproven dashboards")
    logger.info("blackbox agent hooks: %s's hook runner reports judging a call itself (%s)", agent, reason)
