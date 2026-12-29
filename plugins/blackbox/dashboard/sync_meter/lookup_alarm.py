"""The finding that says the threat graph cannot answer — never silent, never a flood.

Linux round L8 (BB-LINUX-PENDING-7227a5, the SILENT part only): with the graph store stopped or
stalled, verified lookups could not answer and a graph-listed package installed. What Blackbox does
then (let the action through, Blackbox never breaks the agent) is an OPEN owner decision and is not
changed here. What was wrong besides is that nothing said so: `blackbox status` read "DKG node
unreachable", the panel "checks paused", and no finding, no notice. Now, the first time the
lookups' recorded state (``ruleset.live.HEALTH``, written by every process that looks up) is
degraded, ONE high-severity finding is recorded — which the notifier and the dashboard's findings
show — naming what it means: packages are not being checked against the threat graph.

Rate limit: one finding per degraded episode (keyed on the episode's start, kept in
:data:`STATE_NAME` so a dashboard restart does not say it again), and never more than one per
:data:`MIN_INTERVAL_SECONDS` whatever the store does (a flapping store is one finding).

A gap that ends by itself within :data:`SHORT_GAP_SECONDS` (the store reopening to clear its log) is recorded under
:data:`SHORT_GAP_ID`, which the notifier does not tell, and never holds back the finding of a real outage. The next
one within :data:`KEEPS_STOPPING_SECONDS` is a store that keeps stopping, and is told (:data:`KEEPS_STOPPING_ID`). An
outage still on is said once it is that old.

Usage (the dashboard's background look, every few seconds)::

    lookup_alarm.check()    # True when it recorded the finding now
"""

from __future__ import annotations

import logging
import time
from typing import Any, Optional

from ...kernel import constants
from ...kernel.bounded_files import read_json_object, write_json_object

logger = logging.getLogger(__name__)

#: The finding's identifier and the audit event it is recorded under.
UNAVAILABLE_ID = "blackbox:threat-graph-unavailable"
UNAVAILABLE_EVENT = "threat_graph_unavailable"
TITLE = "Threat graph unavailable — packages are not being checked against it"
#: BB-095: the store answers, but some verified assets are not believed — checks run, clear nothing.
PARTIAL_TITLE = "Threat graph incomplete — verified checks can not clear packages"
#: A gap that ended by itself this soon: on record, never a notification (``notify.wording.GRAPH_SHORT_GAP``, its kind).
SHORT_GAP_ID = "blackbox:threat-graph-short-gap"
SHORT_GAP_TITLE = "Threat graph did not answer for a moment — it answers again"
#: WHY three minutes: a store reopening with a 2.3 GB log took 46 s on a fast server, the checks up to 21 s more, and the
#: end is noticed 20 to 30 s late; a slower disk needs the rest, or every reopening would be a false notification.
SHORT_GAP_SECONDS = 180.0
#: WHY 45 minutes: the store reopens to clear its log at most once an hour, so a short gap that begins sooner after the
#: last one ended is no reopening: the store crashes, or something keeps stopping it.
KEEPS_STOPPING_SECONDS = 45 * 60
KEEPS_STOPPING_ID = "blackbox:threat-graph-keeps-stopping"
KEEPS_STOPPING_TITLE = "The threat graph keeps stopping — packages are not checked against it each time"
#: At most one finding this often, however often the store goes away.
MIN_INTERVAL_SECONDS = 30 * 60
#: The record of what was last said (the episode's start and when), in Blackbox's home.
STATE_NAME = "threat-graph-alarm.json"


def _state_path():
    return constants.blackbox_home() / STATE_NAME


def _utc(at: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(at))


def finding(reason: str, since: float, until: float = 0.0, store_answers: bool = False) -> dict[str, Any]:
    """The finding for an episode that began at *since* with *reason* (and ended at *until*, 0.0: still on);
    *store_answers*: the store answered, and only some verified assets were not believed."""
    began = _utc(since) if since else "a moment ago"
    when = f"From {began} to {_utc(until)}" if until else f"Since {began}"
    advice = ("Until the threat graph answers again, packages and addresses your agents use are not checked against "
              "it. Check Blackbox's node and its store (`blackbox status`), then run `blackbox sync --wait`.")
    if store_answers:
        advice = ("Packages and addresses are still checked against the threat graph and what it matches is flagged, but "
                  "while some verified assets are not believed nothing is cleared by it. The evidence says why and what ends it; "
                  "check Blackbox's node and its store (`blackbox status`) if it does not end.")
    return {"identifier": UNAVAILABLE_ID, "category": "dependency", "severity": "high",
            "title": PARTIAL_TITLE if store_answers else TITLE,
            "matched": "threat-graph-unavailable", "source": "custom", "kind": "flag-only", "confirmed": False,
            "evidence": f"{when}: {reason or 'the graph store did not answer'}"[:300], "advice": advice}


def _episode(state: Any) -> Optional[tuple[float, float, str, int, bool]]:
    """``(since, until, reason, failures, the store answered)`` of the episode to say: the one on now, else the last
    one that ended (it may have begun and ended while no dashboard looked); None: none."""
    if getattr(state, "degraded", False):
        return float(state.since or 0.0), 0.0, str(state.reason or ""), int(state.failures or 0), bool(getattr(state, "store_answers", False))
    if float(getattr(state, "ended_since", 0.0) or 0.0):
        return (float(state.ended_since), float(state.ended_until or 0.0), str(state.ended_reason or ""),
                int(state.ended_failures or 0), bool(getattr(state, "ended_store_answers", False)))
    return None


def _short_gap(reason: str, since: float, until: float, keeps_stopping: bool) -> dict[str, Any]:
    """The finding for a gap that ended by itself: nothing for the person to do, unless the graph *keeps_stopping*."""
    if keeps_stopping:
        return {**finding(reason, since, until), "identifier": KEEPS_STOPPING_ID, "title": KEEPS_STOPPING_TITLE,
                "matched": "threat-graph-keeps-stopping"}
    return {**finding(reason, since, until), "identifier": SHORT_GAP_ID, "title": SHORT_GAP_TITLE,
            "matched": "threat-graph-short-gap", "advice": "Nothing to do. Packages and addresses used in that time were not "
            "checked against the threat graph."}


def check(health: Optional[Any] = None, now: Optional[float] = None) -> bool:
    """Record the finding for a degraded episode — on now, or over — that was not said yet (and the
    last one said is :data:`MIN_INTERVAL_SECONDS` old). Fail-open: False on any error."""
    from ... import audit, ruleset   # late: the dashboard's look only
    try:
        episode = _episode(ruleset.live.HEALTH.read() if health is None else health)
        if episode is None or not constants.blackbox_home().is_dir():
            return False
        since, until, reason, failures, store_answers = episode
        now = time.time() if now is None else now
        said = read_json_object(_state_path()) or {}
        short = not store_answers and 0 <= (until or now) - since < SHORT_GAP_SECONDS
        if (short and not until) or said.get("since") == since:
            return False
        keeps_stopping = short and since - float(said.get("short_at") or 0.0) < KEEPS_STOPPING_SECONDS
        told = keeps_stopping or not short
        held_back = told and now - float(said.get("at") or 0.0) < MIN_INTERVAL_SECONDS
        if not held_back:
            found = _short_gap(reason, since, until, keeps_stopping) if short else finding(reason, since, until, store_answers)
            audit.record(event=UNAVAILABLE_EVENT, findings=[found], detail={"decision": "flag", "failures": failures})
        # One held back stays open, to be said once the limit is over; its end is kept, so the next short gap counts from it.
        kept = said | ({"short_at": until} if until and not store_answers else {}) \
            | ({} if held_back else {"since": since, **({"at": now} if told else {})})
        if kept != said:
            write_json_object(_state_path(), kept, what="the threat-graph alarm's record")
        return not held_back
    except Exception:   # health: allow BLE001 -- fail open: the look goes on; status and the panel still say it
        logger.debug("blackbox: the threat-graph alarm was not recorded", exc_info=True)
        return False


__all__ = ["KEEPS_STOPPING_ID", "KEEPS_STOPPING_SECONDS", "MIN_INTERVAL_SECONDS", "PARTIAL_TITLE", "SHORT_GAP_ID", "SHORT_GAP_SECONDS", "TITLE", "UNAVAILABLE_ID", "check", "finding"]
