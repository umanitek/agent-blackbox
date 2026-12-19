"""Records every sandbox cover the Linux launcher lost and put back, or could not put back.

A closed place is closed by a mount on one file. When the person's own program replaces that file
while an agent runs (an editor's save, a service's restart) the mount goes with the old file, and the
launcher puts a new one over the place (``helper/src/platform/linux/sandbox/covers.rs``). In between the
place was open for a moment. The launcher writes one small JSON file
per case in ``<BLACKBOX_HOME>/sandbox/cover-events/`` (``cover_events.rs`` documents the fields;
``helper/src/platform/linux/fixtures/cover_events.json`` holds both sides to them); the folder is
read-only to the agent. :func:`collect` turns each into an audit record and removes it:

* closed again, untouched in between (``content`` ``as-left``, or ``opened`` for a place closed only to
  changes) and held by none of the agent's programs: a record, no finding (ordinary: every save);
* closed again, untouched but as a save does it: renamed in whole (``as-left``) or made anew and written by
  one open (``written-anew``, vim's save): a record, no finding;
* closed again, but written to after a file was renamed in (``changed``): a HIGH finding;
* anything a save does not do (``could-not-tell``: a second open of a file written anew, something after its
  close, a rename after a write, the kernel's report ran over), and a hidden place opened once after its
  save (``opened``: by the saving program or another, inotify does not say): a MEDIUM finding, never fine.
  Who did it is told only by the root helper watching opens (BB-LINUX-PENDING-1ba581);
* not there at the start, though the person could not look (``absent``): a record;
* the agent still had it open afterwards: a HIGH finding naming the place and the programs;
* it could not be closed again, so the agent was stopped: a HIGH finding;
* at an agent's start the kernel refused to close it: a HIGH finding, and the agent was not started when
  the place is one it may never reach (:mod:`..closing`), or runs with it open; a place the person
  accepted open is a record without a finding.

It runs with every watch plan the helper asks for (every few seconds) and every sandbox sync.

Usage::

    collect(constants.blackbox_home() / "sandbox")   # how many were recorded
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from .......kernel.bounded_files import read_small_text

#: The launcher's folder for them (``cover_events.rs`` ``FOLDER``).
FOLDER = "cover-events"
OPENED_ID = "files:sandbox-cover-opened"
STOPPED_ID = "files:sandbox-cover-stopped"
CHANGED_ID = "files:sandbox-cover-changed"
UNTOLD_ID = "files:sandbox-cover-not-told"
NOT_STARTED_ID = "files:sandbox-place-not-closed"
LEFT_OPEN_ID = "files:sandbox-place-left-open"
VERSION = 1
MAX_EVENT_BYTES = 64 * 1024
#: Files one call reads; the rest wait for the next.
MAX_AT_ONCE = 500
#: Programs named in one finding.
MAX_NAMED = 5
_COVERS = {"hidden": "closed to reading", "read-only": "closed to changes", "pinned": "held in place"}
_CONTENTS = ("as-left", "written-anew", "opened", "changed", "could-not-tell", None)
_RESULTS = ("closed", "stopped", "not-started", "left-open", "accepted-open", "absent")
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CoverEvent:
    """One lost cover: *open_ms* is the most it can have been open (None: not known), *held* the
    agent's programs that still had it open afterwards."""

    place: str
    cover: str
    open_ms: Optional[int]
    result: str
    held: tuple[str, ...]
    run: str
    content: str = ""


def parse(text: str) -> Optional[CoverEvent]:
    """The event *text* holds, None when it is not one this version reads."""
    try:
        row = json.loads(text)
    except ValueError:
        return None
    if not isinstance(row, dict) or row.get("version") != VERSION:
        return None
    place, cover, result, open_ms, held = (row.get(name) for name in ("place", "cover", "result", "open_ms", "held"))
    if not (isinstance(place, str) and place.startswith("/") and cover in _COVERS and result in _RESULTS and isinstance(held, list)):
        return None
    content = row.get("content")
    if content not in _CONTENTS:
        return None
    if open_ms is not None and (isinstance(open_ms, bool) or not isinstance(open_ms, int) or open_ms < 0):
        return None
    programs = tuple(f"{one.get('program') or 'a program'} ({one.get('pid')})" for one in held if isinstance(one, dict))
    return CoverEvent(place, str(cover), open_ms, str(result), programs, str(row.get("run") or ""), content or "")


def collect(state: Path) -> int:
    """Records and removes the events waiting in *state* (the Blackbox home's sandbox folder)."""
    folder = state / FOLDER
    try:
        names = sorted(name for name in os.listdir(folder) if name.endswith(".json") and not name.startswith("."))
    except OSError:
        return 0   # none was ever written
    recorded = 0
    for name in names[:MAX_AT_ONCE]:
        event = parse(read_small_text(str(folder / name), MAX_EVENT_BYTES) or "")
        if event is None:
            logger.warning("blackbox: a sandbox cover event that can not be read was dropped (%s)", name)
        try:
            os.unlink(folder / name)   # first: a file that can not be removed must not be recorded again and again
        except OSError:
            continue
        if event is not None:
            _record(event)
            recorded += 1
    return recorded


def _record(event: CoverEvent) -> None:
    from ....... import audit   # late: only a lost cover asks
    findings = [found] if (found := _finding(event)) else None
    audit.record_for("agent-sandbox", event="sandbox_cover_lost", findings=findings, detail={
        "decision": "flag" if findings else "record", "place": event.place, "cover": event.cover, "open_ms": event.open_ms,
        "result": event.result, "put_back": event.result == "closed", "held_by": len(event.held), "content": event.content, "run": event.run})


def _finding(event: CoverEvent) -> Optional[dict[str, Any]]:
    shown = event.place.replace(os.path.expanduser("~").rstrip("/") + "/", "~/", 1)
    state = _COVERS[event.cover]
    common = {"category": "escalation", "severity": "high", "source": "custom", "kind": "flag-only", "confirmed": False}
    if event.result == "not-started":
        return {**common, "identifier": NOT_STARTED_ID, "matched": "sandbox-place-not-closed", "evidence": shown[:300],
                "title": "An agent was not started: a place it must never reach could not be closed to it",
                "advice": (f"This computer refused to close {shown} ({state} for agents). Start the agent again. If this stays and you can "
                           "live with that one place open, accept it on File Shield's page, under the agent sandbox: Blackbox asks you first.")}
    if event.result == "left-open":
        return {**common, "identifier": LEFT_OPEN_ID, "matched": "sandbox-place-left-open", "evidence": shown[:300],
                "title": "An agent runs with a place open that its sandbox should close",
                "advice": (f"This computer refused to close {shown} ({state} for agents). The rest of the sandbox holds. If that is fine on this "
                           "computer, accept the place on File Shield's page, under the agent sandbox, and it is only recorded from then on.")}
    if event.result == "stopped":
        return {**common, "identifier": STOPPED_ID, "matched": "sandbox-cover-stopped", "evidence": shown[:300],
                "title": "An agent was stopped: a protected place could not be closed to it again",
                "advice": (f"{shown} is {state} for agents. Another program replaced it while the agent ran, and Blackbox could "
                           "not close it again, so it stopped the agent. Start the agent again: a new start closes every place.")}
    if not event.held:
        return _content_finding(event, shown, state, common)
    who = ", ".join(event.held[:MAX_NAMED]) + (f" and {len(event.held) - MAX_NAMED} more" if len(event.held) > MAX_NAMED else "")
    did = "read it" if event.cover == "hidden" else "change it"
    return {**common, "identifier": OPENED_ID, "matched": "sandbox-cover-opened", "evidence": f"{shown} held by {who}"[:300],
            "title": "An agent has a protected place open that should be closed to it",
            "advice": (f"{shown} is {state} for agents. Another program replaced it while the agent ran, and when Blackbox "
                       f"had closed it again the agent had it open and can still {did}: {who}. Stop the agent and look at the file. "
                       + ("If it holds a key, make a new one." if event.cover == "hidden" else "Check that its contents are yours."))}


def _content_finding(event: CoverEvent, shown: str, state: str, common: dict[str, Any]) -> Optional[dict[str, Any]]:
    """The finding for what happened to a place while it was open, when that needs the person."""
    if event.content == "changed":
        did = "written to"
        return {**common, "identifier": CHANGED_ID, "matched": "sandbox-cover-changed", "evidence": shown[:300],
                "title": "A protected place was used while it was open for a moment",
                "advice": (f"{shown} is {state} for agents. Another program replaced it while an agent ran, and before Blackbox closed it "
                           f"again it was {did}. Look at the file: " + ("if it holds a key, make a new one."
                                                                        if event.cover == "hidden" else "check that its contents are yours."))}
    opened = event.content == "opened" and event.cover == "hidden"
    if event.content == "could-not-tell" or opened:
        what = ("it was opened once right after the save, by the program that saved it or by another"
                if opened else "more happened to it than a save does")
        return {**common, "severity": "medium", "identifier": UNTOLD_ID, "matched": "sandbox-cover-not-told", "evidence": shown[:300],
                "title": "Blackbox could not tell whether a protected place was used while it was open for a moment",
                "advice": (f"{shown} is {state} for agents. A program saved it while an agent ran, and before Blackbox closed it again {what}. "
                           "Blackbox can not tell which program. If you did not just save it yourself, look at the file.")}
    return None


__all__ = ["CHANGED_ID", "FOLDER", "LEFT_OPEN_ID", "NOT_STARTED_ID", "OPENED_ID", "STOPPED_ID", "UNTOLD_ID", "CoverEvent", "collect", "parse"]
