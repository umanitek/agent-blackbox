"""The person's Stop: while the stopped mark is in Blackbox's home, protection is OFF — the coding
agents' hooks pass every call and record nothing, the Hermes guard checks nothing, and the agent
sandbox's launchers start programs as they are (FIX-0617, BB-006).

Before this, a Stop only stopped the dashboard: the hooks went on judging locally (by design, so an
agent that stops the dashboard can not switch protection off) and the sandbox stayed on, while the
Stop said it stopped checking the agents. The person asked for "off is off".

Who may write the mark: only the person. It is written by the dashboard's
``POST /api/protection/stop`` (or ``blackbox stop``), which is a protection-weakening change, so
it waits for the person's own confirmation (a paired companion app's dialog, the system's password
prompt, or ``blackbox approve`` — the approval step); Start removes it at once. The mark lives in
Blackbox's own folder, which agents can not write (the hooks' self-protection refuses it; the
agent sandbox keeps the folder closed). That makes the mark a thing to protect: it is one more
file in an already protected folder, never a new place.

One rule for every reader (:func:`stopped`): a REGULAR file, not a link, at :data:`MARK_NAME`.
The hook runner (standard library only, run as a copy) and the shell launchers check the same name
by hand; tests hold them to it.

Switch it through ``audit.protection_log.stop_protection`` / ``start_protection``, which also write down who and
when (BB-246); :func:`stop` and :func:`start` here only change the mark.

A Hermes the person detached (``command_only``) is the other way hooks stay out, for that Hermes alone.

Usage::

    protection_stop.stopped()     # True while it is there
    protection_stop.since()       # when it was confirmed
"""

from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path
from typing import Optional

from .. import constants
from ..bounded_files import atomic_write, read_small_text
from . import command_only

#: The mark's file name, directly in Blackbox's home.
MARK_NAME = "protection-stopped.json"
#: What health says while it is there.
STOPPED_MESSAGE = "Blackbox is stopped: agents are not checked or sandboxed"
STOPPED_TODO = "start it again from the companion app or with `blackbox start`"
MAX_MARK_BYTES = 4096


def mark_path(home: Optional[Path] = None) -> Path:
    """Where the mark is: ``<home>/protection-stopped.json`` (*home*: Blackbox's home)."""
    return (home or constants.blackbox_home()) / MARK_NAME


def stopped(home: Optional[Path] = None) -> bool:
    """True while the person's Stop is in force: the mark is a regular file (a link, a folder or
    anything else does not count)."""
    try:
        return stat.S_ISREG(os.lstat(mark_path(home)).st_mode)
    except OSError:
        return False


def since(home: Optional[Path] = None) -> float:
    """When the Stop was confirmed (seconds since the epoch), 0 when not stopped or unreadable."""
    if not stopped(home):
        return 0.0
    text = read_small_text(str(mark_path(home)), MAX_MARK_BYTES, nofollow=True) or ""
    try:
        value = json.loads(text).get("since", 0)
    except (ValueError, AttributeError):
        return 0.0
    return float(value) if isinstance(value, (int, float)) else 0.0


def stop(home: Optional[Path] = None, now: Optional[float] = None) -> None:
    """Write the mark (only after the person confirmed: the dashboard route is approval-gated)."""
    path = mark_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, json.dumps({"since": now if now is not None else time.time()}) + "\n", mode=0o600)


def start(home: Optional[Path] = None) -> bool:
    """Remove the mark: protection is on again (a strengthening change, applied at once). True when there was one."""
    try:
        mark_path(home).unlink()
    except FileNotFoundError:
        return False
    return True


def alarms(is_stopped: bool) -> list[tuple[str, str, str]]:
    """Health's ``(class, message, what to do)`` while stopped (*is_stopped*: :func:`stopped`); [] otherwise."""
    return [("security", STOPPED_MESSAGE, STOPPED_TODO)] if is_stopped else []


__all__ = ["MARK_NAME", "STOPPED_MESSAGE", "STOPPED_TODO", "alarms", "command_only", "mark_path", "since", "start", "stop", "stopped"]
