"""ONE mark that says a heavy job is loading Blackbox's store right now (BB-120, LES-137).

While the DKG node recovers its store from a snapshot, every read on a timer adds load to the one store that is
already the bottleneck: BB-120's node took 21 h while the dashboard's community read asked it every 20 s and the
community pulse kept probing. ``sync`` writes this mark while a snapshot job runs and clears it when the job ends;
the readers that load the store on a timer (the dashboard's community read, ruleset's community pulse) wait while
it stands. Nothing that protects an action reads it: a verified lookup still runs.

The mark (``<BLACKBOX_HOME>/heavy-job.json``) carries an expiry, :data:`MAX_SECONDS` after its last write: a writer
that died, or a ``sync`` that started the job and did not stay to watch it, never pauses the readers for good. A mark
that can not be read is no mark (fail-open: the readers run as before).

Usage::

    write("a DKG snapshot job")   # the writer: at each look at the running job
    running()                     # the readers: what runs ("" when nothing does)
    clear()                       # the writer: once the job ended
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Optional

from .. import constants
from ..bounded_files import atomic_write, read_small_text

MARK_NAME = "heavy-job.json"
#: How long a mark stands after its last write. A snapshot run with --wait writes it at every look (seconds
#: apart); one that started the job and returned, or died, stops refreshing it, and the readers run again.
MAX_SECONDS = 15 * 60.0
#: The mark is one short line; anything longer is not this mark.
MAX_MARK_BYTES = 1024


def mark_path(home: Optional[Path] = None) -> Path:
    return (home or constants.blackbox_home()) / MARK_NAME


def write(what: str, home: Optional[Path] = None, now: Optional[float] = None) -> None:
    """Say that *what* (a short description) is loading the store, for :data:`MAX_SECONDS` from now."""
    moment = time.time() if now is None else now
    path = mark_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, json.dumps({"what": str(what)[:120], "until": moment + MAX_SECONDS}) + "\n", mode=0o644)


def running(home: Optional[Path] = None, now: Optional[float] = None) -> str:
    """What heavy job runs now ("" when none, the mark expired, or it can not be read)."""
    try:
        record = json.loads(read_small_text(str(mark_path(home)), MAX_MARK_BYTES) or "{}")
        until = float(record.get("until") or 0)
    except (OSError, ValueError, TypeError, AttributeError):
        return ""
    return str(record.get("what") or "") if until > (time.time() if now is None else now) else ""


def clear(home: Optional[Path] = None) -> None:
    """The job ended: the readers run again."""
    try:
        mark_path(home).unlink()
    except FileNotFoundError:
        pass


__all__ = ["MARK_NAME", "MAX_SECONDS", "clear", "mark_path", "running", "write"]
