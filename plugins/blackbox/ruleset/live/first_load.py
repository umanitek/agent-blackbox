"""Is the verified graph's FIRST download still running on this machine? (BB-012)

The live lookup asks the node's local copy of the graph. While that copy is still arriving — the
first hours on a small machine — a listed package whose record has not arrived yet finds no row,
and "no row" read as clean: Block mode installed a known-malicious package with no finding. A copy
that is known to be unfinished has not been checked (LES-159: only "done" is done).

The lookup itself can not know what is missing; the processes that watch the node can (the
dashboard's sync meter, from the node's own reconcile pass). They say what they see
(:func:`note`), and the lookup reads it back (:func:`still_loading`). The record is one small file
in Blackbox's home, :data:`NOTE_NAME`:

* a pass with assets left to fetch, before any pass ever came back empty, is ``loading``;
* the first pass with nothing left (and something held) is ``loaded`` — for good: a later
  download is an update to a graph this machine already holds whole, and holds nothing up;
* an unknown backlog (None) writes nothing: unknown never changes what is known.

``still_loading`` is True only on POSITIVE, FRESH evidence: a ``loading`` note for this graph
written within :data:`FRESH_SECONDS`. WHY not "unknown is loading": a machine nobody watches (no
dashboard, a node whose log no longer states its backlog) would then hold every package install
for good; the note's writers stop when they stop watching, and health reports that on its own.

Usage::

    first_load.note(cfg.context_graph_id, pending=backlog_pending, held=downloaded_assets)
    if first_load.still_loading(context_graph_id): ...   # a no-row answer is "could not tell"
"""

from __future__ import annotations

import json
import logging
import time
from typing import Optional

from ...kernel import constants
from ...kernel.bounded_files import atomic_write, read_json_object

logger = logging.getLogger(__name__)

#: The record's file name, under Blackbox's home.
NOTE_NAME = "verified-first-load.json"
#: How long a ``loading`` note stands without being written again (the meter writes about every
#: :data:`REWRITE_SECONDS` while a dashboard watches the node).
FRESH_SECONDS = 3600.0
#: A ``loading`` note is rewritten at most this often when nothing else changed.
REWRITE_SECONDS = 60.0
LOADING, LOADED = "loading", "loaded"
#: What the lookup says when it found no row while the first download is unfinished.
STILL_LOADING = "the verified threat graph is still downloading for the first time"


def _read(context_graph_id: str) -> dict:
    record = read_json_object(constants.blackbox_home() / NOTE_NAME) or {}
    return record if record.get("graph") == str(context_graph_id or "") else {}


def note(context_graph_id: str, *, pending: Optional[int], held: int, now: Optional[float] = None) -> str:
    """Record what a watcher saw: *pending* assets the node still has to fetch (None: it could not
    tell) while holding *held*. Returns the state now on record ("" when none)."""
    record = _read(context_graph_id)
    state = str(record.get("state") or "")
    if not context_graph_id or pending is None or state == LOADED:
        return state
    now = time.time() if now is None else now
    if pending <= 0:
        if held <= 0:                       # nothing held and nothing pending: the node has not looked yet
            return state
        new = {"graph": context_graph_id, "state": LOADED, "at": now}
    elif state == LOADING and record.get("pending") == pending and now - float(record.get("at") or 0) < REWRITE_SECONDS:
        return state
    else:
        new = {"graph": context_graph_id, "state": LOADING, "pending": int(pending), "at": now}
    try:
        atomic_write(constants.blackbox_home() / NOTE_NAME, json.dumps(new, sort_keys=True))
    except OSError:                         # a full or read-only disk: the watcher's own reading goes on
        logger.warning("blackbox: could not record the verified graph's first-download state", exc_info=True)
        return state
    return new["state"]


def still_loading(context_graph_id: str, now: Optional[float] = None) -> bool:
    """True when a watcher said, within :data:`FRESH_SECONDS`, that *context_graph_id*'s first
    download has assets left to fetch."""
    record = _read(context_graph_id)
    if record.get("state") != LOADING:
        return False
    at = record.get("at")
    now = time.time() if now is None else now
    return isinstance(at, (int, float)) and not isinstance(at, bool) and 0 <= now - at < FRESH_SECONDS
