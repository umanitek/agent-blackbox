"""Is the verified graph's FIRST download still running on this machine? (BB-012)

The live lookup asks the node's local copy of the graph. While that copy is still arriving — the
first hours on a small machine — a listed package whose record has not arrived yet finds no row,
and "no row" read as clean: Block mode installed a known-malicious package with no finding. A copy
that is known to be unfinished has not been checked (LES-159: only "done" is done).

The lookup itself can not know what is missing; the processes that watch the node can (the
dashboard's sync meter, from the node's own reconcile pass). They say what they see
(:func:`note`), and the lookup reads it back (:func:`still_loading`). The record is one small file
in Blackbox's home, :data:`NOTE_NAME`:

* the installer marks a node it set up from nothing ``loading`` (:func:`mark_fresh`, BB-020):
  before the first watcher's reading, the node has not said yet what it still has to fetch;
* a pass with assets left to fetch, before any pass ever came back empty, is ``loading``;
* the first pass with nothing left (and something held) is ``loaded`` — for good ON THAT NODE AND
  STORE: a later download is an update to a graph it holds whole, and holds nothing up. ``loaded``
  names the node it was proven on (``kernel.store.node_identity``) and what it held: a reading on
  another node (a reinstall that wiped it) or holding under :data:`WIPED_FRACTION` of that (a
  store rebuilt or wiped on the same node, read twice in a row — once is a store restarting) is a
  first load again (BB-020's reinstall gap);
* an unknown backlog (None) on a graph still ``loading`` keeps it loading (LES-159: a first load
  never seen to finish is not done), for at most :data:`UNKNOWN_HOLD_SECONDS` from the first
  mark; on any other record it writes nothing — unknown never changes what is known.

``still_loading`` is True on a ``loading`` note for this graph, however old: only a recorded completion ends a
first load (LES-159: "done" is positive) — the watcher's pass with nothing left (``loaded``) or the sync's own
finished, complete record (:func:`mark_completed`, which ``sync.state`` calls on such a write and the sync meter on
its beat for a sync that finished before completions were recorded). WHY no expiry any more (review of
BB-PENDING-702925): a note that stopped counting an hour after its writer stopped let a watcher that died
mid-download turn every lookup's "could not tell" into "not listed". WHY no note is not "loading": a machine that
loaded before these notes existed would then hold every package install for good.

``completed_since`` says whether the node finished a full sync that STARTED after a time: proof that
an asset left the node's list because the graph no longer has it (``asset_listing``). A watcher's
reading of "nothing pending" is not enough (review of bc4754549d): assets deleted from the store
together with their own records may never count as pending again. What counts is a run of
:data:`PASSES_TO_PROVE` reconcile passes in a row, each new (``pass_id``, the node's own time of the
pass), each first seen after that time, each stating the graph's on-chain size (``from_head``: the
node logs ``head=``, and the meter counts what is missing as ``head - held``) with nothing to fetch.
The third started after the second ended, and the second was logged only after a pass first seen
after that time, so it started after it, whatever the watcher missed while it was not running and
whichever clock the node logs in. A pass with something to fetch, or without the size, starts the
run again. The run is kept as ``complete_passes`` (``[pass_id, first seen]``).

Usage::

    first_load.mark_fresh(context_graph_id, node=node_identity(dkg_home))   # the installer, a node set up from nothing
    first_load.note(cfg.context_graph_id, pending=backlog_pending, held=downloaded_assets, node=node_identity(cfg.dkg_home),
                    pass_id=backlog.logged_at, from_head=backlog.head is not None)
    if first_load.still_loading(context_graph_id): ...   # a no-row answer is "could not tell"
    if first_load.completed_since(context_graph_id, missed_at): ...   # a full sync since then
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
#: New complete reconcile passes in a row, first seen after a time, that prove a full sync STARTED
#: after it (module doc); kept under :data:`PASSES_KEY`.
PASSES_TO_PROVE = 3
PASSES_KEY = "complete_passes"
#: The age past which a ``loading`` note was last written by a watcher that is no longer watching (the meter writes
#: about every :data:`REWRITE_SECONDS`). It still holds (module doc): only a recorded completion ends a first load.
FRESH_SECONDS = 3600.0
#: A ``loading`` note is rewritten at most this often when nothing else changed.
REWRITE_SECONDS = 60.0
#: How long watchers that can not read the backlog keep a first load ``loading`` (from the first
#: mark): about a day, past the slowest first download measured (hours on a 4 GB machine) — WHY
#: bounded: a node whose log stops stating its backlog must not hold installs on a machine for good.
UNKNOWN_HOLD_SECONDS = 86400.0
#: A ``loaded`` store now holding under this share of what it held when proven loaded was wiped.
WIPED_FRACTION = 0.5
#: Readings in a row under :data:`WIPED_FRACTION` before ``loaded`` is a first load again (one is a
#: store restarting, see :func:`_loaded_reading`); the run so far is kept under this key.
LOW_READINGS_TO_DEMOTE = 2
LOW_READINGS_KEY = "low_readings"
#: When the last low reading counted was read from the node (the reading's own ``read_at``).
LOW_READ_AT_KEY = "low_read_at"
LOADING, LOADED = "loading", "loaded"
#: Who recorded ``loaded`` when it was a sync (:func:`mark_completed`), kept under this key.
COMPLETED_BY_KEY = "completed_by"
PROVEN_SYNC = "proven-sync"
#: What 1.10.0's test builds wrote there, also for a sync that had fetched nothing (BB-190): proves no download.
UNPROVEN_SYNC = "sync"
#: What the lookup says when it found no row while the first download is unfinished.
STILL_LOADING = "the verified threat graph is still downloading for the first time"
#: What a status surface says instead of "live" meanwhile (LES-166: never protection it is not).
STATUS_TEXT = ("first download not complete — a package it has no record for yet is not checked (Block mode holds it); "
               "after a restart it can take up to an hour to go on: `blackbox sync` starts it sooner")


def _read(context_graph_id: str) -> dict:
    """The note on *context_graph_id*, or {}. A ``loaded`` an :data:`UNPROVEN_SYNC` wrote reads as ``loading``, so a
    machine that carries one asks its node again after the upgrade. WHY whatever count it holds: the meter filled in
    what the node held then, 881 of 2,815 on one machine. ``since`` 0: any proven completion ends it, the sync's own
    record from before the upgrade too."""
    record = read_json_object(constants.blackbox_home() / NOTE_NAME) or {}
    if record.get("graph") != str(context_graph_id or ""):
        return {}
    if record.get("state") == LOADED and record.get(COMPLETED_BY_KEY) == UNPROVEN_SYNC:
        return {"graph": record["graph"], "state": LOADING, "since": 0.0, "at": _number(record.get("at")) or 0.0}
    return record


def mark_fresh(context_graph_id: str, *, node: str = "", now: Optional[float] = None) -> str:
    """The installer set *context_graph_id*'s *node* up from nothing: its first load starts now.
    Never over ``loaded`` proven on this same node. Returns the state now on record."""
    record = _read(context_graph_id)
    if not context_graph_id or (record.get("state") == LOADED and node and record.get("node") == node):
        return str(record.get("state") or "")
    now = time.time() if now is None else now
    return _write(record, {"graph": context_graph_id, "state": LOADING, "since": now, "at": now})


def mark_begun(context_graph_id: str) -> None:
    """A sync found a node that holds none of *context_graph_id*: its first load starts now, unless a note says
    where it stands. For a machine whose installer could not write the mark (:func:`mark_fresh`): without one, a
    lookup read an empty graph as "nothing listed" (BB-200)."""
    if context_graph_id and not _read(context_graph_id):
        mark_fresh(context_graph_id)


def note(context_graph_id: str, *, pending: Optional[int], held: int, node: str = "",
         read_at: Optional[float] = None, now: Optional[float] = None,
         pass_id: str = "", from_head: bool = False) -> str:
    """Record what a watcher saw on *node*: *pending* assets it still has to fetch (None: it could
    not tell) while holding *held*, as counted on the node at *read_at* (epoch seconds; None when
    the watcher can not say, and then every call is a new reading), from the node's reconcile pass
    *pass_id* ("" = not known), whose *pending* came from the graph's on-chain size when
    *from_head*. Returns the state now on record ("" when none)."""
    record = _read(context_graph_id)
    state = str(record.get("state") or "")
    now = time.time() if now is None else now
    if context_graph_id and state == LOADED:
        return _loaded_reading(record, context_graph_id, pending=pending, held=held, node=node,
                               read_at=read_at, now=now, passes=_passes(record, pending, pass_id, from_head, now))
    if not context_graph_id:
        return state
    since = _number(record.get("since")) if state == LOADING else None
    since = now if since is None else since
    if pending is None:                     # could not tell: a first load never seen to finish stays loading
        if state != LOADING or now - since >= UNKNOWN_HOLD_SECONDS or now - (_number(record.get("at")) or 0) < REWRITE_SECONDS:
            return state
        new = {**record, "at": now}
    elif pending <= 0:
        if held <= 0:                       # nothing held and nothing pending: the node has not looked yet
            return state
        new = {"graph": context_graph_id, "state": LOADED, "at": now, "held": int(held),
               PASSES_KEY: _passes({}, pending, pass_id, from_head, now), **({"node": node} if node else {})}
    elif state == LOADING and record.get("pending") == pending and now - (_number(record.get("at")) or 0) < REWRITE_SECONDS:
        return state
    else:
        new = {"graph": context_graph_id, "state": LOADING, "pending": int(pending), "since": since, "at": now}
    return _write(record, new)


def _passes(record: dict, pending: Optional[int], pass_id: str, from_head: bool, now: float) -> list:
    """*record*'s run of complete passes after this reading (module doc)."""
    run = [entry for entry in record.get(PASSES_KEY) or () if isinstance(entry, list) and len(entry) == 2]
    if not pass_id or (run and run[-1][0] == pass_id):
        return run                          # no pass named, or the same pass read again
    if pending != 0 or not from_head:
        return []
    return [*run, [pass_id, now]][-PASSES_TO_PROVE:]


def _loaded_reading(record: dict, context_graph_id: str, *, pending: Optional[int], held: int,
                    node: str, read_at: Optional[float], now: float, passes: list) -> str:
    """A watcher's reading on a ``loaded`` *record*: keep it, count a low reading, or demote it.

    Another node demotes at once (a reinstall). A store under :data:`WIPED_FRACTION` of what it
    held demotes only on the :data:`LOW_READINGS_TO_DEMOTE`-th such reading in a row. WHY: a node
    restarting its store reads low once while it reopens it, and one such reading used to hold
    every package in Block mode for up to :data:`UNKNOWN_HOLD_SECONDS` (review finding 11); a
    wiped store stays low, so it is still caught one reading later. A reading is one count read
    from the node: the dashboard polls a cached count every few seconds, so the same *read_at*
    seen again is not a second reading (BB-034)."""
    if node and record.get("node") and record["node"] != node:
        return _demote(record, context_graph_id, pending=pending, now=now)
    kept = {**record, PASSES_KEY: passes}
    if not passes:
        kept.pop(PASSES_KEY)
    if _under_wiped_fraction(record, held):
        if read_at is not None and _number(record.get(LOW_READ_AT_KEY)) == float(read_at):
            return LOADED                   # this count was counted already: polled again, not read again
        low = int(_number(record.get(LOW_READINGS_KEY)) or 0) + 1
        if low >= LOW_READINGS_TO_DEMOTE:
            return _demote(record, context_graph_id, pending=pending, now=now)
        kept[LOW_READINGS_KEY] = low
        if read_at is not None:
            kept[LOW_READ_AT_KEY] = float(read_at)
    else:
        kept.pop(LOW_READINGS_KEY, None)    # a good reading ends the run
        kept.pop(LOW_READ_AT_KEY, None)
    if node and not record.get("node"):     # a record from before notes named their node: adopted
        kept.update(node=node, held=max(int(held), int(_number(record.get("held")) or 0)))
    return LOADED if kept == record else _write(record, kept)


def _under_wiped_fraction(record: dict, held: int) -> bool:
    """True when a ``loaded`` *record* proven holding some count now reads under
    :data:`WIPED_FRACTION` of it."""
    proven = _number(record.get("held"))
    return proven is not None and held < proven * WIPED_FRACTION


def _demote(record: dict, context_graph_id: str, *, pending: Optional[int], now: float) -> str:
    """Put a first load on record again, from *now*."""
    return _write(record, {"graph": context_graph_id, "state": LOADING, "since": now, "at": now,
                           **({"pending": int(pending)} if pending is not None else {})})


def _number(value: object) -> Optional[float]:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _write(record: dict, new: dict) -> str:
    """Put *new* on record; on a disk that refuses, keep *record*'s state (the watcher goes on)."""
    try:
        atomic_write(constants.blackbox_home() / NOTE_NAME, json.dumps(new, sort_keys=True))
    except OSError:                         # a full or read-only disk: the watcher's own reading goes on
        logger.warning("blackbox: could not record the verified graph's first-download state", exc_info=True)
        return str(record.get("state") or "")
    return new["state"]


def still_loading(context_graph_id: str, now: Optional[float] = None) -> bool:
    """True when *context_graph_id*'s first download is on record as not finished (a ``loading`` note with a time):
    until a completion is recorded, however long ago it was written (module doc). *now* is kept for callers."""
    record = _read(context_graph_id)
    return record.get("state") == LOADING and _number(record.get("at")) is not None


def mark_completed(context_graph_id: str, *, finished_at: float, held: int = 0, node: str = "",
                   now: Optional[float] = None) -> str:
    """The sync itself finished a complete download of *context_graph_id* at *finished_at* (``sync.state``): a
    ``loading`` note begun before then is ``loaded``. A note begun after it (a reinstall, a wiped store) stays
    loading; no note and ``loaded`` are left as they are. Returns the state now on record."""
    record = _read(context_graph_id)
    since = _number(record.get("since"))
    since = _number(record.get("at")) if since is None else since
    if record.get("state") != LOADING or since is None or finished_at < since:
        return str(record.get("state") or "")
    now = time.time() if now is None else now
    return _write(record, {"graph": context_graph_id, "state": LOADED, "at": now, "held": int(held), COMPLETED_BY_KEY: PROVEN_SYNC,
                           **({"node": node} if node else {})})


def completed_since(context_graph_id: str, since: float) -> bool:
    """True when *context_graph_id*'s node finished a full sync that started after *since* (epoch
    seconds): :data:`PASSES_TO_PROVE` complete passes in a row, all first seen after it (module doc)."""
    record = _read(context_graph_id)
    run = [entry for entry in record.get(PASSES_KEY) or () if isinstance(entry, list) and len(entry) == 2]
    seen_after = [entry for entry in run if (_number(entry[1]) or 0) > since]
    return record.get("state") == LOADED and len(seen_after) >= PASSES_TO_PROVE
