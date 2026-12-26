"""Cross-process status for the authoritative Blackbox graph transfer."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any, Optional, TypedDict, Unpack

import psutil

from ..kernel import constants
from ..kernel.bounded_files import atomic_write, read_json_object
from .progress import checked_against_graph, graph_size

_STALE_RUNNING_SECONDS = 3_600


def _pid_is_alive(pid: Any) -> bool:
    try:
        value = int(pid)
        if value <= 0:
            return False
        return psutil.pid_exists(value)
    except (TypeError, ValueError):
        return False


def _path() -> Path:
    return constants.blackbox_home() / "authoritative-sync.json"


class SyncDetails(TypedDict, total=False):
    """What a sync records beside its status — THE keys the dashboard's sync meter and
    ``blackbox status`` read, whichever route (catch-up, native, snapshot) writes them.

    Where: ``context_graph_id``, ``graph_peer_id``, ``phase``, ``job_id``. Counts:
    ``public_entries`` / ``expected_public_entries`` / ``community_entries`` and what they count
    (``count_kind``, :func:`count_kind`), ``assets``, ``committed``, ``inserted_durable_triples``.
    The node's durable progress (``sync.progress``): ``current_triples``, ``safe_current_triples``,
    ``expected_triples``, ``progress_percent``, ``snapshot_complete``. Snapshot route:
    ``subscribed``, ``complete``, ``graph_complete``, ``detection_ready``, ``readiness_state`` /
    ``readiness_error``, ``snapshot_digest``, ``chain_evidence_mode``. Failure: ``error``.
    The Optional ones are written as None when the node or the previous record had no value."""

    context_graph_id: Optional[str]
    graph_peer_id: Optional[str]
    phase: str
    job_id: Optional[str]
    public_entries: Optional[int]
    expected_public_entries: int
    community_entries: int
    count_kind: str
    assets: Optional[int]
    committed: Optional[int]
    inserted_durable_triples: int
    current_triples: int
    safe_current_triples: int
    expected_triples: int
    progress_percent: float
    snapshot_complete: bool
    subscribed: bool
    complete: bool
    graph_complete: bool
    detection_ready: bool
    readiness_state: str
    readiness_error: str
    snapshot_digest: Optional[str]
    chain_evidence_mode: Optional[str]
    error: str


def count_kind(direct_backend: bool) -> str:
    """What a sync's ``public_entries`` counts: rules sampled from the graph (the per-call graph
    backend) or rules compiled into the local file — one wording for every route."""
    return "sampled-usable-rules" if direct_backend else "compiled-rules"


def finished_at(record: dict[str, Any]) -> Any:
    """When the last FINISHED (``done``) sync of *record*'s graph ended, as written (``finished_at``); a ``done``
    record an older build wrote, without it, ended at its ``updated_at``; None when none has finished. A later run
    that has not finished (running, partial, failed) keeps it: the record's ``status`` says how that run went."""
    if record.get("finished_at") is not None:
        return record["finished_at"]
    return record.get("updated_at") if record.get("status") == "done" else None


def write(status: str, **details: Unpack[SyncDetails]) -> dict[str, Any]:
    """Atomically publish transfer state for the dashboard (*details*: :class:`SyncDetails`). Each record keeps
    :func:`finished_at` across the runs after it for the same graph (a new graph starts with none)."""
    path = _path()
    path.parent.mkdir(parents=True, exist_ok=True)
    now = time.time()
    previous = read()
    context_graph_id = str(details.get("context_graph_id") or "")
    if context_graph_id and str(previous.get("context_graph_id") or "") != context_graph_id:
        previous = {}
    state = {
        "status": str(status),
        "started_at": previous.get("started_at", now),
        "updated_at": now,
        "pid": os.getpid(),
        **details,
    }
    if status == "running" and previous.get("status") == "running":
        for key in ("public_entries", "expected_public_entries", "community_entries"):
            if key not in details and key in previous:
                state[key] = previous[key]
    if status == "running" and previous.get("status") != "running":
        state["started_at"] = now
    finished = now if status == "done" else finished_at(previous)
    if finished is not None:
        state["finished_at"] = finished
    atomic_write(path, json.dumps(state, sort_keys=True))
    note_completion(state, dkg_home=None)   # the route that writes ``done`` has just checked its own job
    return state


def coverage_of(record: dict[str, Any]) -> SyncDetails:
    """How many assets *record*'s job committed of how many, where it says both; else nothing. A managed sync carries
    it into its own ``running`` record: the rule that starts a job reads "the last job committed N of M" from there."""
    assets, committed = record.get("assets"), record.get("committed")
    return {"assets": assets, "committed": committed} if isinstance(assets, int) and isinstance(committed, int) else {}


#: The phase of the record a managed sync writes before its route runs: still there after, the route recorded nothing.
PREPARING_PHASE = "preparing-managed-sync"


def settle(context_graph_id: str, *, before: dict[str, Any], exit_code: int) -> None:
    """Close a managed sync's record once its route returned *exit_code*; *before* is the graph's record from before
    that sync wrote ``running`` over it.

    A route that recorded how it ended keeps its word. One that recorded nothing started no transfer (none was
    needed, the store was busy, a back-off): *before* is put back as it was, ``partial`` when there was none. One
    that stopped mid-way without saying how is ``failed``, or ``partial`` when it exited 0. WHY never ``done``: an
    exit code proves no download, and read as one it ended a first download at 164 of 2,815 assets, after which
    nothing fetched the rest (BB-190, LES-159)."""
    record = read_for_graph(context_graph_id)
    status = str(record.get("status") or "")
    if status in ("", "running") and record.get("phase") in (None, PREPARING_PHASE):
        if before.get("status") not in (None, "running"):
            atomic_write(_path(), json.dumps(before, sort_keys=True))
        else:
            write("partial", context_graph_id=context_graph_id, phase="no-transfer-started")
        return
    if status in ("", "running"):
        status = "failed" if exit_code else "partial"
    details = {key: value for key, value in record.items() if key not in ("status", "started_at", "updated_at", "pid")}
    if status == "failed" and not details.get("error"):
        details["error"] = "required threat graph sync did not complete"
    write(status, **details)


#: The phase of the catch-up route's own finished record. That route has no asset counts: it writes ``done`` only
#: once the node's catch-up job said done and verified rules are here (``command._CatchupSync``).
CATCHUP_COMPLETE_PHASE = "complete"


def note_completion(record: dict[str, Any], *, dkg_home: Optional[str]) -> None:
    """Record a finished, complete download of *record*'s graph for the lookups' first-load rule
    (``ruleset.live.first_load.mark_completed``): a ``done`` record that PROVES it, by its counts (every asset
    committed, and at least one) or, with no counts, by being the catch-up route's own finished record. An absent
    count is could-not-tell, never complete (BB-190: builds up to 1.10.0's candidates wrote ``done`` for a sync that
    did nothing). :func:`write` calls it on every write; the sync meter on its beat, for a sync that finished before
    completions were recorded (review of BB-PENDING-702925: "done" is positive, LES-159).

    *dkg_home*: the node's folder, for a record READ BACK: an older build may have written "810 of 810" for a graph of
    2,815, so its count is held against the graph's size in the node's log as a new job's is (BB-221). A log that states
    no size proves nothing either way: the download stays unfinished until the node logs one, a minute or two after it
    follows the graph (again). None: a record being written now, whose route made that check."""
    assets, committed, finished = record.get("assets"), record.get("committed"), finished_at(record)
    if record.get("status") != "done" or not isinstance(finished, (int, float)) or not record.get("context_graph_id"):
        return
    if assets is None and committed is None:
        proven = record.get("phase") == CATCHUP_COMPLETE_PHASE
    else:
        proven = isinstance(assets, int) and isinstance(committed, int) and 0 < assets <= committed
    if not proven:
        return
    from .. import ruleset   # lazy: the ruleset package imports nothing of sync's, and this module loads early
    graph = str(record["context_graph_id"])
    if not ruleset.live.first_load.still_loading(graph):
        return   # nothing to end: a settled machine's beat never reads the node's log for this
    if dkg_home is not None and assets is not None and (
            graph_size(dkg_home, graph) is None or checked_against_graph(dkg_home, graph, record).get("short")):
        return
    ruleset.live.first_load.mark_completed(graph, finished_at=float(finished),
                                           held=committed if isinstance(committed, int) else 0)


def read() -> dict[str, Any]:
    """Read current transfer state, rejecting abandoned running markers."""
    state = read_json_object(_path())
    if state is None:
        return {}
    if state.get("status") == "running":
        updated = float(state.get("updated_at") or 0)
        if not _pid_is_alive(state.get("pid")):
            return {**state, "status": "failed", "error": "authoritative sync process exited"}
        if updated and time.time() - updated > _STALE_RUNNING_SECONDS:
            return {**state, "status": "failed", "error": "authoritative sync stopped updating"}
    return state


def read_for_graph(context_graph_id: str) -> dict[str, Any]:
    """Read transfer state only when it belongs to ``context_graph_id``."""
    state = read()
    if str(state.get("context_graph_id") or "") != str(context_graph_id or ""):
        return {}
    return state


#: Phases a sync records when it stopped watching before the graph was complete (``core_snapshot``).
TIMED_OUT_PHASES = frozenset({"rule-readiness-timeout", "snapshot-observation-timeout"})


def unfinished_reason(context_graph_id: str) -> str:
    """Why the last sync of *context_graph_id* stopped before the graph was complete, in words for
    health; "" when it finished, still runs, or none ran (FIX-0603). A "partial" record is
    unfinished only when it timed out: the node fetching the rest in the background is normal."""
    record = read_for_graph(context_graph_id)
    status, phase = record.get("status"), str(record.get("phase") or "")
    if status == "failed":
        return str(record.get("error") or "the sync failed")[:300]
    if status == "partial" and phase in TIMED_OUT_PHASES:
        return "it stopped waiting before the graph was complete"
    return ""


#: After a failed job the next one waits this long, doubling per failure in a row up to the
#: most (BB-120: a job failing every 20 minutes kept a busy store busy). Kept in BACKOFF_NAME.
BACKOFF_FIRST_SECONDS = 20 * 60.0
BACKOFF_MAX_SECONDS = 4 * 3600.0
BACKOFF_NAME = "snapshot-job-backoff.json"


def snapshot_backoff() -> str:
    """Why the last failed DKG snapshot job holds a new one back ("" = it does not): the back-off
    ``sync.core_snapshot`` applies before it starts a job (BB-120)."""
    record = read_json_object(constants.blackbox_home() / BACKOFF_NAME) or {}
    failures, failed_at = int(record.get("failures") or 0), float(record.get("failed_at") or 0.0)
    if failures < 1:
        return ""
    until = failed_at + min(BACKOFF_MAX_SECONDS, BACKOFF_FIRST_SECONDS * 2 ** (failures - 1))
    if time.time() >= until:
        return ""
    return (f"the last DKG snapshot job failed at {_utc_minute(failed_at)} ({record.get('reason') or 'no reason given'}); "
            f"the next try is after {_utc_minute(until)} (run `blackbox sync --wait` in a terminal to try now)")


#: The node's words for how far a job got: "Snapshot recovery incomplete: 312/2926 committed (...)".
_COMMITTED = re.compile(r"\b([0-9]{1,9})/([0-9]{1,9}) committed\b")


def committed_of(reason: str) -> Optional[dict[str, int]]:
    """``{"committed": N, "assets": M}`` from a failed snapshot job's reason, or None when it says neither."""
    found = _COMMITTED.search(reason or "")
    return {"committed": int(found.group(1)), "assets": int(found.group(2))} if found else None


def note_snapshot_job(failed_reason: str = "") -> None:
    """Record a snapshot job's outcome for :func:`snapshot_backoff`: a success clears, a failure counts one more in a
    row, and a failure that committed MORE assets than the last job is progress, not a failure: it clears the count
    and the next job starts at once. WHY: DKG 10.1.2 ends every snapshot job at one hour ("N/M committed (job time
    limit reached)") and the next job skips what the store holds, so a first sync is a run of such hours; counted as
    failures they held each next hour back 20 min, 40, 80 ... 4 h. A job that committed nothing new still backs off
    (BB-120: a job failing on a busy store kept it busy)."""
    path = constants.blackbox_home() / BACKOFF_NAME
    record = read_json_object(path) or {}
    if not failed_reason and not record:
        return
    counted = committed_of(failed_reason)
    best = max(int(record.get("committed") or 0), counted["committed"] if counted else 0)
    if not failed_reason:
        new: dict[str, Any] = {}
    elif counted and counted["committed"] > int(record.get("committed") or 0):
        new = {"committed": best, "progressed_at": time.time(), "reason": failed_reason}
    else:
        new = {"failures": int(record.get("failures") or 0) + 1, "failed_at": time.time(), "reason": failed_reason,
               "committed": best}
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, json.dumps(new))


#: Said when a sync subscribed the node to the graph again (BB-200); when it last did is kept in FOLLOWED_AGAIN_NAME.
FOLLOWED_AGAIN = "The DKG node did not follow the verified graph; it is subscribed again."
FOLLOWED_AGAIN_NAME = "graph-followed-again.json"


def say_followed_again(context_graph_id: str) -> None:
    """Print :data:`FOLLOWED_AGAIN` and note when. WHY a note: a person's sync runs in the engine's child process,
    whose output they never see; their command reads it (:func:`followed_again_since`). A file of its own because
    :func:`settle` can put the sync's record back as it was."""
    print(FOLLOWED_AGAIN)
    atomic_write(constants.blackbox_home() / FOLLOWED_AGAIN_NAME,
                 json.dumps({"context_graph_id": context_graph_id, "at": time.time()}))


def followed_again_since(context_graph_id: str, since: float) -> bool:
    """Whether a sync subscribed the node to *context_graph_id* again at or after *since* (a ``time.time()``)."""
    note = read_json_object(constants.blackbox_home() / FOLLOWED_AGAIN_NAME) or {}
    at = note.get("at")
    return note.get("context_graph_id") == context_graph_id and isinstance(at, (int, float)) and at >= since


def _utc_minute(at: float) -> str:
    return time.strftime("%H:%M UTC", time.gmtime(at))
