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
    note_completion(state)
    return state


def note_completion(record: dict[str, Any]) -> None:
    """Record a finished, complete download of *record*'s graph for the lookups' first-load rule
    (``ruleset.live.first_load.mark_completed``): a ``done`` record whose counts, where it has them, are complete.
    :func:`write` calls it on every write; the sync meter on its beat, for a sync that finished before completions
    were recorded (review of BB-PENDING-702925: "done" is positive, LES-159)."""
    assets, committed, finished = record.get("assets"), record.get("committed"), finished_at(record)
    if record.get("status") != "done" or not isinstance(finished, (int, float)) or not record.get("context_graph_id"):
        return
    if isinstance(assets, int) and isinstance(committed, int) and committed < assets:
        return   # a done record that still lacks assets is no completed download
    from .. import ruleset   # lazy: the ruleset package imports nothing of sync's, and this module loads early
    ruleset.live.first_load.mark_completed(str(record["context_graph_id"]), finished_at=float(finished),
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


def _utc_minute(at: float) -> str:
    return time.strftime("%H:%M UTC", time.gmtime(at))
