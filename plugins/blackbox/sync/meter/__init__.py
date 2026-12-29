"""The verified-sync meter — how much of Umanitek's verified threat
graph this node holds, measured against the graph's real size.

Three numbers, each from the place that actually knows it:

* **graph size** — assets the node has downloaded + the backlog its own
  reconcile pass reports (``pending=N`` in daemon.log, via
  :func:`..progress.read_recovery_backlog`). No DKG API states the on-chain total,
  and the node's _meta lists only assets it already holds, so this sum is the
  only honest total. It is re-read on every poll: when Umanitek publishes new
  assets the total grows and the meter dips until the node catches up —
  "synced" means caught up with the graph as it is NOW, not a final state.
  The two parts must come from the SAME instant: ``pending`` is the last
  pass's (logged up to a minute ago), so adding the LIVE download count to it
  counts every asset fetched since that pass twice — on a fast first sync the
  size climbed 565 → 573 → 575 and fell back at each pass (KI-403).
  :class:`GraphSizeAnchor` therefore pins the download count seen when each
  new pass first appears, and the size is that count + the pass's
  ``pending`` until the next pass; once caught up it is exact (checked on
  mainnet 2026-10-08: 153 downloaded + 411 pending = 564).
* **downloaded** — assets + triples confirmed in the node's _meta, one
  aggregate query (:func:`...ruleset.verified_download_totals`), read in the
  background by :class:`.download_counts.DownloadCountReader` — never on a page
  poll, and the last good count is kept with its age. The query can take 5–10 s
  on a busy node; read inline under a 5 s cap it made a reachable node read as
  "node offline" with every number blank (BB-004).
* **compiled** — assets the last refresh turned into rules
  (:func:`...ruleset.verified_progress`), plus the live verified rule count.

A number nobody could read is reported as unknown, never as zero (LES-011):
the meter shows a percentage only when the graph size is known. "Node offline"
(``unavailable``) is said ONLY when the dashboard's debounced liveness probe
says the node is not answering; a node that answers but has not returned its
count is ``counting`` — and only a fresh count can make it ``synced``.

Moved from the dashboard (DEC-PENDING-3d1ae9) so the engine's threat status reads the same meter:
the dashboard's ``GET /api/verified-sync`` (``dashboard.sync_meter.register_sync_meter_routes``) and
v1's ``threats.status`` both read it.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Optional

from ... import ruleset
from ...kernel import store
from .. import state as sync_state
from ..progress import read_recovery_backlog
from . import activity, graph_health, sync_labels, sync_timing
from .download_counts import CountReading, DownloadCountReader
from .graph_health import SYNC_PROBE_KEY, SYNC_PROBE_TTL_SECONDS, graph_progress, node_reads, use_node_reads
from .progress import STALL_SECONDS, WATCH, SyncProgress, SyncProgressWatch, live_over_older_read, sync_phase


@dataclass(frozen=True)
class SyncMeter:
    """One reading of the verified-sync meter, as served to the dashboard.

    ``state`` is one of:

    * ``synced`` — nothing left to download and every downloaded asset compiled;
    * ``syncing`` — the node is still downloading, or rules lag the download;
    * ``unknown`` — the node answered but its backlog is unknown, so there is
      no total to take a percentage of (counts are still shown);
    * ``counting`` — the node is answering, but no FRESH count of what it holds
      came back yet (first read running, or the store is busy): the last count is
      shown with ``counts_read_at``, never taken as synced (BB-004);
    * ``unavailable`` — the node is not answering (the liveness probe says so).

    Every state but ``synced`` is "not done" to a reader that gates on it (LES-159).
    ``graph_assets`` / ``percent_*`` are None whenever the total is unknown.
    ``checked_at`` is the node's own timestamp of the backlog it reported.
    """

    state: str
    graph_assets: Optional[int]
    downloaded_assets: Optional[int]
    downloaded_triples: Optional[int]
    compiled_assets: Optional[int]
    verified_rules: int
    percent_downloaded: Optional[float]
    percent_compiled: Optional[float]
    checked_at: str
    #: DKG-lookup: where verified answers come from right now — ``state`` ∈ live |
    #: fallback | paused | not-live, ``label`` the few words the panel shows next to its
    #: mark, ``text`` the full sentence (the hover) — see :func:`lookup_status`.
    lookups: dict[str, str] = field(default_factory=dict)
    #: The step the sync is on, for the "sit tight" line (:func:`.progress.sync_phase`): finding |
    #: queued | downloading | compiling | live (checks answered live; the compile count is an older
    #: full read's, :func:`.progress.live_over_older_read`) | synced | stalled | "" (nothing to say).
    phase: str = ""
    phase_text: str = ""
    #: Epoch seconds: when the sync was first seen running, and when its counts last moved
    #: (:class:`.progress.SyncProgressWatch`); None when not syncing.
    running_since: Optional[float] = None
    last_progress: Optional[float] = None
    #: Epoch seconds the downloaded count shown was read (None: no count yet), and a plain
    #: sentence when it is missing or stale ("" when fresh) — see :class:`.download_counts.CountReading`.
    counts_read_at: Optional[float] = None
    counts_note: str = ""
    #: Epoch seconds the compile record was written (``ruleset.verified_progress``'s ``at``), None: no record.
    compiled_read_at: Optional[float] = None


def _percent(part: int, whole: int) -> float:
    """``part`` of ``whole`` as a percentage, one decimal, never above 100."""
    return round(min(100.0, 100.0 * part / whole), 1) if whole > 0 else 0.0


class GraphSizeAnchor:
    """Remembers how many assets the node held when its newest reconcile pass
    first appeared, so the graph size is read from ONE instant (KI-403).

    Holds the pass stamp (``RecoveryBacklog.logged_at``) and the download
    count seen at the first reading after that pass. One instance lives for
    the process (:class:`MeterReader` holds it); one lock
    guards it. Pattern: a small Memento of the last pass.

    Usage::

        anchor = GraphSizeAnchor()
        at_pass = anchor.downloaded_at_pass("2026-10-14 20:21:00", 253)   # 253
        anchor.downloaded_at_pass("2026-10-14 20:21:00", 261)             # still 253
        anchor.downloaded_at_pass("2026-10-14 20:22:00", 261)             # 261: a new pass
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pass_stamp = ""
        self._downloaded = 0

    def downloaded_at_pass(self, pass_stamp: str, downloaded_now: int) -> int:
        """The download count to pair with the pass logged at *pass_stamp*.

        A new stamp re-anchors on *downloaded_now*. So does a count that fell
        below the anchor (the node rolled assets back or re-read them): the
        old anchor would then claim assets the node no longer holds.
        """
        with self._lock:
            if pass_stamp != self._pass_stamp or downloaded_now < self._downloaded:
                self._pass_stamp, self._downloaded = pass_stamp, downloaded_now
            return self._downloaded


def build_sync_meter(*, downloaded: Optional[ruleset.DownloadTotals], pending: Optional[int],
                     compiled_assets: Optional[int], verified_rules: int, checked_at: str = "",
                     downloaded_at_pass: Optional[int] = None, node_answering: bool = True,
                     counts_fresh: bool = True) -> SyncMeter:
    """Combine the three readings into one :class:`SyncMeter` (pure — no I/O).

    *node_answering* = the liveness probe's answer (False: ``unavailable``, the last
    counts still shown); *counts_fresh* = *downloaded* was read recently
    (:data:`.download_counts.FRESH_SECONDS`). *downloaded* None from an answering node
    is ``counting``; a stale *downloaded* is shown but is ``counting``, never ``synced``.
    *pending* None = its backlog is unknown; *compiled_assets* None = nothing compiled yet;
    *downloaded_at_pass* = the node's download count when the *pending* pass
    was logged (from :class:`GraphSizeAnchor`), None = take the live count.
    The size is that count + *pending*, and never less than what the node
    already holds (assets published and fetched before the next pass).
    """
    if not node_answering or downloaded is None:
        return SyncMeter(state="counting" if node_answering else "unavailable", graph_assets=None,
                         downloaded_assets=downloaded.assets if downloaded else None,
                         downloaded_triples=downloaded.triples if downloaded else None,
                         compiled_assets=compiled_assets, verified_rules=verified_rules,
                         percent_downloaded=None, percent_compiled=None, checked_at=checked_at)
    # The compile record can trail a download that was rolled back or re-read;
    # rules never cover more assets than the node holds.
    compiled = min(compiled_assets, downloaded.assets) if compiled_assets is not None else None
    if pending is None:
        return SyncMeter(state="unknown" if counts_fresh else "counting", graph_assets=None, downloaded_assets=downloaded.assets,
                         downloaded_triples=downloaded.triples, compiled_assets=compiled, verified_rules=verified_rules,
                         percent_downloaded=None, percent_compiled=None, checked_at=checked_at)
    at_pass = downloaded.assets if downloaded_at_pass is None else downloaded_at_pass
    graph_assets = max(downloaded.assets, at_pass + pending)
    done = pending == 0 and compiled is not None and compiled >= downloaded.assets
    return SyncMeter(
        state=("synced" if done else "syncing") if counts_fresh else "counting",
        graph_assets=graph_assets,
        downloaded_assets=downloaded.assets,
        downloaded_triples=downloaded.triples,
        compiled_assets=compiled,
        verified_rules=verified_rules,
        percent_downloaded=_percent(downloaded.assets, graph_assets),
        percent_compiled=_percent(compiled or 0, graph_assets),
        checked_at=checked_at,
    )


def lookup_status(scope: Any, health: Any, now: Optional[float] = None, *, loading: bool = False) -> dict[str, str]:
    """Where a verified check's answer comes from, for the panel and the status line (pure).

    *scope* — the generation's VerifiedScope (or None); *health* — ``live.HEALTH.read()``.
    live: the store answers. fallback: the store is down and the opt-in local index answers
    (hits only until it covers every asset). paused: the store is down and nothing answers —
    actions are not checked against the verified graph. partial: the store answers, but some verified
    assets are not believed (BB-095): checks run and flag what they match, and clear no package.
    not-live: no scope yet (compiled rules only).
    loading: the store answers, but its first download is not complete (*loading*, from
    ``ruleset.live.first_load.still_loading``): never "live" over a graph still arriving (BB-020).
    """
    if scope is None or not getattr(scope, "ready", False):
        return {"state": "not-live", "label": "Not live yet",
                "text": "Verified lookups are not live yet: the node has not reported its store."}
    if loading and not getattr(health, "degraded", False):
        return {"state": "loading", "label": "First download · not complete", "text": f"Verified threat graph: {ruleset.live.first_load.STATUS_TEXT}."}
    if not getattr(health, "degraded", False):
        return {"state": "live", "label": "Live from graph",
                "text": "Verified checks are answered live from the graph on this node."}
    since = time.strftime("%H:%M UTC", time.gmtime(float(getattr(health, "since", 0) or 0)))
    reason = getattr(health, "reason", "") or "the store did not answer"
    if getattr(health, "store_answers", False):
        return {"state": "partial", "label": "Checks run · assets missing",
                "text": f"Since {since}: {reason}. Verified checks still run and flag what they match, "
                        "but clear no package until this ends."}
    if getattr(scope, "fallback", "off") == "index":
        return {"state": "fallback", "label": "Local index · graph down",
                "text": f"Graph store down since {since} ({reason}); verified checks are answered "
                        "from the local index until it is back."}
    return {"state": "paused", "label": "Checks paused · graph down",
            "text": f"Graph store down since {since} ({reason}); verified checks are PAUSED until it "
                    "answers again. Block mode refuses package installs, unless you allowed unchecked ones."}


def verified_graph_still_arriving(cfg: Any) -> bool:
    """True while Umanitek's graph is still arriving on this node: its newest
    reconcile pass reported assets left to download, or the rules cover fewer
    assets than the node holds. The dashboard then says "syncing", never
    "VM synced" over a partial graph (PR #21 audit).

    Local reads only (the node's log tail and the compile record), so it is
    cheap on every status poll. No evidence either way reads as False, the
    label's previous behaviour.
    """
    backlog = read_recovery_backlog(cfg.dkg_home, cfg.context_graph_id)
    done = ruleset.verified_progress(cfg.context_graph_id) or {}
    compiled, total = done.get("assets_compiled"), done.get("assets_total")
    if backlog is not None and backlog.to_fetch(compiled if isinstance(compiled, int) else 0) > 0:
        return True
    return isinstance(compiled, int) and isinstance(total, int) and compiled < total


def read_sync_meter(cfg: Any, *, node_reachable: bool, verified_rules: int,
                    anchor: Optional[GraphSizeAnchor] = None,
                    counts: Optional[DownloadCountReader] = None, ready: Optional[bool] = None) -> SyncMeter:
    """Take one reading for *cfg*'s verified graph (``cfg.context_graph_id``).

    Pass the process's *anchor* so the graph size holds steady between the
    node's reconcile passes, and its *counts* reader so the downloaded count
    comes from the background read (instant). Without *counts* the count is
    read inline once (a one-off reading: a CLI or a test). *ready*: the node lists the graph ready for the count's
    store query (the dashboard's ``GraphReadiness``, BB-124); None = *node_reachable*.
    """
    graph_id = cfg.context_graph_id
    reader = counts if counts is not None else DownloadCountReader(start=lambda work: work())
    count: CountReading = reader.reading(cfg, reachable=node_reachable if ready is None else ready)
    downloaded = count.totals
    backlog = read_recovery_backlog(cfg.dkg_home, graph_id)
    done = ruleset.verified_progress(graph_id) or {}
    compiled, read_at = done.get("assets_compiled"), done.get("at")
    at_pass = None
    pending = backlog.pending if backlog else None
    if backlog is not None and backlog.head is not None and downloaded is not None:
        # The node states the graph's size: what is missing is head - held (a restart's re-check is not).
        pending = backlog.to_fetch(downloaded.assets)
    elif anchor is not None and backlog is not None and downloaded is not None and count.fresh:
        # Only a fresh count anchors: a stale one would pin the size below what the node holds.
        # Keyed by graph too: a config switch to another graph must not reuse this one's count.
        at_pass = anchor.downloaded_at_pass(f"{graph_id}@{backlog.logged_at}", downloaded.assets)
    if downloaded is not None and count.fresh:   # what this watcher saw, for the lookup (BB-012)
        ruleset.live.first_load.note(graph_id, pending=pending, held=downloaded.assets,
                                     node=store.node_identity(cfg.dkg_home), read_at=count.read_at,
                                     pass_id=backlog.logged_at if backlog else "",
                                     from_head=backlog is not None and backlog.head is not None)
    sync_state.note_completion(sync_state.read_for_graph(graph_id), dkg_home=cfg.dkg_home)   # finished before completions were noted
    meter = build_sync_meter(
        downloaded=downloaded,
        pending=pending,
        compiled_assets=compiled if isinstance(compiled, int) else None,
        verified_rules=verified_rules,
        checked_at=backlog.logged_at if backlog else "",
        downloaded_at_pass=at_pass,
        node_answering=node_reachable,
        counts_fresh=count.fresh,
    )
    meter = replace(meter, counts_read_at=count.read_at, counts_note=count.note,
                    compiled_read_at=float(read_at) if isinstance(read_at, (int, float)) else None)
    return _with_lookups(meter, cfg, node_reachable)


def _with_lookups(meter: SyncMeter, cfg: Any, node_reachable: bool) -> SyncMeter:
    """*meter* with where verified answers come from now (:func:`lookup_status`); its compile percentage
    dropped when that count is an older full read's under live lookups (never a % of a newer total)."""
    if node_reachable:
        meter.lookups.update(lookup_status(getattr(ruleset.peek(cfg), "verified_scope", None), ruleset.live.HEALTH.read(),
                                           loading=ruleset.live.first_load.still_loading(cfg.context_graph_id)))
    else:   # the last lookup's ✓ says nothing about a node that is not answering now (LES-011)
        meter.lookups.update({"state": "unknown", "label": "Node not answering",
                              "text": "The local DKG node is not answering, so it is unknown whether verified checks "
                                      "can be answered; the line updates when the node is back."})
    return replace(meter, percent_compiled=None) if live_over_older_read(meter) else meter


#: Seconds one meter reading is reused — the page polls every few seconds. A reading is
#: local reads only (the node's log tail, the compile record, the background count).
CACHE_SECONDS = 10.0


class MeterReader:
    """One process's meter: one reading per :data:`CACHE_SECONDS` behind one lock (so concurrent readers trigger one
    node query, not one each), the :class:`GraphSizeAnchor`, the background :class:`DownloadCountReader` (*counts*),
    each reading fed to :data:`WATCH` and carrying the sync's phase (:func:`sync_phase`). The dashboard's
    ``/api/verified-sync`` and the engine's threat status read the same one (:func:`shared_reader`).

    Usage::

        reader = MeterReader()
        meter = reader.reading(load_config, node_reachable, verified_rules)   # a SyncMeter; the sources are read
                                                                             # only when the cached one is due
    """

    def __init__(self, counts: Optional[DownloadCountReader] = None) -> None:
        self._lock = threading.Lock()
        self._cached: Optional[SyncMeter] = None
        self._at = -1e9
        self._anchor = GraphSizeAnchor()
        self.counts = counts or DownloadCountReader()

    def reading(self, load_config: Callable[[], Any], node_reachable: Callable[[Any], bool],
                verified_rules: Callable[[Any], int], graph_ready: Optional[Callable[[Any], bool]] = None) -> SyncMeter:
        """The current reading: the cached one, or a new one from *load_config* (the settings), *node_reachable* (a
        cached liveness probe that never blocks) and *verified_rules* (cfg → the compiled verified-rule count). The
        count's store query is sent only while *graph_ready* (the dashboard's ``GraphReadiness``, BB-124; default
        *node_reachable*)."""
        with self._lock:
            if self._cached is None or time.monotonic() - self._at >= CACHE_SECONDS:
                cfg = load_config()
                meter = read_sync_meter(cfg, node_reachable=node_reachable(cfg), verified_rules=verified_rules(cfg),
                                        anchor=self._anchor, counts=self.counts, ready=(graph_ready or node_reachable)(cfg))
                progress = WATCH.observe(meter)
                phase, phase_text = sync_phase(meter, progress.stalled)
                self._cached = replace(meter, phase=phase, phase_text=phase_text, running_since=progress.running_since,
                                       last_progress=progress.last_progress)
                self._at = time.monotonic()
            return self._cached


class _Shared:
    """The process's meter reader: the one the dashboard registered with its route, else one made on first use."""

    reader: Optional[MeterReader] = None
    lock = threading.Lock()


def use_reader(reader: MeterReader) -> None:
    """Make *reader* the process's meter (the dashboard does, when it adds its route)."""
    with _Shared.lock:
        _Shared.reader = reader


def shared_reader() -> MeterReader:
    """The process's meter reader (:func:`use_reader`), made on first use when none was registered."""
    with _Shared.lock:
        if _Shared.reader is None:
            _Shared.reader = MeterReader()
        return _Shared.reader


__all__ = [
    "CACHE_SECONDS",
    "STALL_SECONDS",
    "SYNC_PROBE_KEY",
    "SYNC_PROBE_TTL_SECONDS",
    "WATCH",
    "CountReading",
    "DownloadCountReader",
    "GraphSizeAnchor",
    "MeterReader",
    "SyncMeter",
    "SyncProgress",
    "SyncProgressWatch",
    "activity",
    "build_sync_meter",
    "graph_health",
    "graph_progress",
    "live_over_older_read",
    "lookup_status",
    "node_reads",
    "read_sync_meter",
    "shared_reader",
    "sync_labels",
    "sync_phase",
    "sync_timing",
    "use_node_reads",
    "use_reader",
    "verified_graph_still_arriving",
]
