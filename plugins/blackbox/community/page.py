"""The community page: its counts, and the two reads behind them (moved from the dashboard as is).

The dashboard's ``GET /api/community-stats`` and v1's ``threats.community`` show the same numbers from the same
reads (the desktop Graph page moves onto v1 whole):

* :func:`page_counts` — what the community tier holds (threats, corroborated by 2+ reporters, new today), how many
  machines contribute, whether this node shares, and its standing with the graph (joined? admitted?).
* :class:`MembershipStatusCache` / :data:`MEMBERSHIP_STATUS` — this node's standing, read at most once per
  :attr:`MembershipStatusCache.TTL_SECONDS` (the node's listing is its most expensive call).
* :class:`ReportsReader` / :func:`use_reports_reader` / :func:`reports_reader` — THE community read behind every
  statistic (R0d), stale-while-revalidate, so it never blocks a request. The dashboard registers its own when it
  builds its app; v1 reads the one registered.

Every call into this package goes through its entry (``from .. import community``) at the call, as the dashboard's
did, so a caller (or a test) that replaces ``community.read_membership_status`` or ``read_verified_reports``
replaces what these read.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Optional

from ..kernel.dkg_client import DkgClient
from ..kernel import heavy_job
from ..kernel.node_probe import COMMUNITY_READ_TTL_SECONDS, NOT_ASKED, NodeReadCache, RepeatGate

logger = logging.getLogger(__name__)

#: How long a community read is reused, and when a slow one is logged (the dashboard's node-read cache's values).
REPORTS_TTL_SECONDS, SLOW_READ_SECONDS = 20.0, 10.0


def page_counts(cfg: Any, rs: Any, reports: list[Any], membership: Any) -> dict[str, Any]:
    """The community page's counts: *rs* is ``ruleset.peek(cfg)``, *reports* the verified reports
    (:class:`ReportsReader`), *membership* this node's standing (:data:`MEMBERSHIP_STATUS`, None when no graph is
    set). Keys: ``configured``, ``sharing_enabled``, ``paused``, ``community_threats``, ``corroborated_2plus``,
    ``new_today`` (from THIS node's ingest observations, KI-012, never reporter-supplied times), ``last_refresh``,
    ``contributing_agents`` (distinct verified signers, R0d; None with no graph), ``join_state`` / ``join_text`` and
    ``admission`` / ``admission_text`` (None with no graph)."""
    from .. import community   # the package's entry, read at the call
    community_rules = getattr(rs, "community", {}) or {}
    now = time.time()
    graph = str(getattr(cfg, "context_graph_id", "") or "")   # the community lives in the verified graph's shared memory
    corroborated = sum(1 for r in community_rules.values() if int(r.get("reporterCount") or 0) >= 2)
    fresh_today = sum(
        1 for r in community_rules.values()
        if float(r.get("lastSeen") or 0) >= now - 86400
        and float(r.get("firstSeen") or 0) >= now - 86400
    )
    return {
        "configured": bool(graph),
        "sharing_enabled": community.consent.sharing_on(cfg),
        "paused": bool(getattr(rs, "community_paused", False)),
        "community_threats": len(community_rules),
        "corroborated_2plus": corroborated,
        "new_today": fresh_today,
        "last_refresh": rs.synced_at or None,
        "contributing_agents": community.contributing_agent_count(reports) if graph else None,
        "join_state": membership.join.value if membership else None,
        "join_text": community.JOIN_STATE_TEXT[membership.join] if membership else None,
        "admission": membership.admission.value if membership else None,
        "admission_text": community.ADMISSION_TEXT[membership.admission] if membership else None,
    }


class MembershipStatusCache:
    """This node's standing with the community graph (connected? admitted?), read at most once
    per :attr:`TTL_SECONDS` and shared by the Community card and the health banner — the node's
    listing is its most expensive call, and both poll every few seconds. One lock."""

    TTL_SECONDS = 30.0

    def __init__(self, clock: Callable[[], float] = time.monotonic,
                 client_for: Optional[Callable[[Any], Any]] = None) -> None:
        self._clock, self._client_for = clock, client_for
        self._lock = threading.Lock()
        self._graph = ""
        self._at = -1e9
        self._status: Any = None

    def read(self, cfg: Any) -> Any:
        """A ``community.MembershipStatus`` for ``cfg.context_graph_id`` (cached)."""
        from .. import community   # the package's entry, read at the call

        graph = str(getattr(cfg, "context_graph_id", "") or "")
        with self._lock:
            if graph == self._graph and self._clock() - self._at < self.TTL_SECONDS:
                return self._status
        status = community.read_membership_status((self._client_for or DkgClient.for_config)(cfg), graph)
        with self._lock:
            self._graph, self._at, self._status = graph, self._clock(), status
        return status

    def clear(self) -> None:
        """Forget the reading (tests, and a changed graph setting read at once)."""
        with self._lock:
            self._graph, self._at, self._status = "", -1e9, None


#: The process's membership reading (the dashboard's and v1's) (see :class:`MembershipStatusCache`).
MEMBERSHIP_STATUS = MembershipStatusCache()



class ReportsReader:
    """THE community read behind every community statistic (R0d): the whole verified ``CommunityRead`` (reports
    counted by signer; disputes, curator view, budget — R2), or None before the first lands; stale-while-revalidate,
    so it never blocks a request. One per app (:func:`use_reports_reader`).

    Usage::

        reader = ReportsReader(client_for=wiring.graph_client, reachable=wiring.node_reachable,   # or client_for None
                               ready=graph_ready, witness=EmptyReadWitness(node_starting, wait_seconds=wait))   # BB-124, BB-126
        read = reader.read(cfg)            # a CommunityRead, or None
        reports = reader.reports(cfg)      # its verified reports ([] before the first read)
    """

    def __init__(self, *, client_for: Optional[Callable[[Any], Any]] = None, reachable: Callable[[Any], bool],
                 ready: Optional[Callable[[Any], bool]] = None, witness: Any = None) -> None:
        """*client_for* builds the client for a config's node; None: the kernel's ``DkgClient.for_config``, looked up at
        each read. *reachable* is a cached liveness probe that never blocks. *ready* says the node has listed the graph
        ready for its store's heavy reads (``kernel.node_probe.GraphReadiness``, BB-124; *reachable* when None), and
        *witness* whether a read with no reports is believed (``kernel.node_probe.EmptyReadWitness``, BB-126; None:
        always). The caller builds both: the witness asks whether the node is starting, which this package may not."""
        self._client_for, self._reachable = client_for, reachable
        self._ready, self._witness = ready or reachable, witness
        self._reads = NodeReadCache(default_ttl=REPORTS_TTL_SECONDS, slow_seconds=SLOW_READ_SECONDS, log_gate=RepeatGate())

    def read(self, cfg: Any) -> Any:
        """The community read for *cfg*, or None (no graph, a node not answering, or no read yet)."""
        def _load() -> Any:
            if heavy_job.running() or not getattr(cfg, "context_graph_id", "") or not self._ready(cfg):
                return NOT_ASKED   # keep the cached value: a snapshot job (BB-120) or a graph not listed ready yet (BB-124)
            from .. import community   # the package's entry, read at the call
            try:
                read = community.read_verified_reports(self._client()(cfg), cfg)
                believed = self._witness is None or self._witness.believed(read, cfg)
                return read if read.available and believed else None  # could not tell: keep cached
            except Exception as exc:  # health: allow BLE001 -- fail open: a failed read keeps the cached one, as the dashboard's did
                logger.debug("blackbox: community read failed: %s", exc)
                return None
        return self._reads.get("community:verified", _load, None, ttl=COMMUNITY_READ_TTL_SECONDS)

    def _client(self) -> Callable[[Any], Any]:
        """The client factory this read uses now (looked up at the read, never bound when the reader was made)."""
        return self._client_for or DkgClient.for_config

    def reports(self, cfg: Any) -> list[Any]:
        """The verified reports of :meth:`read` ([] before the first read lands)."""
        read = self.read(cfg)
        return list(read.reports) if read is not None else []


class _Registered:
    reader: Optional[ReportsReader] = None
    lock = threading.Lock()


def use_reports_reader(reader: ReportsReader) -> None:
    """Make *reader* the process's community read (the dashboard does, when it builds its app)."""
    with _Registered.lock:
        _Registered.reader = reader


def reports_reader(make: Optional[Callable[[], ReportsReader]] = None) -> ReportsReader:
    """The process's community read (:func:`use_reports_reader`). When none was registered, *make* builds it once
    and it is kept (v1 hands in ``engine.Wiring.reports_reader``, gated and witnessed as the dashboard's). With no
    *make* either, a reader that never reads (its graph is never ready): this package may not build the gates' inputs,
    and an ungated read is what BB-124 and BB-126 closed."""
    with _Registered.lock:
        if _Registered.reader is None:
            _Registered.reader = make() if make is not None else ReportsReader(reachable=_never, ready=_never)
        return _Registered.reader


def _never(_cfg: Any) -> bool:
    return False


__all__ = ["MEMBERSHIP_STATUS", "REPORTS_TTL_SECONDS", "SLOW_READ_SECONDS", "MembershipStatusCache", "ReportsReader",
           "page_counts", "reports_reader", "use_reports_reader"]
