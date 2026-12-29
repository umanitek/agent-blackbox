"""Ruleset — the locally compiled threat ruleset detection matches against.

SYNC compiles what the local DKG node holds (the verified graph, plus the
community tier merged in flag-only) into O(1) lookup dicts, caches it on disk,
and serves it to the hot path. Callers use this surface only:

* :class:`Ruleset` — the compiled lookups (``.dependency``, ``.ioc``, …).
* :func:`get` — the current ruleset (cached; refreshes in the background).
* :func:`peek` — the cached ruleset without ever fetching.
* :func:`refresh` — fetch + compile now (``blackbox sync``, the dashboard loop).
* :func:`verified_progress` — how much of the verified graph the last refresh
  compiled (assets compiled of assets confirmed), for status and health;
  :func:`verified_older_full_read` — whether that count is an older full read's
  while the live lookups answer (then shown with its date, never as progress).
* :func:`verified_download_totals` — assets + triples the node has downloaded
  and confirmed (one aggregate query), for the dashboard's sync meter.
* :class:`GrowthWatch` + :func:`request_refresh_now` — refresh within ~30 s of new
  verified assets reaching the node instead of at the next hourly sync.
* :func:`fetch_local_records` — this node's private audit records (the Local tier).
* :func:`build_from_rows`, :func:`fetch_tier` —
  compile / paging entry points used by the dashboard and tests.
* ``RulesetRefresh*`` — refresh outcomes callers branch on.
* :func:`rule_detail` / :func:`rule_for` — what the graph says about one rule by its
  identifier (the compiled rule, then the node's point lookup of its subject).
* :mod:`.live` — the live verified lookups (DKG-lookup): ``rs.live_lookup()``
  asks the node's local store at check time instead of a compiled dict.

Internals: :mod:`.graph_queries` (SPARQL) → :mod:`.fetching` (paging) →
:mod:`.row_adapters` + :mod:`.compiler` (rows → rules) → :mod:`.disk_cache` /
:mod:`.locks` → :mod:`.refresh_cycle` (the cycle + in-memory generation).

Usage::

    from .. import ruleset
    rs = ruleset.get(cfg)
"""

from __future__ import annotations

from .community_tier import EMPTY_READ_WITNESS_SECONDS as COMMUNITY_EMPTY_READ_WITNESS_SECONDS
from .compiler import Ruleset, build_from_rows
from .disk_cache import MAP_UNREAD, UnreadMap, map_readable   # False inside an agent's sandbox: the map is closed to agents
from .errors import RulesetRefreshIncomplete, RulesetRefreshLockUnavailable, RulesetRefreshUnavailable
from .fetching import fetch_local_records, fetch_tier
import time
from typing import Optional

from ..kernel.dkg_client import DkgClient

from . import live
from . import browse_page   # the graph browse page (the dashboard's /api/graph and v1's threats.browse)
from .partitions import DownloadTotals, GrowthWatch, verified_download_totals
from .partitions import progress as verified_progress
from .partitions import older_full_read as verified_older_full_read
from .pulse_beat import pulse, request_refresh_now, store_not_answering
from .reader_queries import SAMPLE_GRAPH, ReaderQuery, reader_queries
from .refresh_cycle import get, peek, refresh

from .direct.community import refresh as refresh_direct_community
from .direct import DetectionRead, read_for_action, validate_config
from .direct.client import GraphReadUnavailable, LocalGraphClient
from .direct.view import ready_sample, page as graph_page, lookup as graph_lookup

from .direct.semantic import semantic_candidates, INDEX_SPEC as semantic_index_spec
from .direct.client import local_url as local_graph_url
from .value_lookup import UnreadableValue, ValueLookup, lookup_value
from .one_rule import rule_detail, rule_for

__all__ = [
    "COMMUNITY_EMPTY_READ_WITNESS_SECONDS",
    "MAP_UNREAD",
    "SAMPLE_GRAPH",
    "DetectionRead",
    "DownloadTotals",
    "GraphReadUnavailable",
    "GrowthWatch",
    "LocalGraphClient",
    "ReaderQuery",
    "Ruleset",
    "RulesetRefreshIncomplete",
    "RulesetRefreshLockUnavailable",
    "RulesetRefreshUnavailable",
    "UnreadMap",
    "UnreadableValue",
    "ValueLookup",
    "browse_page",
    "build_from_rows",
    "fetch_local_records",
    "fetch_tier",
    "get",
    "graph_lookup",
    "graph_page",
    "live",
    "local_graph_url",
    "lookup_value",
    "map_readable",
    "network_indicators",
    "peek",
    "pulse",
    "read_for_action",
    "reader_queries",
    "ready_sample",
    "refresh",
    "refresh_direct_community",
    "refresh_if_due",
    "request_refresh_now",
    "rule_detail",
    "rule_for",
    "semantic_candidates",
    "semantic_index_spec",
    "store_not_answering",
    "validate_config",
    "verified_download_totals",
    "verified_older_full_read",
    "verified_progress",
]


def network_indicators(config=None, wait: bool = True) -> Optional[live.NetworkIndicators]:
    """Every verified malicious domain and IP (Network Shield's lists), read with the live
    lookup's own scope from the current generation; None until any could be read. *wait* False
    never blocks (a page); True waits for a running build, minutes while the graph
    arrives: only on a background thread, never inside a request (BB-373).
    See :mod:`.live.network_lists`."""
    return live.network_indicators(peek(config).verified_scope, wait=wait)


def refresh_if_due(config) -> None:
    """The ordinary rules refresh, when the cached rules are due (BB-PENDING-6688ab). The dashboard
    waits for the rules' next refresh (``Ruleset.refresh_due``), so a sync that refreshes nothing
    leaves it in the past and is run again at once (every 6 s on 1.9.2b). A refresh that can not run
    now is said as could-not-tell and left for the next sync; it never ends the sync.

    It waits for a refresh another process is running and adopts that one's generation: without
    the lock, ``refresh`` hands back the old cache with its old timestamp, and the dashboard would
    run the sync again 5 s later."""
    cached = peek(config)
    interval = max(1.0, float(getattr(config, "sync_interval", 0) or 1))
    if callable(getattr(cached, "refresh_due", None)) and cached.refresh_due(interval) > time.time():
        return
    try:
        refresh(config, DkgClient.for_config(config), wait_for_lock=True)
    except Exception as exc:   # health: allow BLE001 -- fail-open: said as could-not-tell, the sync goes on
        print(f"Could not tell whether the local rules are current: they were not refreshed ({type(exc).__name__}: {exc}).")


def graph_reachable(config=None) -> Optional[bool]:
    """Whether the local store holding the verified graph answers now (None: none configured).
    Cheap and cached — see :func:`.live.network_lists.graph_reachable`."""
    return live.graph_reachable(peek(config).verified_scope)

