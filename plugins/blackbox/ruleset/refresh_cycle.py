"""Refreshing the compiled ruleset: fetch -> compile -> merge community tier -> cache.

Owns the in-memory generation (``_memory``, a :class:`RulesetCache`), the
refresh cycle (:func:`refresh`, background refresh,
tier restore on partial failure) and the read accessors :func:`get` and
:func:`peek`. The community tier is merged by :mod:`.community_tier` after the
verified build — the ruleset depends on community, never the reverse.

Usage: ``ruleset.get(cfg)`` (cached, refreshes in the background when stale) ·
``ruleset.refresh(cfg, force=True)`` · ``ruleset.peek(cfg)`` (never fetches).
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Optional
from ..kernel import constants
from ..kernel.config import BlackboxConfig, load_blackbox_config, reads_graph_directly
from ..kernel.dkg_client import DkgClient
from ..kernel.store import front_expected
from . import compiler
from . import disk_cache
from . import errors
from . import fetching
from . import partitions
from . import community_tier
from . import curator_tier
from .. import community
from . import locks
from .memory_cache import RulesetCache
from . import pulse_beat
from .direct.view import GraphView

from . import live

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Refresh
# ---------------------------------------------------------------------------

def _cache_file_stamp() -> Optional[int]:
    try:
        return disk_cache._cache_path().stat().st_mtime_ns
    except OSError:
        return None


def _new_memory() -> RulesetCache:
    # Late-bound lambdas: tests (and nothing else) patch these module names.
    return RulesetCache(stamp=lambda: _cache_file_stamp(), load=lambda: disk_cache._read_cache())


_memory = _new_memory()
_refreshing = False
_refreshing_lock = threading.Lock()  # guards the spawn-one-background-refresh flag


def _matches_context_graph(rs: Optional[compiler.Ruleset], context_graph_id: str) -> bool:
    """Return whether a cache generation belongs to the requested graph.

    Cache files written before graph identity was persisted are accepted only
    for the built-in release graph. They cannot safely be attributed to an
    explicitly configured custom graph.
    """
    if rs is None:
        return False
    cached_graph = str(rs.context_graph_id or "")
    if cached_graph:
        return cached_graph == context_graph_id
    return context_graph_id == constants.DEFAULT_CONTEXT_GRAPH_ID


def _latest_cached_ruleset(context_graph_id: str = "") -> Optional[compiler.Ruleset]:
    """Return the matching memory/disk generation, reloading replacements."""
    cached = _memory.current()
    if context_graph_id and not _matches_context_graph(cached, context_graph_id):
        return None
    return cached


def _current_or_empty(config: BlackboxConfig) -> compiler.Ruleset:
    """The generation for *config*'s graph — memory, else the disk copy written for this graph,
    else an empty ruleset — stored as the current one (what :func:`get` and :func:`peek` serve)."""
    cached = _latest_cached_ruleset(config.context_graph_id)
    if cached is None:
        stamp = _cache_file_stamp()   # BEFORE the read: a file replaced meanwhile is reloaded next time
        disk = disk_cache._read_cache()
        cached = (disk if _matches_context_graph(disk, config.context_graph_id)
                  else compiler.Ruleset(context_graph_id=config.context_graph_id))
        _memory.store(cached, stamp=stamp)
    return cached


_EMPTY_RULESET_RETRY_S = 30.0
#: While the verified graph is only partly compiled, refresh again this soon so
#: the rules reach the whole graph in minutes, not hours (KI-288); long enough
#: for the store's post-deadline recovery window to clear.
_CATCHING_UP_RETRY_S = 120.0
_NONEMPTY_REFRESH_MIN_S = 15 * 60.0


def refresh(
    config: Optional[BlackboxConfig] = None,
    client: Optional[DkgClient] = None,
    *,
    wait_for_lock: bool = True,
    force_query: bool = False,
) -> compiler.Ruleset:
    """Query the node, rebuild the ruleset, and persist it. Fail-open.

    Reads only the verified public graph (VM), fully paginated (no cap). If its
    query fails, the last-good public rules are preserved. On total
    failure, returns the last-good cache or an empty ruleset. ``force_query``
    raises :class:`RulesetRefreshUnavailable` unless it can acquire the
    serialization lock and read a non-empty VM snapshot, allowing
    completion-barrier callers to fail closed. ``force_query`` is reserved for
    callers that have crossed a DKG completion barrier and must not adopt a
    generation started before that barrier.
    """
    config = config or load_blackbox_config()
    if reads_graph_directly(config):
        result = GraphView(config)
        result.counts()  # live capability/readiness check; no rule extraction
        return result
    context_graph_id = config.context_graph_id
    initial_stamp = _cache_file_stamp()
    with locks._ruleset_refresh_lock(blocking=wait_for_lock) as acquired:
        if not acquired:
            if force_query:
                raise errors.RulesetRefreshLockUnavailable(
                    "post-barrier ruleset refresh lock is unavailable"
                )
            return _latest_cached_ruleset(context_graph_id) or compiler.Ruleset(
                context_graph_id=context_graph_id
            )
        # If another process completed while this caller waited, its atomic
        # replacement is the requested fresh generation. Reuse it instead of
        # immediately issuing the same large query sequence again.
        if not force_query and _cache_file_stamp() != initial_stamp:
            latest = _latest_cached_ruleset(context_graph_id)
            if latest is not None:
                return latest
        return _refresh_unlocked(config, client, require_complete=force_query)


class _StatusOnce:
    """The node client for ONE refresh, asking the node for its status once (Proxy).

    The store lanes, the scope's store address, the manifest environment, the migration
    environment and the promoted copies each asked ``client.status(timeout=5.0)`` — up to five
    calls of up to 5 s against a busy node, whose answers could disagree within one generation.
    The first answer (or failure, re-raised) is what every reader of this refresh gets; every
    other attribute is the wrapped client's."""

    def __init__(self, client: Any) -> None:
        self._client = client
        self._answer: Optional[tuple[bool, Any]] = None   # (answered, the status or the error)

    def status(self, timeout: Optional[float] = None) -> Any:
        if self._answer is None:
            try:
                self._answer = (True, self._client.status(timeout=timeout) if timeout is not None else self._client.status())
            except Exception as exc:   # health: allow BLE001 -- remembered and re-raised to every caller, as the node answered
                self._answer = (False, exc)
        answered, value = self._answer
        if not answered:
            raise value
        return value

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)


def _refresh_unlocked(
    config: Optional[BlackboxConfig] = None,
    client: Optional[DkgClient] = None,
    *,
    require_complete: bool = False,
) -> compiler.Ruleset:
    """Refresh while the caller holds :func:`_ruleset_refresh_lock`."""
    config = config or load_blackbox_config()
    if reads_graph_directly(config):
        return refresh(config)  # internal/background callers also cannot export
    context_graph_id = config.context_graph_id
    client = _StatusOnce(client or DkgClient.for_config(config))   # one node status per refresh
    listing = _partition_listing(client, context_graph_id)   # ONE _meta read, shared with the scope
    # The verified (public) tier is the only one read; None = the read failed.
    public_rows = fetching.fetch_tier(client, context_graph_id, constants.VIEW_VERIFIABLE_MEMORY, listing=listing)

    # An entirely empty store gets an early cache-expiry below. Subscription,
    # admission, and catch-up are DKG daemon responsibilities; a cache read must
    # never restart network recovery.
    empty_success = public_rows == []
    errors.require_complete(require_complete, ["public"] if public_rows is None else [], empty_success)

    if empty_success:
        # Snapshot replacement is atomic from the user's perspective. A
        # transient empty query (or a concurrent refresh racing catch-up)
        # must never erase an already verified, enforceable ruleset.
        disk_prior = disk_cache._read_cache()
        candidates = [
            item
            for item in (_memory.memory_only(), disk_prior)
            if _matches_context_graph(item, context_graph_id)
        ]
        prior = max(candidates, key=lambda item: item.source_count("public"), default=None)
        if prior is not None and prior.source_count("public") > 0:
            return _reuse_generation(prior, context_graph_id, client, config, listing)

    if public_rows is None:
        # The read failed — keep the last-good ruleset instead of emptying (none: an empty one).
        existing = _latest_cached_ruleset(context_graph_id)
        if existing is not None:
            return _reuse_generation(existing, context_graph_id, client, config, listing)

    view = curator_tier.read_view(client, config)   # read once: the correction pin and the curator tier use it
    rs = _compile(public_rows or [], client, config, view)
    _apply_overlays(rs, client, config, listing=listing, view=view)
    _schedule_next_refresh(rs, config, empty_success)
    disk_cache._write_cache(rs)
    _memory.store(rs)
    return rs


def _compile(public_rows: list[dict[str, Any]], client: DkgClient, config: BlackboxConfig, view: Any) -> compiler.Ruleset:
    """The verified build of *public_rows*, its corrections judged by the pin in force
    (trust-and-threat-lab R3): the trusted manifest's legacy pin from *view* (the last
    generation's when the view could not tell), the assets from the last scope."""
    prior = _latest_cached_ruleset(config.context_graph_id)
    tagged = [(row, "public") for row in public_rows]
    pin = live.correction_pin(client, config.context_graph_id, tagged, legacy_assets_hash=curator_tier.legacy_pin(view, prior),
                              previous=prior.verified_scope if prior is not None else None)
    rs = compiler.build_from_rows(tagged, pin=pin)
    rs.context_graph_id = config.context_graph_id
    return rs


def _partition_listing(client: DkgClient, context_graph_id: str) -> Optional[fetching.PartitionListing]:
    """The verified graph's ``_meta`` listing, read once per refresh for both the
    compile and the live scope. None when it could not be read: each consumer
    then falls back on its own (fail-open, never a lost generation)."""
    try:
        return fetching.confirmed_partitions(client, context_graph_id)
    except Exception as exc:  # pragma: no cover - fail open (an outer boundary)
        logger.debug("blackbox: partition listing unavailable: %s", exc)
        return None


def _reuse_generation(rs: compiler.Ruleset, context_graph_id: str, client: Optional[DkgClient],
                      config: BlackboxConfig, listing: Optional[fetching.PartitionListing] = None) -> compiler.Ruleset:
    """Keep *rs* (last-good verified tier) as the new generation: a copy of it,
    re-stamped, with its community tier refreshed (it must refresh on every path —
    R0 tri-state), written to disk and memory. *rs* itself may be the generation
    hooks are reading, so it is not edited."""
    rs = rs.derive()
    rs.context_graph_id = context_graph_id
    rs.synced_at = time.time()
    _apply_overlays(rs, client, config, reused=True, listing=listing)
    _schedule_next_refresh(rs, config, False)   # a deferred read while catching up retries soon
    disk_cache._write_cache(rs)
    _memory.store(rs)
    return rs


def _previous_scope(config: BlackboxConfig) -> Optional[live.VerifiedScope]:
    """The last cached generation's verified scope (fills what this refresh could not read)."""
    prior = _latest_cached_ruleset(config.context_graph_id)
    return prior.verified_scope if prior is not None else None


def _apply_overlays(rs: compiler.Ruleset, client: Optional[DkgClient], config: BlackboxConfig, *,
                    reused: bool = False, listing: Optional[fetching.PartitionListing] = None,
                    view: Any = None) -> None:
    """The tiers layered on top of the verified build, on EVERY refresh path.

    First the curator tier (Refine R2): verified rules the curator revoked are
    withdrawn — always, with or without a community graph, because a
    revocation reduces enforcement. Then the community tier (B5), applied
    after the verified build so public
    rules already occupy their keys (public-beats-community precedence is
    then structural). *reused* = *rs* is a last-good generation being kept
    (its community tier is re-applied in place); otherwise the previous cached
    generation supplies first-seen history and last-good. *view* — the curator
    view the compile already read (None: read here). Entirely fail-open:
    a community problem never degrades the verified ruleset.
    """
    if client is None:
        return
    curator_tier.apply_curator_tier(rs, client, config, rs if reused else _latest_cached_ruleset(config.context_graph_id),
                                    view=view)
    # DKG-lookup B2: the live verified scope is rebuilt on every path, so a last-good
    # generation kept through an empty read still learns the assets confirmed since.
    rs.verified_scope = live.scope_for_generation(
        client, config.context_graph_id, previous=rs.verified_scope or _previous_scope(config),
        suppressed=None if reused else rs.suppressed_subjects, revoked=rs.curator_revoked | rs.suppressed_identifiers, listing=listing,
        fallback=config.verified_lookup_fallback, legacy_assets_hash=rs.curator_legacy_assets_hash)
    live.maintain_fallback_index(rs.verified_scope, client, config.context_graph_id)   # B9: no-op unless opted in
    if not config.context_graph_id:
        return
    # KI-208: record what the graph looks like BEFORE this read, so anything that
    # lands during or after it shows up as a change to the next pulse of any process.
    rs.community_fingerprint = community.community_fingerprint(client, config) or ""
    if reused:
        community_tier.reapply_community_tier(rs, client, config)
    else:
        community_tier.apply_community_tier(rs, client, config, _latest_cached_ruleset(config.context_graph_id))
    community_tier.publish_digests(client, config)
    _retry_shares(client, config)
    community_tier.keep_reports_alive(client, config)
    community_tier.record_shadow_metrics(rs, config)
    community.PULSE.reset()   # a full read just happened; the next pulse starts from it


def _retry_shares(client: DkgClient, config: BlackboxConfig) -> None:
    """R16: every periodic beat also retries refused community shares. Fail-open."""
    try:
        community.retry_due_shares(client, config)
    except Exception as exc:  # pragma: no cover - never degrade the refresh
        logger.debug("blackbox: share retry skipped this beat: %s", exc)


def _background_refresh(config: BlackboxConfig) -> None:
    global _refreshing
    try:
        refresh(config, wait_for_lock=False)
    except Exception as exc:  # pragma: no cover - fail open
        logger.debug("blackbox: background refresh failed: %s", exc)
    finally:
        _refreshing = False


def _schedule_next_refresh(rs: compiler.Ruleset, config: BlackboxConfig, empty_success: bool) -> None:
    """Set ``rs.refresh_due_at`` when the next refresh should come before a full interval.

    A fresh node's subscribe/catch-up is async. Do not cache "0 rules" as
    fresh for the full sync interval; retry soon so the dashboard updates
    shortly after VM lands locally. Likewise, while the last refresh compiled
    only part of the verified graph, come back in :data:`_CATCHING_UP_RETRY_S`
    rather than an hour (KI-288). ``synced_at`` stays the real compile time (KI-304).
    """
    if empty_success:
        retry_after = _EMPTY_RULESET_RETRY_S
    elif (partitions.catching_up(rs.context_graph_id) or getattr(rs.verified_scope, "listing_problem", "")
          or (front_expected() and not getattr(rs.verified_scope, "store_url", "-"))):   # BB-249: compiled while the front was away
        retry_after = _CATCHING_UP_RETRY_S
    else:
        rs.refresh_due_at = 0.0
        return
    interval = max(1.0, float(config.sync_interval or 1))
    rs.refresh_due_at = time.time() + min(retry_after, interval)


def get(config: Optional[BlackboxConfig] = None) -> compiler.Ruleset:
    """Return the cached ruleset, lazily refreshing in the background if stale.

    Never blocks on the network: a stale cache is returned immediately while a
    single background thread refreshes it for the next call.
    """
    global _refreshing
    config = config or load_blackbox_config()
    if reads_graph_directly(config):
        return GraphView(config)
    cached = _current_or_empty(config)
    refresh_after = max(1.0, float(config.sync_interval or 1))
    if cached.source_count("public") > 0:
        refresh_after = max(refresh_after, _NONEMPTY_REFRESH_MIN_S)
    due = cached.refresh_due(refresh_after)
    # Atomic check-and-set under the lock so two callers can't both spawn.
    should_spawn = False
    with _refreshing_lock:
        if time.time() > due and not _refreshing:
            _refreshing = True
            should_spawn = True
    if should_spawn:
        try:
            threading.Thread(
                target=_background_refresh, args=(config,), name="blackbox-ruleset", daemon=True
            ).start()
        except Exception:  # pragma: no cover
            with _refreshing_lock:
                _refreshing = False
    else:
        pulse_beat.pulse(config)   # R16: the cheap beat between refreshes (never blocks)
    return cached


def peek(config: Optional[BlackboxConfig] = None) -> compiler.Ruleset:
    """Return the last cached ruleset without starting a node refresh.

    Request handlers read without starting extra background transfers.
    """
    config = config or load_blackbox_config()
    if reads_graph_directly(config):
        return GraphView(config)
    cached = _current_or_empty(config)
    return cached
