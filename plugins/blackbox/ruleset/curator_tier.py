"""The curator overlay on the verified ruleset — revocations (Refine R2) and promoted reports.

A curator revocation withdraws a verified rule. It REDUCES enforcement, so it
always applies, on every refresh path and whether or not a community graph is
configured (asymmetric safety, LES-016). Only revocations this node can
verify count: signed by the trusted key manifest's curator keys, in the
verified graph (:func:`..community.read_curator_view`). Fail-open: a curator
read problem never degrades the verified ruleset; it simply removes nothing.

A re-promotion (a higher-sequence promotion after a revocation) takes effect
at the next full compile of the verified graph. Delaying an un-revoke is the
safe direction, because it raises enforcement.

Promoted reports (the one-graph flow) join the verified tier here, AFTER the
revocations are dropped: a community report the verified authority promoted
is served as a verified rule only when a quorum-signed promotion statement
points at it and Verified Memory holds exactly that report — its digest,
signed by its reporter key (:mod:`.live.promoted`). A revoked identifier or a
suppressed report is never served.

The pulse fast path (trust-and-threat-lab R4, D26): when the community graph
changes — the verified authority posts a revocation's advisory twin there —
the 20 s pulse calls :func:`withdraw_revoked`, which only ever ADDS
revocations. Everything that can raise enforcement (a kill list, an
un-revoke, the manifest state) waits for the full refresh.

Usage::

    curator_tier.apply_curator_tier(rs, client, config, prior)   # the refresh cycle
    curator_tier.withdraw_revoked(rs, client, config)     # the pulse beat
"""

from __future__ import annotations

import logging
import time
from dataclasses import replace
from typing import Any, Optional

from .. import community, killlist
from ..kernel import constants, signing, sparql_text
from ..kernel.config import BlackboxConfig
from ..kernel.dkg_client import DkgClient
from . import compiler
from .live import promoted

logger = logging.getLogger(__name__)


def read_view(client: DkgClient, config: BlackboxConfig) -> Any:
    """The curator view for one refresh; an UNAVAILABLE view (could not tell) when the
    read raises. Fail-open: it never raises."""
    try:
        return community.read_curator_view(client, config)
    except Exception:  # health: allow BLE001 -- fail open: an outer boundary; the view is then "could not tell"
        logger.warning("blackbox: curator view not read this refresh", exc_info=True)
        return community.CuratorView(unavailable=True)


def could_not_tell(view: Any) -> bool:
    """Whether *view* leaves what the curators said unknown: unread, cut short or frozen by a conflict."""
    return bool(view.unavailable or view.lookup_incomplete or view.manifest_conflict)


def legacy_pin(view: Any, prior: Optional[compiler.Ruleset]) -> Optional[str]:
    """The trusted manifest's legacy pin as this refresh knows it: *view*'s ("" = no trusted
    manifest); when the view could not tell, *prior*'s — the last verdict stands (LES-011);
    None when neither can tell."""
    if not view.unavailable:
        return view.manifest.legacy_assets_hash if view.manifest is not None else ""
    return prior.curator_legacy_assets_hash if prior is not None else None


def apply_curator_tier(rs: compiler.Ruleset, client: DkgClient, config: BlackboxConfig,
                       prior: Optional[compiler.Ruleset] = None, view: Any = None) -> int:
    """Drop the verified rules the curator revoked (returns how many), then
    serve the promoted reports — *prior*'s when they cannot be read now.
    *view* — the curator view this refresh already read (None: read it now).

    WHY *prior*'s revocations stay while the view could not tell (review
    2026-11-26): an unreadable view says nothing about revocations; taking it as
    "none" made every revoked verified rule block again. A complete read still
    decides, so an un-revoke waits for one — the safe direction."""
    view = view if view is not None else read_view(client, config)
    rs.curator_read_unavailable = could_not_tell(view)
    _apply_kill_list(rs, client, config, view)
    rs.curator_manifest_state = ({"stale": "STALE since ", "pending": "PENDING until "}.get(view.manifest_state, "")
                                 + view.manifest_state_day) if view.manifest_state else ""
    revoked = frozenset(view.revoked)
    if rs.curator_read_unavailable and prior is not None:
        revoked |= prior.curator_revoked
    rs.curator_revoked = revoked
    rs.curator_legacy_assets_hash = legacy_pin(view, prior)
    removed = rs.drop_identifiers(revoked)
    if removed:
        logger.info("blackbox: %d verified rule(s) withdrawn by curator revocation", removed)
    try:
        served = promoted.apply_promoted_reports(rs, client, config, view, prior)
    except Exception as exc:  # health: allow BLE001 -- fail open: a promoted-report problem never costs the refresh
        logger.warning("blackbox: promoted reports not applied this refresh: %s", exc)
    else:
        logger.debug("blackbox: %d promoted report(s) served as verified rules", served)
    return removed


def withdraw_revoked(rs: compiler.Ruleset, client: DkgClient, config: BlackboxConfig) -> int:
    """Reductions only (D26): withdraw the verified rules newly revoked since
    *rs* was built — dropped from the compiled tables and added to the live
    scope's revoked set. A revocation the view no longer lists stays revoked
    until the full refresh (an un-revoke raises enforcement). Returns how
    many compiled rules were removed; fail-open (removes nothing)."""
    try:
        view = community.read_curator_view(client, config)
    except Exception as exc:  # pragma: no cover - fail open (an outer boundary)
        logger.warning("blackbox: curator revocations not applied on this pulse: %s", exc)
        return 0
    newly = frozenset(view.revoked) - rs.curator_revoked
    if not newly:
        return 0
    rs.curator_revoked = rs.curator_revoked | newly
    if rs.verified_scope is not None:
        rs.verified_scope = replace(rs.verified_scope,
                                    revoked_identifiers=rs.verified_scope.revoked_identifiers | newly)
    removed = rs.drop_identifiers(newly)
    logger.info("blackbox: %d revocation(s) applied on pulse (%d compiled rule(s) withdrawn)", len(newly), removed)
    return removed


def _popular(entry: killlist.KillEntry) -> bool:
    """A kill on an allowlisted / popular artifact (R9 tables, keyed registry:name) needs the root + a 24 h hold."""
    return community.allowlist.load().is_warninglisted_package(entry.registry, entry.identifier)


def _apply_kill_list(rs: compiler.Ruleset, client: DkgClient, config: BlackboxConfig, view: Any) -> None:
    """R14: the newest kill list that passes its signatures and the blast-radius
    gates becomes the ruleset's; on any failure the LAST-GOOD list stays. Fail-open."""
    store = killlist.LastGoodStore()
    previous = store.current()
    rs.kill_list_refused = ""
    if view.manifest is None:   # nothing can verify a list without a trusted manifest: no read, last-good stays
        rs.kill_list = previous.as_cache() if previous is not None else {}
        return
    try:
        # Roots are looked up for THIS node's network, never the manifest's own claim (review of
        # a018bfda8f): a manifest for another network is not this node's, and its list is not applied.
        node = signing.NodeNetwork.from_status(client.status())
        if view.manifest.environment != node.environment:
            rs.kill_list_refused = "the trusted key manifest is for another network than this node's"
            logger.warning("blackbox: kill list not read — the key manifest names network %r, this node %r",
                           view.manifest.environment, node.environment)
            rs.kill_list = previous.as_cache() if previous is not None else {}
            return
        rows = sparql_text.page_rows(client, config.context_graph_id, constants.VIEW_VERIFIABLE_MEMORY,
                                   killlist.kill_list_sparql) or []
        parsed = [p for p in (killlist.parse_kill_list(row, view.manifest, graph=config.context_graph_id) for row in rows)
                  if p is not None]
        newest = max(parsed, key=lambda p: p[1].version, default=None)
        if newest is not None:
            envelope, kill_list = newest
            signers = view.manifest.curator_signers(envelope, statement_type=killlist.KILL_LIST_STATEMENT)
            roots = signing.verified_signers(envelope, statement_type=killlist.KILL_LIST_STATEMENT,
                                             environment=node.environment, graph=config.context_graph_id)
            roots &= signing.trusted_roots(node.environment, development=node.development)
            decision = killlist.admit(kill_list, signers=signers, root_signers=roots, previous=previous,
                                      now=time.time(), is_popular=_popular)
            if decision.refused:
                rs.kill_list_refused = decision.refused
                logger.warning("blackbox: kill list v%d refused — last-good kept: %s", kill_list.version, decision.refused)
            else:
                store.remember(decision, kill_list.day)
                previous = store.current()
                for entry, why in decision.dropped:
                    logger.warning("blackbox: kill-list entry %s not applied: %s", entry.key, why)
    except Exception as exc:  # pragma: no cover - never degrade the refresh; last-good stays
        logger.warning("blackbox: kill list not refreshed this cycle (last-good kept): %s", exc)
    rs.kill_list = previous.as_cache() if previous is not None else {}
