"""The operator's health items as the dashboard serves them (Refine R10): the SAME ``kernel.health`` items
``blackbox status`` prints, built from the same inputs, INFO never red.

Usage (``community_routes`` mounts ``GET /api/health`` on it, and hands :func:`reading` to the engine's wiring)::

    payload = operator_health.health_payload(community_read, node_reachable, settings)   # {"items": [...], ...}
    items, inputs = operator_health.reading(community_read, node_reachable, settings)   # typed: what both serve

Split out of ``community_routes`` by the size alarm: the health view is its own concern (the community endpoints
only serve it). It reads the community card's membership reading (``community.MEMBERSHIP_STATUS``) at call
time, so both share one reading per TTL.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any, Callable, Optional

if TYPE_CHECKING:   # the route module imports this one: its type names only, never at run time
    from ..kernel.health import HealthInputs, HealthItem
    from .community_routes import CommunityReadSource, Settings


def admission_value(cfg: Any) -> str:
    """The admission state for the health banner, "" when no graph is configured."""
    from ..community import MEMBERSHIP_STATUS
    if not getattr(cfg, "context_graph_id", ""):
        return ""
    status = MEMBERSHIP_STATUS.read(cfg)
    return status.admission.value if status is not None else ""


def reading(community_read: CommunityReadSource, node_reachable: Callable[[Any], bool],
            settings: Optional[Settings] = None) -> tuple[list[HealthItem], HealthInputs]:
    """R10: the operator's health items from the same inputs `blackbox status` uses, and those inputs (the ruleset's
    age among them): what ``GET /api/health`` and the engine's v1 overview both serve."""
    from .. import agent_hooks, audit, community, engine, ruleset, sync
    from ..kernel import health
    from . import sync_meter

    cfg = engine.Wiring.settings_now(settings)
    ruleset.pulse(cfg)   # R16: the dashboard is a long-lived process — its health poll keeps the pulse going
    rs = ruleset.peek(cfg)
    read = community_read(cfg) if getattr(cfg, "context_graph_id", "") else None
    retries = community.share_retry_stats()
    reachable, lookups = node_reachable(cfg), ruleset.live.HEALTH.read()
    inputs = health.gather(cfg, rs, reachable, read, audit.blocked_counts_by_identifier(), time.time(),
                           node_starting=not reachable and sync.node_starting(cfg),
                           store_damage="" if reachable else sync.store_damage(cfg), store_open=sync.store_open(cfg),
                           hermes_unguarded=agent_hooks.tracking.hermes_unguarded(), hermes_may_be_unguarded=agent_hooks.tracking.hermes_may_be_unguarded(),
                           pending_shares=retries.pending, shares_given_up=retries.given_up,
                           sharing_consent_problem=community.consent.why_not(),
                           verified_lookup_problem=lookups.problem(), verified_lookup_store_answers=lookups.store_answers,
                           first_sync=sync_meter.first_sync_state(),
                           admission=admission_value(cfg), sharing_since=community.consent.in_force_since(), graph_sync_problem=sync.unfinished_reason(cfg),
                           first_download=ruleset.live.first_load.still_loading(getattr(cfg, "context_graph_id", "")))
    return health.operator_health(inputs), inputs


def health_payload(community_read: CommunityReadSource, node_reachable: Callable[[Any], bool],
                   settings: Optional[Settings] = None) -> dict[str, Any]:
    """``GET /api/health``'s answer: each item with its class and whether it may be red, and the ruleset's age."""
    from ..kernel import health
    items, inputs = reading(community_read, node_reachable, settings)
    return {"items": [{**item.as_dict(), "red": health.red(item)} for item in items],
            "ruleset_age": health.ruleset_age_text(inputs.ruleset_age_s), "community_paused": inputs.community_paused}


__all__ = ["admission_value", "health_payload", "reading"]
