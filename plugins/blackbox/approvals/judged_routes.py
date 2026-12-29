"""The routes a change is judged as: the ONE definition of each (the dashboard's own route for the change).

``decide`` and ``gated`` know a change by its route, and a route with no judge applies at once, so a misspelt route
would turn a held change into an applied one. Every caller therefore imports these names: the judges' table
(:mod:`.weakening`), the dashboard's routes and the engine's v1 route table (``Route.judged_as``, which the engine
reads), never a spelling of its own.

Usage::

    from plugins.blackbox import approvals
    approvals.gated(approvals.SETTINGS_ROUTE)                          # True: a settings change is judged
    route = approvals.shield_route("network-shield", "unfreeze")       # /api/shields/network-shield/api/unfreeze
    approvals.shield_write(route)                                      # ("network-shield", "unfreeze")
"""

from __future__ import annotations

import re
from typing import Optional

SETTINGS_ROUTE = "/api/settings"
AGENTS_ROUTE = "/api/agents/protection"
HOOKS_ROUTE = "/api/agent-hooks/protection"
STOP_ROUTE = "/api/protection/stop"
ACCEPT_LISTING_ROUTE = "/api/verified/accept-listing"
#: The change a developer's own agent's re-trust is judged as (``engine.custom_agents.forget``; v1 ``agents.forget``).
CUSTOM_FORGET_ROUTE = "/api/agents/custom-forget"
#: A shield's write, as :func:`shield_route` spells it.
SHIELD_API = re.compile(r"/api/shields/([a-z0-9-]{1,48})/api/([a-z][a-z0-9-]{0,47})")


def shield_route(shield: str, write: str) -> str:
    """The route shield *shield*'s write *write* is judged as (the form :data:`SHIELD_API` reads back)."""
    return f"/api/shields/{shield}/api/{write}"


def shield_write(route: str) -> Optional[tuple[str, str]]:
    """The (shield, write) a :func:`shield_route` names; None for any other route."""
    match = SHIELD_API.fullmatch(route)
    return (match.group(1), match.group(2)) if match else None


__all__ = ["ACCEPT_LISTING_ROUTE", "AGENTS_ROUTE", "CUSTOM_FORGET_ROUTE", "HOOKS_ROUTE", "SETTINGS_ROUTE", "SHIELD_API",
           "STOP_ROUTE", "shield_route", "shield_write"]
