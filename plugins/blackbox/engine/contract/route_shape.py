"""The shape of one v1 route: the scopes that may call it, a query :class:`Param`, a :class:`Route` row, and the parts
several rows share (the root helper's rows, the page parameters). Moved out of :mod:`.routes` by the size alarm;
``routes`` builds the table from these and re-exports the public names, so callers import them from there as before.
The ``_``-named parts are this package's own, for ``routes`` only.

Usage::

    from .route_shape import OWNER, Param, Route, _OWNER
    Route("GET", "/api/v1/health", "health.get", "health", "The engine's health.", _OWNER, "Health")
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

OWNER, AGENT, UNIDENTIFIED, VIEWER = "owner", "agent", "unidentified", "viewer"
#: The header a change may carry so that, sent again, it is applied once (the v1 router keeps its first answer), and
#: the one form a key takes (a UUID's hex fits).
IDEMPOTENCY_KEY, IDEMPOTENCY_KEY_FORM = "Idempotency-Key", r"[A-Za-z0-9_.:-]{8,128}"
#: The shields whose writes the v1 rows are judged as (``Route.judged_as``): their ids, as the shield registry has them.
_NETWORK_SHIELD, _FILE_SHIELD = "network-shield", "file-shield"
_OWNER = (OWNER,)
_OWNER_AGENT = (OWNER, AGENT)
_ANYONE = (OWNER, AGENT, UNIDENTIFIED)
#: The same scopes and the read-only view: only on the reads the view draws (its reviewed list, DEC-332).
_OWNER_VIEWER, _OWNER_AGENT_VIEWER, _ANYONE_VIEWER = (OWNER, VIEWER), (OWNER, AGENT, VIEWER), _ANYONE + (VIEWER,)


@dataclass(frozen=True)
class Param:
    """One query parameter. On the wire it is text; ``kind`` is how the engine reads it (``string``, ``integer``: a
    whole number, ``number``: seconds and the like) and ``choices`` the words it takes when it takes only some, both
    as the spec states them (``openapi``)."""

    name: str
    description: str
    required: bool = False
    kind: str = "string"
    choices: tuple[str, ...] = ()


@dataclass(frozen=True)
class Route:
    """One v1 operation. ``response``/``request`` name records in ``engine.models``; ``many`` answers
    ``{"items": [...], "next_cursor": ...}`` instead of one record.

    ``judged_as`` (a changing row only) is the route the approvals gate judges its change as (``approvals``' own
    constants or ``approvals.shield_route``): the engine reads it from this row (``changes.judged_as``), so it is
    named once, and ``may_hold`` must be ``approvals.gated(judged_as)`` (a test holds the two together). It is the
    engine's own: no generated client or spec carries it."""

    method: str
    path: str
    operation: str
    tag: str
    summary: str
    scopes: tuple[str, ...]
    response: str
    request: Optional[str] = None
    many: bool = False
    changes: bool = False
    may_hold: bool = False
    params: tuple[Param, ...] = ()
    internal: bool = False
    judged_as: str = ""


#: What an internal row answers instead of a record: the shield's own bytes, sent exactly as built.
RAW = ""
_PLAN_NONCE = Param("nonce", "The helper's fresh nonce (32 lower-case hex): the plan answer is signed for it, and the "
                             "request's own X-Blackbox-Helper-Nonce must be this same value.", required=True)


def _helper(method: str, kind: str, what: str, summary: str) -> Route:
    """One of the root helper's rows (design §14.2): open to every caller — the helper proves itself by its key on
    every call (a signed request for a plan, a v2-signed body for a report), like ``hooks.event`` — and internal."""
    plural = "plans" if kind == "plan" else "reports"
    return Route(method, f"/api/v1/helper/{plural}/{what}", f"helper.{kind}.{what}", "helper", summary, _ANYONE, RAW,
                 params=(_PLAN_NONCE,) if kind == "plan" else (), internal=True)


_LIMIT = Param("limit", "The most items to return (the engine caps it).", kind="integer")
_CURSOR = Param("cursor", "Where the previous page ended.")


__all__ = ["AGENT", "IDEMPOTENCY_KEY", "IDEMPOTENCY_KEY_FORM", "OWNER", "RAW", "UNIDENTIFIED", "VIEWER", "Param", "Route"]
