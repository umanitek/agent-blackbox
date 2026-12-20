"""SSH access's share of the plan the root helper applies (``enforcement.plan``; helper/PLAN.md)::

    "ssh_access": {"level": "strict", "approved": [<entry>, ...], "revoked": ["SHA256:…"],
                   "refused": null,                    # or the lockout sentence: the helper leaves sshd as it is
                   "remove": [{"request_id", "user", "fingerprint"}],   # keys the person removes
                   "watch": true,                      # the remote watch runs whatever the shield says
                   "event_kinds": ["ssh_unapproved_session", ...]},   # the event kinds this side's report reads
    "freeze": {"request": {...} | null,                # a freeze asked (requests.ask_freeze)
               "unfreeze": {...} | null,               # a one-shot release request
               "auto": {"level": "trusted", "release_public_key": "", "organisation": "",
                        "keep_reachable": ["203.0.113.5"]}},  # what a maximum-level auto-freeze uses
    "organisation": {"statement": "<json text>", "signature_hex": "…"}   # the organisation's signed
                                                     # rules, passed through (root verifies them where pinned)

Sent whether or not Network Shield is on: SSH access and a freeze are not switched off with the
shield. The lockout guard is applied here too (an organisation's level arrives without passing
:func:`..settings.save_settings`): a controlled level with no approved entry goes out with
``refused`` set, and the helper — which checks the same on its side — keeps sshd as it is.

Usage::

    part = plan_part()          # {"ssh_access": {...}, "freeze": {...}}
    key = plan_key()            # changes whenever the part would
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any, Optional

from ...shield_api import ShieldApiError
from .events import KINDS
from .freezing import reachable_addresses
from .keys import entry_json
from .model import CONTROLLED_LEVELS, Effective
from .organisation import effective
from .removals import plan_removals
from .requests import plan_requests
from .settings import lockout_reason

logger = logging.getLogger(__name__)


#: How long a host name in the organisation's reachable list stays resolved (the plan is asked
#: every few seconds; a name is looked up at most this often).
RESOLVE_SECONDS = 600
_resolved: dict[tuple[str, ...], tuple[float, list[str]]] = {}
#: Each entry's last successful resolution (review round 3, E11: one failed lookup — DNS down, or
#: closed by a freeze — must not empty the organisation's server out of the reachable list).
_last_good: dict[str, list[str]] = {}


def _reachable(keep: tuple[str, ...], now: float) -> list[str]:
    """The organisation's reachable list as addresses, each entry on its own; one that does not
    resolve now keeps its last good addresses (and is logged), one never resolved is left out.
    Resolved at most every :data:`RESOLVE_SECONDS`."""
    cached = _resolved.get(keep)
    if cached and now - cached[0] < RESOLVE_SECONDS:
        return cached[1]
    out: list[str] = []
    for item in keep:
        try:
            _last_good[item] = list(reachable_addresses((item,)))
        except ShieldApiError as error:
            logger.warning("blackbox: SSH access: %s%s", error.message, " (its last addresses are kept)" if item in _last_good else "")
        out.extend(_last_good.get(item, []))
    _resolved.clear()
    _resolved[keep] = (now, list(dict.fromkeys(out)))
    return _resolved[keep][1]


def ssh_part(current: Effective, now: float) -> dict[str, Any]:
    """The ``ssh_access`` part for *current*."""
    org = current.organisation
    return {"level": current.level, "approved": [entry_json(entry) for entry in current.approved],
            "revoked": sorted(org.revoked_fingerprints) if org else [],
            "refused": lockout_reason(current.level, current.approved, now), "remove": plan_removals(now),
            # SSH access always monitors SSH (live sessions, failed logins), at flag and with the shield
            # off too. WHY (live round 3): at flag with the shield off — an organisation's machine's default —
            # an intruder's live session reached neither the engine, the organisation nor the report.
            "watch": True,
            # WHY (LES-226): the report check refuses the whole part on a kind it does not know, so the
            # helper sends only the kinds named here (none named: the first eight, for older plugins).
            "event_kinds": list(KINDS)}


def freeze_part(current: Effective, now: float) -> dict[str, Any]:
    """The ``freeze`` part: the pending requests and what an auto-freeze would use."""
    org = current.organisation
    auto = {"level": org.auto_freeze_level if org else "trusted", "release_public_key": org.release_public_key if org else "",
            "organisation": org.name[:80] if org else "", "keep_reachable": _reachable(tuple(org.keep_reachable), now) if org else [],
            "release_code_hash": org.auto_release_code_hash if org else ""}
    return {**plan_requests(now), "auto": auto}


def plan_part(now: Optional[float] = None, current: Optional[Effective] = None) -> dict[str, Any]:
    """``{"ssh_access": ..., "freeze": ..., "organisation": ...}`` for the plan."""
    now = time.time() if now is None else now
    current = current or effective(now)
    org = current.organisation
    statement = {"statement": org.statement, "signature_hex": org.statement_signature} if org else {"statement": "", "signature_hex": ""}
    return {"ssh_access": ssh_part(current, now), "freeze": freeze_part(current, now), "organisation": statement}


def plan_key(now: Optional[float] = None) -> str:
    """What the part is now, as text (the plan cache's key: a change rebuilds the plan)."""
    return json.dumps(plan_part(now), sort_keys=True)


def organisation_reachable(now: Optional[float] = None) -> tuple[str, ...]:
    """The organisation's server as addresses and networks (its ``keep_reachable``, host names resolved
    at most every :data:`RESOLVE_SECONDS`); () with no organisation. What must never be cut off from
    this machine by Blackbox itself: brute-force auto-block skips these (``protect.remote_lock``)."""
    now = time.time() if now is None else now
    org = effective(now).organisation
    return tuple(_reachable(tuple(org.keep_reachable), now)) if org else ()


def controlled(now: Optional[float] = None) -> bool:
    """True while the level in force is strict or maximum."""
    return effective(now).level in CONTROLLED_LEVELS
