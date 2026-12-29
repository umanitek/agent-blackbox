"""Turning protection DOWN needs the person's confirmation: anything that would switch Blackbox
off always requires the person's permission.

A change that weakens protection (:mod:`.weakening`) — Audit instead of Block, a shield or a
detection off, an agent no longer protected, a protected path removed, remote access unlocked —
is held (:mod:`.store`) until the person answers a paired companion app's native dialog, which
proves the answer with its own key — or, without one, until the person passes the system's password
prompt from the dashboard page (:mod:`.system_prompt`); the gate is ``dashboard/approval_routes``. Strengthening
changes apply at once.

Usage::

    approvals.judge("/api/settings", {"mode": "audit"}, approvals.Current.read())   # .problems, .reasons
    approvals.STORE.hold(route, body, reasons)
    approvals.decide(route, payload, body, approvals.STORE, approvals.Current.read())   # refuse, apply or hold
"""

from __future__ import annotations

from . import companion, decision, system_prompt, terminal
from .companion import UPDATE_THE_APP, Caller, CompanionPin
from .decision import Decision, decide
from .gate import Challenge, Gate, NotConfirmable, Pairing
from .silencing import SHOW_NOTICES_ROUTE, SKIP_NOTICES_ROUTE
from .held import PRIVACY, PROTECTION, Held, PrivacyReason, answer_message, kind_of, meaning_of, pair_message, privacy, sign
from .stop_command import add_terminal_parsers, stop_new_agents
from .store import APPROVAL_TTL_SECONDS, GONE, Approvals
from .judged_routes import (
    ACCEPT_LISTING_ROUTE,
    AGENTS_ROUTE,
    CUSTOM_FORGET_ROUTE,
    HOOKS_ROUTE,
    SETTINGS_ROUTE,
    STOP_ROUTE,
    shield_route,
    shield_write,
)
from .weakening import (
    SECTION_JUDGES,
    Current,
    Verdict,
    gated,
    judge,
    reasons,
)

#: The one store for this dashboard run.
STORE = Approvals()
#: The held changes as callers outside this package use them (engine SDK I1); it reads STORE at each call.
GATE = Gate(lambda: STORE)


__all__ = ["ACCEPT_LISTING_ROUTE", "AGENTS_ROUTE", "APPROVAL_TTL_SECONDS", "CUSTOM_FORGET_ROUTE", "GATE", "GONE", "HOOKS_ROUTE", "PRIVACY", "PROTECTION", "SECTION_JUDGES", "SETTINGS_ROUTE", "SHOW_NOTICES_ROUTE", "SKIP_NOTICES_ROUTE", "STOP_ROUTE", "STORE", "UPDATE_THE_APP", "Approvals", "Caller", "Challenge", "CompanionPin", "Current", "Decision", "Gate", "Held", "NotConfirmable", "Pairing", "PrivacyReason", "Verdict", "add_terminal_parsers", "answer_message", "companion", "decide", "decision", "gated", "judge", "kind_of", "meaning_of", "pair_message", "privacy", "reasons", "shield_route", "shield_write", "sign", "stop_new_agents", "system_prompt", "terminal"]
