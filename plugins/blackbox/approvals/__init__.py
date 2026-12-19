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
"""

from __future__ import annotations

from . import system_prompt, terminal
from .stop_command import add_terminal_parsers
from .store import GONE, PRIVACY, PROTECTION, Approvals, Held, PrivacyReason, answer_message, kind_of, meaning_of, pair_message, privacy, sign
from .weakening import SECTION_JUDGES, Current, Verdict, gated, judge, reasons

#: The one store for this dashboard run.
STORE = Approvals()


__all__ = ["GONE", "PRIVACY", "PROTECTION", "SECTION_JUDGES", "STORE", "Approvals", "Current", "Held", "PrivacyReason", "Verdict", "add_terminal_parsers", "answer_message", "gated", "judge", "kind_of", "meaning_of", "pair_message", "privacy", "reasons", "sign", "system_prompt", "terminal"]
