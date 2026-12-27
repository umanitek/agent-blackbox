"""Network Shield's alerts as the notifier may show them: a fixed, LOCK-SCREEN-SAFE sentence per
kind of alert — never the address, the user name or the file a notification on a locked Mac would
give away. The full sentence (``api.alerts``'s own text) travels as the alert's ``detail``, for
inside the app and for a person who chose "show details in notifications".

One wording for the dashboard's notifier and any companion app (one used to keep its own copy).

Usage::

    notices.shield_alerts()      # [ShieldAlert] — what ``Shield.alerts`` answers
"""

from __future__ import annotations

import hashlib

from ..contract import ShieldAlert
from . import api
from .alert_words import HERE, SEE, TITLE, headline
from .monitor import system_report

#: The end of a remote session: kept in the history and the shield's page, but its notice is
#: "lifecycle" (shown only when the person turned those on) — the start was the news. WHY
#: (KI-PENDING-b3bd8e): every short SSH call raised "connected" + "ended" on the screen.
#: So is a connection nobody signed in on (a port scan makes many): the login, if one comes, is the news.
_QUIET = frozenset({"ssh-session-ended", "remote-session-ended", "remote-connection-new", "remote-connection-ended"})


def _standing() -> list[ShieldAlert]:
    """What is true NOW and worth one notice (its key never changes, so it is told once)."""
    snapshot = system_report.snapshot()
    if not snapshot or (snapshot.get("posture") or {}).get("passwordless_sudo") != "yes":
        return []
    return [ShieldAlert(key="network:passwordless-sudo", kind="passwordless-sudo", ts=float(snapshot.get("at") or 0), severity="high",
                        title=f"{TITLE} · sudo needs no password",
                        text=f"Any program on {HERE} — an AI agent included — can become root without asking you. " + SEE,
                        detail=f"A sudo rule on {HERE} lets commands run without a password.")]


def shield_alerts() -> list[ShieldAlert]:
    """Network Shield's latest alerts, each with its lock-screen-safe title and text."""
    found = _standing()
    for row in api.alerts():
        kind, full = str(row.get("kind") or ""), str(row.get("text") or "")
        what, then = headline(row)
        ts = float(row.get("ts") or 0)
        key = f"network:{kind}:{ts:.3f}:{hashlib.sha256(full.encode('utf-8')).hexdigest()[:10]}"
        found.append(ShieldAlert(key=key, kind=kind, ts=ts, severity=str(row.get("severity") or "info"),
                                 title=f"{TITLE} · {what}", text=then, detail=full,
                                 category="lifecycle" if kind in _QUIET else "security"))
    return found
