"""Network Shield's alerts as the notifier may show them: a fixed, LOCK-SCREEN-SAFE sentence per
kind of alert — never the address, the user name or the file a notification on a locked Mac would
give away. The full sentence (``api.alerts``'s own text) travels as the alert's ``detail``, for
inside the app and for a person who chose "show details in notifications".

One wording for the dashboard's notifier and any companion app (one used to keep its own copy).

Usage::

    notices.shield_alerts()      # [ShieldAlert] — what ``Shield.alerts`` answers (behind the switch)
    notices.freeze_alerts()      # [ShieldAlert] — the freeze, offered whatever the switch (``Shield.always_alerts``)
"""

from __future__ import annotations

import hashlib

from ..contract import ShieldAlert
from . import api
from .alert_words import HERE, SEE, TITLE, WORDS, headline
from .monitor import system_report
from .ssh_access import events as ssh_events, freeze_parts, freeze_state

#: The end of a remote session: kept in the history and the shield's page, but its notice is
#: "lifecycle" (shown only when the person turned those on) — the start was the news. WHY
#: (KI-PENDING-b3bd8e): every short SSH call raised "connected" + "ended" on the screen.
#: So is a connection nobody signed in on (a port scan makes many): the login, if one comes, is the news.
_QUIET = frozenset({"ssh-session-ended", "remote-session-ended", "remote-connection-new", "remote-connection-ended"})
#: The freeze alert kinds. They are offered through :func:`freeze_alerts` (whatever the shield's switch) and left OUT
#: of :func:`shield_alerts`, so the notifier is told of a freeze once, with the shield on or off (BB-411).
_FREEZE_KINDS = frozenset(ssh_events.FREEZE_ALERT_KINDS.values())


def _alert(row: dict) -> ShieldAlert:
    """One alert row (``{kind, ts, severity, text}``) as a ShieldAlert with its lock-screen-safe title and text."""
    kind, full = str(row.get("kind") or ""), str(row.get("text") or "")
    what, then = headline(row)
    ts = float(row.get("ts") or 0)
    key = f"network:{kind}:{ts:.3f}:{hashlib.sha256(full.encode('utf-8')).hexdigest()[:10]}"
    return ShieldAlert(key=key, kind=kind, ts=ts, severity=str(row.get("severity") or "info"),
                       title=f"{TITLE} · {what}", text=then, detail=full,
                       category="lifecycle" if kind in _QUIET else "security")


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
    """Network Shield's latest alerts, each with its lock-screen-safe title and text. The freeze is NOT here — it is
    offered whatever the switch (:func:`freeze_alerts`), so it is not told twice when the shield is on."""
    return _standing() + [_alert(row) for row in api.alerts() if str(row.get("kind")) not in _FREEZE_KINDS]


def freeze_alerts() -> list[ShieldAlert]:
    """The freeze's alerts, offered to the notifier WHATEVER Network Shield's switch: a freeze runs with the shield
    off — an organisation's machine's default — so the notice can not wait on the switch (BB-411, LES-225). The end
    and any tampering are the events; the freeze IN FORCE now is a standing alert keyed on its id, so it is told once
    and survives the notifier's cold start (``notify.wording.TOLD_AT_START``), never read back from a cursor (LES-166).
    The wording follows what the freeze actually DOES now (``freeze_parts().network``), not just whether a request
    was taken, so it is true on every system (BB-411, BB-425):

    * ``in_effect`` — the helper confirmed the network is closed: "its network is cut except for what must stay
      reachable, and AI agents are paused" (key ``freeze-in-force``, told once).
    * ``not_supported`` — a system that does not close the network on a freeze (macOS): the freeze IS in force — AI
      agents are paused — and the network stays open BY DESIGN, so it is settled, not "waiting to be confirmed
      closed" (key ``freeze-in-force``: it never becomes a network cut here).
    * otherwise (``waiting``/``unconfirmed``/``failed``) — only asked for, or the helper has not confirmed: "AI agents
      are paused; the network is not confirmed closed yet" (key ``freeze-asked``), so the real "network cut" notice is
      still told once the helper confirms."""
    out = [_alert(row) for row in ssh_events.freeze_alerts() if row["kind"] != "freeze-started"]
    state = freeze_state()
    if state.frozen:
        where = f" ({state.trigger.replace('_', ' ')})" if state.trigger else ""
        network = freeze_parts(state).network
        if network == "not_supported":
            key, title = f"network:freeze-in-force:{state.freeze_id}", "This computer is frozen"
            text = f"{HERE} is frozen: AI agents are paused; on this computer the network stays open. " + SEE
            detail = (f"This computer is frozen{where}: AI agents are paused. Blackbox does not close the network on "
                      "this computer, so it stays open.")
        elif network == "in_effect":
            key, title, text = f"network:freeze-in-force:{state.freeze_id}", WORDS["freeze-started"][0], WORDS["freeze-started"][1]
            detail = f"This computer is frozen{where}: its network is cut except for what must stay reachable, and AI agents are paused."
        else:
            key, title = f"network:freeze-asked:{state.freeze_id}", "This computer is being frozen"
            text = f"{HERE} is being frozen: AI agents are paused; the network is not confirmed closed yet. " + SEE
            detail = f"This computer is being frozen{where}: AI agents are paused, but nothing confirms yet that the network is closed."
        out.append(ShieldAlert(key=key, kind="freeze-started", ts=float(state.since or 0), severity="critical",
                               title=f"{TITLE} · {title}", text=text, detail=detail, category="security"))
    return out
