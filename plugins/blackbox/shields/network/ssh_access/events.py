"""SSH access's events, told in plain words: what the root helper saw or did (unapproved sessions
and keys, sshd's configuration changed, sessions ended, a freeze started, ended, tampered with or
a release refused; a tightening of sshd it refused, an organisation statement it refused; sshd's
log it can not read, so a short login may go unseen) and what
this side refused itself.

Kept in Blackbox's folder (``network-shield/ssh-events.json``), newest first, at most
:data:`MAX_EVENTS`. They reach the Network Shield events window (:func:`shield_events`) and any
add-on (:func:`recent`).

Usage::

    keep(validated_events)          # from the helper's report
    note({"kind": "freeze_release_refused", "ts": …})
    recent(20)                      # [{kind, ts, severity, text, …}]
"""

from __future__ import annotations

import threading
from html import escape
from typing import Any, Iterable, Mapping

from ....kernel import constants
from ....kernel.bounded_files import read_json_object, write_json_object
from ...contract import EventFact, ShieldEvent
from ..events import NO_SESSION

KINDS = ("ssh_unapproved_session", "ssh_unapproved_key", "ssh_config_changed", "ssh_session_ended",
         "freeze_started", "freeze_ended", "freeze_tampered", "freeze_release_refused", "freeze_upgraded",
         "ssh_control_refused", "organisation_statement_refused", "ssh_log_unreadable")
#: The text fields an event may carry (each checked by the report's validator).
EVENT_FIELDS = ("user", "remote_ip", "fingerprint", "method", "file", "what", "freeze_id", "level", "by", "trigger", "reason")
SEVERITY = {"ssh_unapproved_session": "high", "ssh_unapproved_key": "high", "ssh_config_changed": "high",
            "ssh_session_ended": "medium", "freeze_started": "critical", "freeze_ended": "high",
            "freeze_tampered": "critical", "freeze_release_refused": "high", "freeze_upgraded": "critical",
            "ssh_control_refused": "high", "organisation_statement_refused": "high",
            "ssh_log_unreadable": "medium"}
#: The events whose outcome is something refused (the rest flag what was seen).
BLOCKED_KINDS = ("ssh_session_ended", "freeze_release_refused", "organisation_statement_refused")
MAX_EVENTS = 300
_lock = threading.Lock()


def _path() -> Any:
    return constants.blackbox_home() / "network-shield" / "ssh-events.json"


def keep(events: Iterable[Mapping[str, Any]]) -> None:
    """Adds validated *events* (newest kept first)."""
    events = sorted((dict(event) for event in events), key=lambda event: -float(event["ts"]))
    if not events:
        return
    with _lock:
        state = read_json_object(_path()) or {}
        state["events"] = (events + list(state.get("events", [])))[:MAX_EVENTS]
        write_json_object(_path(), state, what="SSH access's events")


def note(event: Mapping[str, Any]) -> None:
    """Adds one event made on this side."""
    keep([event])


def text_of(event: Mapping[str, Any]) -> str:
    """One event as a sentence for a person."""
    kind = event.get("kind")
    who = f" as {event['user']}" if event.get("user") else ""
    where = f" from {event['remote_ip']}" if event.get("remote_ip") else ""
    key = f" (key {event['fingerprint']})" if event.get("fingerprint") else ""
    if kind == "ssh_unapproved_session":
        how = " with a password" if event.get("method") in ("password", "keyboard-interactive") else ""
        return f"Someone logged in over SSH{who}{where}{how} with a key that is not approved{key}."
    if kind == "ssh_unapproved_key":
        return f"A key that is not approved was added for {event.get('user') or 'an account'}{key}. It can not log in while SSH access is strict."
    if kind == "ssh_config_changed":
        return f"Something other than Blackbox changed SSH's configuration ({event.get('what') or 'sshd'})."
    if kind == "ssh_session_ended":
        return f"Blackbox ended an SSH session{who}{where}: {event.get('reason') or 'its key is not approved'}."
    if kind == "freeze_started":
        why = f" ({event['trigger'].replace('_', ' ')})" if event.get("trigger") else ""
        return f"This computer was frozen{why}: the network is cut but for what must stay reachable, and AI agents are paused."
    if kind == "freeze_ended":
        return f"The freeze was lifted ({event.get('by') or 'released'})."
    if kind == "freeze_upgraded":
        return "Your organisation made this computer's freeze a full one: only your organisation or its release code can lift it now."
    if kind == "freeze_tampered":
        return f"Something removed part of the freeze ({event.get('what') or 'a rule'}); Blackbox put it back."
    if kind == "ssh_control_refused":
        level = f" {event['level']}" if event.get("level") else ""
        return f"SSH access was not made{level}: {event.get('what') or 'it was refused'}. sshd keeps the rules it had."
    if kind == "organisation_statement_refused":
        return (f"A copy of your organisation's SSH rules was refused ({event.get('what') or 'it did not verify'}). "
                "Blackbox keeps the last rules it verified.")
    if kind == "ssh_log_unreadable":
        return (f"Blackbox can not see short SSH logins: {event.get('what') or 'the log of logins could not be read'}. "
                "Someone who logs in and leaves within a second or two may not be reported.")
    return f"A request to lift the freeze was refused ({event.get('by') or 'unknown'})."


def recent(limit: int = 20) -> list[dict[str, Any]]:
    """The latest events (kind, ts, severity, sentence and their fields), newest first."""
    state = read_json_object(_path()) or {}
    return [{**event, "severity": SEVERITY.get(str(event.get("kind")), "info"), "text": text_of(event)}
            for event in list(state.get("events", []))[:max(0, limit)]]


def shield_events(limit: int = 100) -> list[ShieldEvent]:
    """The events as Network Shield's events window shows them."""
    out = []
    for event in recent(limit):
        facts = tuple(EventFact(label, str(event[field]), mono=field in ("remote_ip", "fingerprint"), identity=field == "user")
                      for field, label in (("user", "Account"), ("remote_ip", "Address"), ("fingerprint", "Key")) if event.get(field))
        out.append(ShieldEvent(
            ts=float(event["ts"]), identifier=f"network:{event['kind']}", title=event["text"].rstrip("."),
            severity=event["severity"], outcome="blocked" if event["kind"] in BLOCKED_KINDS else "flagged",
            tool="ssh", command="", asked="", logo="", session=NO_SESSION, story=escape(event["text"]),
            what_to_do=("Open Network Shield → SSH access to see who can log in and what is approved.",), facts=facts))
    return out
