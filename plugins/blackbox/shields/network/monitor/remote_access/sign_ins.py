"""A connection to SSH is not a login: tells the two apart in what the helper reports (BB-428).

WHY here: on macOS the helper reads sockets, so it reports an SSH connection as a new session once it is
5 seconds old, whether or not anyone signed in, and only once (``platform.NEWS_BEFORE_SIGN_IN`` names those
kinds). A port scan or an open connection that sends nothing then read "Someone logged in over SSH", HIGH.
Such a connection is kept as what it is (:data:`CONNECTED`, info) and remembered; the login is reported when a
later report shows it, so a person who types a password slowly is never missed.

Signed in means the helper names the account or how they logged in, or a program other than sshd's own runs
under the connection (a login whose log line was not read, root's for one, has no name).

Usage::

    events, waiting = settle(part["events"], part["sessions"], state.get("waiting", []), now)
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

from .. import platform

#: The kinds this side gives a connection nobody has signed in on, and its end.
CONNECTED, CLOSED = "remote-connection-new", "remote-connection-ended"
_NEW, _ENDED = "remote-session-new", "remote-session-ended"
#: sshd's own programs start with this ("sshd", "sshd-session", "sshd-auth").
_SSHD = "sshd"


def _signed_in(seen: Mapping[str, Any]) -> bool:
    return bool(seen.get("user") or seen.get("method")
                or any(not str(process["name"]).startswith(_SSHD) for process in seen.get("processes", ())))


def _login(session: Mapping[str, Any], session_id: str, ts: float) -> dict[str, Any]:
    return {"kind": _NEW, "ts": ts, "session_id": session_id, "reason": "",
            **{key: session[key] for key in ("how", "method", "user", "remote_ip", "remote_port")}}


def settle(events: Iterable[dict[str, Any]], sessions: Iterable[Mapping[str, Any]], waiting: Iterable[str],
           now: float) -> tuple[list[dict[str, Any]], list[str]]:
    """The validated *events* (oldest first) with each connection called a connection and each login a login, and the
    ids still waiting for a sign-in. *sessions*: the same report's; *waiting*: the ids the last call answered."""
    live = {str(session["id"]): session for session in sessions}
    open_ids, out = dict.fromkeys(waiting), []
    for event in events:
        kind, wanted = event["kind"], str(event.get("session_id") or "")
        if kind == _NEW and event["how"] in platform.NEWS_BEFORE_SIGN_IN and not _signed_in(event):
            session = live.get(wanted)
            if session is not None and _signed_in(session):   # signed in between the announcement and this report
                event = _login(session, wanted, event["ts"])
            else:
                open_ids[wanted] = None
                event = {**event, "kind": CONNECTED}
        elif kind == _ENDED and wanted in open_ids:
            del open_ids[wanted]
            if _signed_in(event):
                out.append(_login(event, wanted, event["ts"]))
            else:
                event = {**event, "kind": CLOSED}
        out.append(event)
    for wanted in [wanted for wanted in open_ids if wanted in live and _signed_in(live[wanted])]:
        del open_ids[wanted]
        out.append(_login(live[wanted], wanted, now))
    return out, [wanted for wanted in open_ids if wanted in live]   # one no longer listed ended unseen (a restarted helper)
