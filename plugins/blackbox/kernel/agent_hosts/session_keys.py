"""An agent session's key: ``<agent>:<16 hex>``, the one spelling every part of Blackbox names a session by.

Usage::

    session_key("claude-code", raw_session_id, cwd)   # the key a hook event's session is recorded under
    instance_key(row["framework"], row["session_id"])  # the tracked instance a recorded row belongs to

The agent's own session id is never stored as given: it is hashed with the agent's id, so two agents' ids can not
collide and the raw id does not spread. An agent that sends no session id is keyed on its folder and the day.
"""

from __future__ import annotations

import hashlib
import time


def session_key(agent: str, raw: str, cwd: str) -> str:
    """``<agent>:<16 hex>`` for the agent's session id (or, when it sends none, its folder + day): never stored as given."""
    seed = raw or f"{cwd}|{time.strftime('%Y-%m-%d')}"
    return f"{agent}:{hashlib.sha256(f'{agent}|{seed}'.encode('utf-8', 'surrogatepass')).hexdigest()[:16]}"


def instance_key(agent: str, session: str) -> str:
    """The tracked instance a recorded row's *session* names ("" when it names none). A coding agent's hook rows hold
    the key already (``<agent>:…``); the Hermes guard writes the agent's own session id, which the tracker keys as
    ``session_key(agent, session, "")`` (``agent_hooks.hermes_sessions``). WHY one function: an agent reads only its own
    instance's findings and events (U1), so the key a row is filed under and the key a caller resolves to must be the
    same spelling, whoever wrote the row."""
    if not agent or not session:
        return ""
    return session if session.startswith(f"{agent}:") else session_key(agent, session, "")


__all__ = ["instance_key", "session_key"]
