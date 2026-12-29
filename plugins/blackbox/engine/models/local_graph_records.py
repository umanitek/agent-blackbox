"""The public records of the Local graph tab through v1 (``findings.local_graph``): this machine's agent
sessions, rebuilt from its own logs (``audit.read_local_activity``), each with its events and the threats each met.

* ``LocalThreat`` — one threat met: what it is, where it was met and what the hook decided, and its ``occurrence``.
* ``LocalEvent`` — one thing a session did: a model request, a tool call, a file access, a package install, or a
  threat met outside a tool call.
* ``LocalSession`` — one session: its agent, model, status, times, counts and events in time order.
* ``LocalGraph`` — the sessions, newest first, with the real totals.

No conversation text, ever, whatever the person's conversation-text switch says: not the turn that asked, the tool's
input, command or result, or a finding's evidence (which can quote the person's prompt). A threat's ``occurrence`` is
the id the gated read (``findings.occurrence``, owner only, audited, while the switch allows) fetches them by. Standard
library only, like ``records``; registered in ``models.MODELS`` by the package entry.
"""

from __future__ import annotations

from dataclasses import dataclass

from .records import one_of

#: What a session's event is.
EVENT_KINDS = ("api", "tool", "file", "dependency", "threat")
#: Where a session stands, as its log says.
SESSION_STATUSES = ("active", "completed", "interrupted", "ended")


@dataclass(frozen=True)
class LocalThreat:
    """One threat a session met. ``identifier`` names the threat (two sessions' rows share it), ``occurrence`` this
    one meeting (32 hex digits; "" for a row written before occurrences existed, and for a Playground test, which the
    gated read does not read). ``found_in`` is where an injection was met (a closed word), ``decision`` what the hook
    decided (``block`` / ``flag``, "" for older rows), ``at`` when (seconds since the epoch). ``sandbox``: a Playground
    test, served only to the owner while sandbox mode is on."""

    identifier: str = ""
    category: str = "other"
    severity: str = "info"
    title: str = ""
    source: str = ""
    confirmed: bool = False
    tool: str = ""
    at: float = 0.0
    found_in: str = ""
    decision: str = ""
    occurrence: str = ""
    sandbox: bool = False


@dataclass(frozen=True)
class LocalEvent:
    """One thing a session did, at ``at``. ``kind`` says which fields it fills: ``api`` its ``model`` and ``provider``;
    ``tool`` its ``tool``, ``tool_call_id``, ``result_status`` and ``duration_ms`` (0: not known); ``file`` its ``path``,
    ``mode`` and ``tool``; ``dependency`` its ``ecosystem``, ``package``, ``version`` and ``tool``; ``threat`` a threat
    met outside a tool call. ``threats`` are the threats this event met. Never the tool's command or input."""

    kind: str = one_of(*EVENT_KINDS, default="tool")
    at: float = 0.0
    tool: str = ""
    model: str = ""
    provider: str = ""
    tool_call_id: str = ""
    result_status: str = ""
    duration_ms: int = 0
    path: str = ""
    mode: str = ""
    ecosystem: str = ""
    package: str = ""
    version: str = ""
    threats: tuple[LocalThreat, ...] = ()


@dataclass(frozen=True)
class LocalSession:
    """One agent session on this machine. ``id`` is the session's own id ("unattributed" for rows that name none),
    ``short_id`` its last six characters ("local" for none); ``start`` / ``end`` its first and last event (0: none),
    ``duration_ms`` between them; ``threat_count`` / ``max_severity`` / ``tool_count`` over its events, which are in
    time order. ``sandbox``: the Playground's tests (served only to the owner while sandbox mode is on)."""

    id: str = ""
    short_id: str = ""
    agent: str = ""
    model: str = ""
    status: str = one_of(*SESSION_STATUSES, default="active")
    ended: bool = False
    start: float = 0.0
    end: float = 0.0
    duration_ms: int = 0
    threat_count: int = 0
    max_severity: str = ""
    tool_count: int = 0
    sandbox: bool = False
    events: tuple[LocalEvent, ...] = ()


@dataclass(frozen=True)
class LocalGraph:
    """This machine's sessions, newest first (at most the number asked for, of each kind). ``session_count`` and
    ``threat_count`` are the REAL totals, never a Playground test; ``sandbox`` says the Playground's tests are among
    the sessions (the owner's read while sandbox mode is on)."""

    sessions: tuple[LocalSession, ...] = ()
    session_count: int = 0
    threat_count: int = 0
    sandbox: bool = False
