"""The engine SDK's local_graph screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/local_graph_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping

from .._record import _Record


@dataclass(frozen=True)
class LocalThreat(_Record):
    """One threat a session met. ``identifier`` names the threat (two sessions' rows share it), ``occurrence`` this one meeting (32 hex digits; "" for a row written before occurrences existed, and for a Playground test, which the gated read does not read). ``found_in`` is where an injection was met (a closed word), ``decision`` what the hook decided (``block`` / ``flag``, "" for older rows), ``at`` when (seconds since the epoch). ``sandbox``: a Playground test, served only to the owner while sandbox mode is on."""

    identifier: str = ''
    category: str = 'other'
    severity: str = 'info'
    title: str = ''
    source: str = ''
    confirmed: bool = False
    tool: str = ''
    at: float = 0.0
    found_in: str = ''
    decision: str = ''
    occurrence: str = ''
    sandbox: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class LocalEvent(_Record):
    """One thing a session did, at ``at``. ``kind`` says which fields it fills: ``api`` its ``model`` and ``provider``; ``tool`` its ``tool``, ``tool_call_id``, ``result_status`` and ``duration_ms`` (0: not known); ``file`` its ``path``, ``mode`` and ``tool``; ``dependency`` its ``ecosystem``, ``package``, ``version`` and ``tool``; ``threat`` a threat met outside a tool call. ``threats`` are the threats this event met. Never the tool's command or input."""

    _NESTED: ClassVar[dict[str, type]] = {"threats": LocalThreat}

    kind: Literal["api", "tool", "file", "dependency", "threat"] | str = 'tool'
    at: float = 0.0
    tool: str = ''
    model: str = ''
    provider: str = ''
    tool_call_id: str = ''
    result_status: str = ''
    duration_ms: int = 0
    path: str = ''
    mode: str = ''
    ecosystem: str = ''
    package: str = ''
    version: str = ''
    threats: tuple[LocalThreat, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class LocalSession(_Record):
    """One agent session on this machine. ``id`` is the session's own id ("unattributed" for rows that name none), ``short_id`` its last six characters ("local" for none); ``start`` / ``end`` its first and last event (0: none), ``duration_ms`` between them; ``threat_count`` / ``max_severity`` / ``tool_count`` over its events, which are in time order. ``sandbox``: the Playground's tests (served only to the owner while sandbox mode is on)."""

    _NESTED: ClassVar[dict[str, type]] = {"events": LocalEvent}

    id: str = ''
    short_id: str = ''
    agent: str = ''
    model: str = ''
    status: Literal["active", "completed", "interrupted", "ended"] | str = 'active'
    ended: bool = False
    start: float = 0.0
    end: float = 0.0
    duration_ms: int = 0
    threat_count: int = 0
    max_severity: str = ''
    tool_count: int = 0
    sandbox: bool = False
    events: tuple[LocalEvent, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class LocalGraph(_Record):
    """This machine's sessions, newest first (at most the number asked for, of each kind). ``session_count`` and ``threat_count`` are the REAL totals, never a Playground test; ``sandbox`` says the Playground's tests are among the sessions (the owner's read while sandbox mode is on)."""

    _NESTED: ClassVar[dict[str, type]] = {"sessions": LocalSession}

    sessions: tuple[LocalSession, ...] = ()
    session_count: int = 0
    threat_count: int = 0
    sandbox: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["LocalEvent", "LocalGraph", "LocalSession", "LocalThreat"]
