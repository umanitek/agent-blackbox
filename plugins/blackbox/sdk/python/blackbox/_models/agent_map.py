"""The engine SDK's agent_map screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/agent_map_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class AgentMapTerm(_Record):
    """One protection layer (hooks, sandbox, os) or coverage status (tested, covered-untested, not-covered) and the words that explain it."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    words: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapSource(_Record):
    """A vendor page the agent's row was written from, and when it was read (YYYY-MM-DD)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"url"})

    url: str = ""
    read: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapProfiles(_Record):
    """Where the agent's profiles live on each operating system."""

    macos: str = ''
    linux: str = ''
    windows: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapScope(_Record):
    """One config scope of the agent (user, project, managed…): where it is, whether Blackbox's hooks go there, a note."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"scope"})

    scope: str = ""
    where: str = ''
    hooked: bool = False
    note: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapLaunch(_Record):
    """One way the agent is started (interactive, headless, sdk…): how, whether hooks run there, a note."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"mode"})

    mode: str = ""
    how: str = ''
    hooks_run: bool = False
    note: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapEvent(_Record):
    """One hook event of the agent: the Blackbox event ``kind`` it maps to ("" none), whether it is hooked and why not."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"event"})

    event: str = ""
    kind: str = ''
    hooked: bool = False
    why: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapCoverage(_Record):
    """One OS × launch mode × protection layer: its ``status`` (in ``status_label`` the words the page shows), and for a tested row the run's ``result``, the agent's and the OS's versions, the date, the Blackbox it ran with and how; ``why`` says why a row is not covered."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"os", "launch", "layer", "status"})

    os: str = ""
    launch: str = ""
    layer: Literal["hooks", "sandbox", "os"] | str = ""
    status: Literal["tested", "covered-untested", "not-covered"] | str = ""
    status_label: str = ''
    result: Literal["", "pass", "partial", "fail"] | str = ''
    agent_version: str = ''
    os_version: str = ''
    date: str = ''
    blackbox: str = ''
    how: str = ''
    why: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapInstalled(_Record):
    """The agent's program found on this machine and its version ("" when it gave none)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"path"})

    path: str = ""
    version: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMapEntry(_Record):
    """One coding agent of the map: its id and name, how it starts processes, the environment variable that moves its home, its profiles, how its sub-agents are tracked, what is not covered, its sources, scopes, launch modes, hook events and coverage rows, what is installed here (None: not found) and the "newer than tested" notice."""

    _NESTED: ClassVar[dict[str, type]] = {"profiles": AgentMapProfiles, "sources": AgentMapSource, "scopes": AgentMapScope, "launch_modes": AgentMapLaunch, "events": AgentMapEvent, "coverage": AgentMapCoverage, "installed": AgentMapInstalled}

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    name: str = ''
    processes: str = ''
    home_env: str = ''
    profiles: AgentMapProfiles = field(default_factory=AgentMapProfiles)
    sub_agents: str = ''
    not_covered: tuple[str, ...] = ()
    sources: tuple[AgentMapSource, ...] = ()
    scopes: tuple[AgentMapScope, ...] = ()
    launch_modes: tuple[AgentMapLaunch, ...] = ()
    events: tuple[AgentMapEvent, ...] = ()
    coverage: tuple[AgentMapCoverage, ...] = ()
    installed: Optional[AgentMapInstalled] = None
    version_notice: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMap(_Record):
    """The agents map (module doc): the registry's ``schema``, when its last test was recorded (``updated``) and with which Blackbox (``blackbox``), the engine running here (``engine_version``), the prompt-text statement, the layers' and statuses' words, and every agent in the registry's order."""

    _NESTED: ClassVar[dict[str, type]] = {"layers": AgentMapTerm, "statuses": AgentMapTerm, "agents": AgentMapEntry}

    schema: int = 0
    updated: str = ''
    blackbox: str = ''
    engine_version: str = ''
    prompt_text: str = ''
    layers: tuple[AgentMapTerm, ...] = ()
    statuses: tuple[AgentMapTerm, ...] = ()
    agents: tuple[AgentMapEntry, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["AgentMap", "AgentMapCoverage", "AgentMapEntry", "AgentMapEvent", "AgentMapInstalled", "AgentMapLaunch", "AgentMapProfiles", "AgentMapScope", "AgentMapSource", "AgentMapTerm"]
