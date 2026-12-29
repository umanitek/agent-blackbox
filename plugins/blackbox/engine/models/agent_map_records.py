"""The public records of the agents map behind "What Blackbox protects" (a companion app's Agents screen, DEC-298).

``AgentMap`` is the platform map and test registry of the coding agents (the dashboard's ``agent_registry.json``) as the
Docs page reads it (``GET /api/docs/agents``): per agent how it starts processes, where its profiles live per OS, every
config scope, launch mode and hook event, and per OS × launch mode × protection layer whether that was tested on a
real machine — with what is installed here, the "newer than tested" notice, the engine's own version and the
prompt-text statement. Every field is the registry's own; the layers' and statuses' words (a map keyed by an id with a
hyphen) are ``AgentMapTerm`` rows. Standard library only, like ``records``; registered in ``models.MODELS`` by the
package entry, each nested record before its user.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .records import one_of


@dataclass(frozen=True)
class AgentMapTerm:
    """One protection layer (hooks, sandbox, os) or coverage status (tested, covered-untested, not-covered) and the
    words that explain it."""

    id: str
    words: str = ""


@dataclass(frozen=True)
class AgentMapSource:
    """A vendor page the agent's row was written from, and when it was read (YYYY-MM-DD)."""

    url: str
    read: str = ""


@dataclass(frozen=True)
class AgentMapProfiles:
    """Where the agent's profiles live on each operating system."""

    macos: str = ""
    linux: str = ""
    windows: str = ""


@dataclass(frozen=True)
class AgentMapScope:
    """One config scope of the agent (user, project, managed…): where it is, whether Blackbox's hooks go there, a note."""

    scope: str
    where: str = ""
    hooked: bool = False
    note: str = ""


@dataclass(frozen=True)
class AgentMapLaunch:
    """One way the agent is started (interactive, headless, sdk…): how, whether hooks run there, a note."""

    mode: str
    how: str = ""
    hooks_run: bool = False
    note: str = ""


@dataclass(frozen=True)
class AgentMapEvent:
    """One hook event of the agent: the Blackbox event ``kind`` it maps to ("" none), whether it is hooked and why not."""

    event: str
    kind: str = ""
    hooked: bool = False
    why: str = ""


@dataclass(frozen=True)
class AgentMapCoverage:
    """One OS × launch mode × protection layer: its ``status`` (in ``status_label`` the words the page shows), and for
    a tested row the run's ``result``, the agent's and the OS's versions, the date, the Blackbox it ran with and how;
    ``why`` says why a row is not covered."""

    os: str
    launch: str
    layer: str = one_of("hooks", "sandbox", "os")
    status: str = one_of("tested", "covered-untested", "not-covered")
    status_label: str = ""
    result: str = one_of("", "pass", "partial", "fail", default="")
    agent_version: str = ""
    os_version: str = ""
    date: str = ""
    blackbox: str = ""
    how: str = ""
    why: str = ""


@dataclass(frozen=True)
class AgentMapInstalled:
    """The agent's program found on this machine and its version ("" when it gave none)."""

    path: str
    version: str = ""


@dataclass(frozen=True)
class AgentMapEntry:
    """One coding agent of the map: its id and name, how it starts processes, the environment variable that moves its
    home, its profiles, how its sub-agents are tracked, what is not covered, its sources, scopes, launch modes, hook
    events and coverage rows, what is installed here (None: not found) and the "newer than tested" notice."""

    id: str
    name: str = ""
    processes: str = ""
    home_env: str = ""
    profiles: AgentMapProfiles = field(default_factory=AgentMapProfiles)
    sub_agents: str = ""
    not_covered: tuple[str, ...] = ()
    sources: tuple[AgentMapSource, ...] = ()
    scopes: tuple[AgentMapScope, ...] = ()
    launch_modes: tuple[AgentMapLaunch, ...] = ()
    events: tuple[AgentMapEvent, ...] = ()
    coverage: tuple[AgentMapCoverage, ...] = ()
    installed: Optional[AgentMapInstalled] = None
    version_notice: str = ""


@dataclass(frozen=True)
class AgentMap:
    """The agents map (module doc): the registry's ``schema``, when its last test was recorded (``updated``) and with
    which Blackbox (``blackbox``), the engine running here (``engine_version``), the prompt-text statement, the layers'
    and statuses' words, and every agent in the registry's order."""

    schema: int = 0
    updated: str = ""
    blackbox: str = ""
    engine_version: str = ""
    prompt_text: str = ""
    layers: tuple[AgentMapTerm, ...] = ()
    statuses: tuple[AgentMapTerm, ...] = ()
    agents: tuple[AgentMapEntry, ...] = ()


__all__ = ["AgentMap", "AgentMapCoverage", "AgentMapEntry", "AgentMapEvent", "AgentMapInstalled", "AgentMapLaunch",
           "AgentMapProfiles", "AgentMapScope", "AgentMapSource", "AgentMapTerm"]
