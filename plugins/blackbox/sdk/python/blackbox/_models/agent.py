"""The engine SDK's agent screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/agent_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class Agent(_Record):
    """An agent on this machine: whether it is installed and whether Blackbox protects it."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    name: str = ''
    installed: bool = False
    protected: bool = False
    custom: bool = False
    kind: str = ''
    folder: str = ''
    reason: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentProtection(_Record):
    """Turn protection for one agent on or off (off waits for the person)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"on"})

    on: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentAction(_Record):
    """One thing an instance did, as its timeline shows it: when, the hook event's ``kind``, the ``tool`` and a short redacted summary of ``what`` it did, Blackbox's ``verdict`` and, for a stop, the ``reason`` the agent was told. ``late``: it arrived after its instance had ended. ``entry_id``: the entry's one id. Never a prompt's text: a prompt the person chose to keep is read by its ``entry_id`` (``agents.kept_prompt``), behind the person's own switch."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"at"})

    at: float = 0.0
    kind: str = ''
    tool: str = ''
    what: str = ''
    verdict: Literal["", "allow", "flag", "block", "too-late"] | str = ''
    reason: str = ''
    late: bool = False
    entry_id: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentInstance(_Record):
    """One agent session (``kind`` "session") or a sub-agent it started ("sub-agent", its session in ``parent``). ``status`` is live, waiting (for its person: ``waiting_for`` says for what) or ended (``ended``, ``end_reason``). ``protection`` is how it runs: in the OS sandbox, only its shells sandboxed, or with Blackbox's hooks only, said in words in ``protection_label``. The counts are its tool calls Blackbox judged, stopped, flagged, and decided to stop too late (they ran). ``root_note`` says when a program it started runs as root. ``type`` is a sub-agent's type (Explore, …) or an agent's --agent name; ``prompts`` how many prompts it was given; ``latest_action`` its newest timeline entry (``last_action`` the same as one summary line). ``cwd`` (its working folder) and ``profile`` (the config home it ran with, "" = the default) are the owner's only: "" for any other caller; so is ``pid``, its agent process (0 when it could not be found, and for any other caller). ``root``: a program it started runs as root now (false once it ended); ``events`` its hook events so far; ``waiting`` what it waits for (``idle``: the person's next message, ``permission``: an answer, ``attention``; "" once it ended), said in words in ``waiting_for``."""

    _NESTED: ClassVar[dict[str, type]] = {"latest_action": AgentAction}

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id", "agent", "kind", "status"})

    id: str = ""
    agent: str = ""
    kind: Literal["session", "sub-agent"] | str = ""
    status: Literal["live", "waiting", "ended"] | str = ""
    started: float = 0.0
    last: float = 0.0
    ended: Optional[float] = None
    end_reason: str = ''
    parent: str = ''
    sub_agents: tuple[str, ...] = ()
    project: str = ''
    task: str = ''
    model: str = ''
    launch: str = ''
    protection: Literal["sandboxed", "shells", "hooks"] | str = 'hooks'
    protection_label: str = ''
    waiting_for: str = ''
    checked: int = 0
    refused: int = 0
    flagged: int = 0
    too_late: int = 0
    last_action: str = ''
    root_note: str = ''
    type: str = ''
    prompts: int = 0
    latest_action: Optional[AgentAction] = None
    cwd: str = ''
    profile: str = ''
    agent_name: str = ''
    pid: int = 0
    root: bool = False
    events: int = 0
    waiting: Literal["", "idle", "permission", "attention"] | str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentHookSession(_Record):
    """One recent session of a coding agent, as its hooks reported it (``agent_hooks.AgentRow.sessions``): its hashed ``id``, when it was ``first`` and ``last`` seen, its hook ``events``, ``tools`` judged, ``blocked`` and ``too_late`` actions, its project ``folder``'s name, whether it ``ended``, and whether it ran in File Shield's sandbox."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    first: float = 0.0
    last: float = 0.0
    events: int = 0
    tools: int = 0
    blocked: int = 0
    too_late: int = 0
    folder: str = ''
    ended: bool = False
    sandboxed: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentCoverage(_Record):
    """One coding agent kind (``agent``, its ``name``): whether Blackbox's hooks are in its config (``state``, said in ``detail``), its last hook event and how many it sent, and how many of its processes run now with no Blackbox session (``unprotected_runs``). ``config`` is its hook config file, ``sessions`` its recent sessions (newest first, at most 20), ``trust_note`` the step the agent asks its person for before hooks run ("" when none), and ``sandboxed`` whether File Shield's sandbox still starts it (a switch of its own, beside the hooks)."""

    _NESTED: ClassVar[dict[str, type]] = {"sessions": AgentHookSession}

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"agent"})

    agent: str = ""
    name: str = ''
    state: str = ''
    detail: str = ''
    last_event: Optional[float] = None
    events: int = 0
    unprotected_runs: int = 0
    config: str = ''
    sessions: tuple[AgentHookSession, ...] = ()
    trust_note: str = ''
    sandboxed: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentHooksChanged(_Record):
    """What turning a coding agent's hooks on or off did (``agents.set_hooks``): the ``agent``, whether its hooks are now ``enabled``, the config file written (``target``), a ``note`` (an install's words, or the trust step the agent still asks for) and whether that trust step is still needed (``trust_required``: hooks written are not hooks run)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"agent"})

    agent: str = ""
    enabled: bool = False
    target: str = ''
    note: str = ''
    trust_required: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentProblem(_Record):
    """What keeps Blackbox's hooks from running in one agent home: its ``kind`` (hooks-off, managed-only, hooks-missing, hook-invalid, unreadable), the ``file`` it is in, in words (``detail``), and whether Blackbox can fix it."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"kind"})

    kind: str = ""
    file: str = ''
    detail: str = ''
    fixable: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentProfile(_Record):
    """One config home of one agent (the owner's: it names folders): its hook config, whether it is the agent's default home, whether Blackbox's hooks are in it, and what keeps them from running there."""

    _NESTED: ClassVar[dict[str, type]] = {"problems": AgentProblem}

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"agent", "home"})

    agent: str = ""
    home: str = ""
    config: str = ''
    default: bool = True
    hooked: bool = False
    problems: tuple[AgentProblem, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentProcess(_Record):
    """One process (the owner's): whether it is running now (``exists``) and whether an agent's session owns its pid (``owned``; ``found`` is either, kept for callers written against it); whose it is — the ``agent``, its ``instance`` and ``sub_agent``, the agent process ``agent_pid`` and its project ``folder`` — and what it is: its program ``path``, its code signer (``signer_kind``, ``signer``, ``team``; ``verified`` None when it could not be checked; ``notarised``), whether the kernel runs it in a sandbox and whether its program asks for App Sandbox (None: could not tell). A pid a session still names after its process ended is ``owned`` and not ``exists``."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"pid"})

    pid: int = 0
    found: bool = False
    exists: bool = False
    owned: bool = False
    agent: str = ''
    instance: str = ''
    sub_agent: str = ''
    agent_pid: int = 0
    folder: str = ''
    path: str = ''
    signer_kind: str = ''
    signer: str = ''
    team: str = ''
    verified: Optional[bool] = None
    notarised: bool = False
    sandboxed: Optional[bool] = None
    app_sandbox: Optional[bool] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentFacet(_Record):
    """One agent a history view can be narrowed to: its id and its display name."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    name: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentHistoryFacets(_Record):
    """What a history view offers to narrow by (``agents.history_facets``): the agents and the project folder names among every ended instance of one kind."""

    _NESTED: ClassVar[dict[str, type]] = {"agents": AgentFacet}

    agents: tuple[AgentFacet, ...] = ()
    projects: tuple[str, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentInstructionFile(_Record):
    """One instruction file in effect for a profile (CLAUDE.md, AGENTS.md, a rules file): where (``scope``: user, project, above the project, rules), how big, when changed, and its ``text`` through Blackbox's redactor ("" when larger than the reader's bound or unreadable; ``truncated`` then says so)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"path"})

    path: str = ""
    scope: str = ''
    size: int = 0
    modified: float = 0.0
    text: str = ''
    truncated: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentScopeSettings(_Record):
    """One settings file of a profile (``scope`` user or project): its permission mode, allowed and denied tools, the NAMES of its environment overrides, its model, the hooks in it (Blackbox's and others; ``hooks_off``: all hooks switched off), the settings that skip the person's permission prompts and why Blackbox's hooks would not run as written (``unloadable``)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"path"})

    path: str = ""
    scope: str = ''
    permission_mode: str = ''
    allowed: tuple[str, ...] = ()
    denied: tuple[str, ...] = ()
    env_names: tuple[str, ...] = ()
    model: str = ''
    blackbox_hooks: int = 0
    other_hooks: int = 0
    hooks_off: bool = False
    skips_prompts: tuple[str, ...] = ()
    unloadable: tuple[str, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentMcpServer(_Record):
    """One MCP server a profile configures: its name, the file that configures it and how it starts (its command line or URL, redacted)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"name"})

    name: str = ""
    source: str = ''
    launch: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentProfileDetail(_Record):
    """What one agent profile (an ``agent`` and its config ``home``, optionally for a ``project`` one of its sessions ran in) actually runs under, read from the real files (the owner's): the ``program``, its ``version`` and code signer (``signature`` in a sentence; ``signer_kind``, ``signer``, ``team``, ``verified`` — None: could not check — and ``notarised``; ``signature_pending``: being checked, ask again), where its sessions are kept (the path only), the flags of its running processes that skip prompts, its instruction files, settings, MCP servers, sub-agent and skill definitions, and the risks those facts make, in sentences."""

    _NESTED: ClassVar[dict[str, type]] = {"instructions": AgentInstructionFile, "settings": AgentScopeSettings, "mcp_servers": AgentMcpServer}

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"agent"})

    agent: str = ""
    name: str = ''
    home: str = ''
    project: str = ''
    program: str = ''
    version: str = ''
    signature: str = ''
    signer_kind: str = ''
    signer: str = ''
    team: str = ''
    verified: Optional[bool] = None
    notarised: bool = False
    signature_pending: bool = False
    sessions_path: str = ''
    sessions_exist: bool = False
    running_flags: tuple[str, ...] = ()
    instructions: tuple[AgentInstructionFile, ...] = ()
    settings: tuple[AgentScopeSettings, ...] = ()
    mcp_servers: tuple[AgentMcpServer, ...] = ()
    definitions: tuple[str, ...] = ()
    risks: tuple[str, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AttachedAgent(_Record):
    """One Hermes or OpenClaw agent as the coverage bar names it: its ``kind``, its folder (``target``) and a ``label`` for people ("Hermes · coder", "OpenClaw"); ``seq`` and ``at``: for one the sweep protected by itself, its place in that list (rising by one each time) and when (0 otherwise)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"kind"})

    kind: str = ""
    target: str = ''
    label: str = ''
    seq: int = 0
    at: float = 0.0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentAttachCoverage(_Record):
    """The coverage bar (the owner's): whether new agents are protected automatically (``auto_attach``; None while the settings are not read yet, never "off"), each agent Blackbox does not protect that the person did not switch off, and the recent automatic protections, newest last."""

    _NESTED: ClassVar[dict[str, type]] = {"unprotected": AttachedAgent, "recent": AttachedAgent}

    auto_attach: Optional[bool] = None
    unprotected: tuple[AttachedAgent, ...] = ()
    recent: tuple[AttachedAgent, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentProtectAll(_Record):
    """What "protect every agent, now and later" did: how many agents it protected, and every error (empty: all done)."""

    protected: int = 0
    errors: tuple[str, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ConnectedAgent(_Record):
    """One card of the agents screen's Connected agents strip (the owner's): the agent's ``kind``, its ``folder`` and a ``label`` ("" for a local agent with no protected folder), whether it is ``active`` now, how many ``findings`` it has, whether it is ``local``, and whether it is the Hermes home Blackbox runs in (``blackbox_host``) or the one the dashboard manages. Never the node's wallet address or community counts."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"kind"})

    kind: str = ""
    folder: str = ''
    label: str = ''
    active: bool = False
    findings: int = 0
    local: bool = False
    blackbox_host: bool = False
    dashboard_managed: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentUnprotectedRun(_Record):
    """One agent process running now with no Blackbox session (the owner's): its ``pid``, ``agent`` and product ``name``, how it was started (``launch``), its config home (``profile``), when it ``started``, its working ``folder``, and why it counts as unprotected (``reason``, plain words)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"pid", "agent"})

    pid: int = 0
    agent: str = ""
    name: str = ''
    launch: str = ''
    profile: str = ''
    started: float = 0.0
    folder: str = ''
    reason: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ExportedInstance(_Record):
    """One instance of the person's agent history export (``settings.export_history``): the instance as the owner sees it and its timeline, oldest first (at most 500 entries, as the dashboard's export holds). Never a prompt's text: a kept prompt is read by its entry's ``entry_id`` (``agents.kept_prompt``), behind the person's own switch."""

    _NESTED: ClassVar[dict[str, type]] = {"instance": AgentInstance, "actions": AgentAction}

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"instance"})

    instance: AgentInstance = field(default_factory=AgentInstance)
    actions: tuple[AgentAction, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["Agent", "AgentAction", "AgentAttachCoverage", "AgentCoverage", "AgentFacet", "AgentHistoryFacets", "AgentHookSession", "AgentHooksChanged", "AgentInstance", "AgentInstructionFile", "AgentMcpServer", "AgentProblem", "AgentProcess", "AgentProfile", "AgentProfileDetail", "AgentProtectAll", "AgentProtection", "AgentScopeSettings", "AgentUnprotectedRun", "AttachedAgent", "ConnectedAgent", "ExportedInstance"]
