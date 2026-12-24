"""The engine SDK's permission screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/permission_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class Permission(_Record):
    """One capability's setting for an agent (or every agent) and a project (or every project)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"capability", "mode"})

    capability: str = ""
    mode: Literal["allow", "ask", "block"] | str = ""
    agent: Optional[str] = None
    project: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PermissionChange(_Record):
    """Set one capability for some agents: tightening applies at once, loosening waits for the person. ``ports`` (``local-ports`` only, 1-65535, at most 32): the localhost ports still reachable while it is blocked; a port added is a loosening."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"capability", "mode"})

    capability: str = ""
    mode: Literal["allow", "ask", "block"] | str = ""
    agents: tuple[str, ...] = ()
    project: Optional[str] = None
    ports: tuple[int, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AskHeldBack(_Record):
    """A permission Blackbox stopped asking an agent instance about after several denials (it refuses them until ``until``): one line for the person, never another question."""

    agent: str = ''
    instance: str = ''
    capability: str = ''
    asked: int = 0
    until: float = 0.0
    text: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class CataloguePermission(_Record):
    """One permission as the card sets it: what it unlocks, what the agent meets while it is blocked, what relaxing it can cost, its strict ``default``, the ``modes`` it may take and the ``mode`` in force for the scope; ``set_here`` when a rule for exactly that scope decides it (the card then offers the wider setting). ``applies`` "now" or "after restart", said in words in ``applies_line``. A permission that is not ``controllable`` yet says why in ``note``. ``ports``: it takes a list of ports (``local-ports``: the localhost ports still reachable while it is blocked, set with ``PermissionChange.ports``)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id", "name"})

    id: str = ""
    name: str = ""
    unlocks: str = ''
    when_blocked: str = ''
    cost: str = ''
    default: Literal["block", "ask", "allow"] | str = 'block'
    modes: tuple[str, ...] = ()
    mode: Literal["block", "ask", "allow"] | str = 'block'
    set_here: bool = False
    applies: Literal["now", "after restart"] | str = 'now'
    applies_line: str = ''
    controllable: bool = True
    note: str = ''
    ports: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PermissionRule(_Record):
    """One rule for an agent and/or a project ("" = every one); ``target`` and ``ports`` narrow some permissions."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"permission", "mode"})

    permission: str = ""
    mode: Literal["block", "ask", "allow"] | str = ""
    agent: str = ''
    project: str = ''
    project_shown: str = ''
    target: str = ''
    ports: tuple[int, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FolderRule(_Record):
    """A folder kept from agents in one scope: ``none`` (no read, no write) or ``read`` (read only)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"path", "access"})

    path: str = ""
    access: Literal["none", "read"] | str = ""
    agent: str = ''
    project: str = ''
    path_shown: str = ''
    project_shown: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class UnreadRule(_Record):
    """A stored row that can not be read now, so it is not in force; ``id`` takes it out (``list`` says which)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id", "list"})

    id: str = ""
    list: Literal["permissions", "folders", "open_places"] | str = ""
    text: str = ''
    why: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class OpenPlace(_Record):
    """A place this machine can not close to agents (Linux): accepted open, or lately not closed (``refused``: the agent was then not started)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"path"})

    path: str = ""
    path_shown: str = ''
    refused: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RestartNeeded(_Record):
    """A running agent that still has its old sandbox permissions: stopping it lets it restart with the new ones. ``pid``: its process, when the agent tracker knows it (None when not)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"instance"})

    instance: str = ""
    agent: str = ''
    name: str = ''
    note: str = ''
    pid: Optional[int] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NamedRule(_Record):
    """One entry of a list no setting relaxes (always on, never allowed, not controllable, refused in every mode); ``permission``: the permission that lets an agent outside the sandbox through, when there is one."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"name"})

    name: str = ""
    why: str = ''
    permission: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ScopeAgent(_Record):
    """An agent a rule may name, and whether it runs in the sandbox."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    name: str = ''
    sandboxed: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PermissionCatalogue(_Record):
    """The permissions card for one scope (``scope_words``: "every agent", or the agent and/or project it shows). ``hooks_only_note``: what applies to an agent outside the sandbox (only its hooks), as File Shield words it."""

    _NESTED: ClassVar[dict[str, type]] = {"permissions": CataloguePermission, "rules": PermissionRule, "folders": FolderRule, "unread": UnreadRule, "open_places": OpenPlace, "not_closed": OpenPlace, "restart_needed": RestartNeeded, "always_on": NamedRule, "always_blocked": NamedRule, "never": NamedRule, "not_controllable": NamedRule, "scope_agents": ScopeAgent}

    scope_agent: str = ''
    scope_project: str = ''
    scope_words: str = ''
    sandbox_unavailable: str = ''
    loosening_note: str = ''
    permissions: tuple[CataloguePermission, ...] = ()
    rules: tuple[PermissionRule, ...] = ()
    folders: tuple[FolderRule, ...] = ()
    unread: tuple[UnreadRule, ...] = ()
    open_places: tuple[OpenPlace, ...] = ()
    not_closed: tuple[OpenPlace, ...] = ()
    restart_needed: tuple[RestartNeeded, ...] = ()
    always_on: tuple[NamedRule, ...] = ()
    always_blocked: tuple[NamedRule, ...] = ()
    never: tuple[NamedRule, ...] = ()
    not_controllable: tuple[NamedRule, ...] = ()
    scope_agents: tuple[ScopeAgent, ...] = ()
    hooks_only_note: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PermissionClear(_Record):
    """Remove one rule — named by its words, or a stored row that can not be read by its ``row`` id. Removing a rule that blocks or asks is a loosening: it waits for the person."""

    permission: str = ''
    agent: str = ''
    project: str = ''
    target: str = ''
    row: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FolderSet(_Record):
    """Keep a folder from agents in one scope (``agent`` and/or ``project``; "" = every one): ``none`` (no read, no write) or ``read`` (read only). A new rule and a narrowing (read -> none) apply at once; a widening (none -> read) waits for the person."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"path", "access"})

    path: str = ""
    access: Literal["none", "read"] | str = ""
    agent: str = ''
    project: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FolderClear(_Record):
    """Remove one folder rule — by its path and scope, or a stored row that can not be read by its ``row`` id."""

    path: str = ''
    agent: str = ''
    project: str = ''
    row: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class OpenPlaceChange(_Record):
    """A place to accept open (agents may start with it although this machine could not close it), or to stop accepting; ``row`` names a stored row that can not be read."""

    path: str = ''
    row: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AgentStop(_Record):
    """A running agent instance to stop so it restarts with its new permissions (the person confirms it)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"instance"})

    instance: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["AgentStop", "AskHeldBack", "CataloguePermission", "FolderClear", "FolderRule", "FolderSet", "NamedRule", "OpenPlace", "OpenPlaceChange", "Permission", "PermissionCatalogue", "PermissionChange", "PermissionClear", "PermissionRule", "RestartNeeded", "ScopeAgent", "UnreadRule"]
