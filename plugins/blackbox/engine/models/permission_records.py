"""The public records of the sandbox permissions card (engine SDK A2 F2, design §19; DEC-298, DEC-302): what the card
on File Shield's page and on the security page draws, from File Shield's ``permissions`` read.

* ``PermissionCatalogue`` — the whole card for one scope (every agent and folder, or one agent and/or one project):
  each permission explained where it is set, the exceptions (rules, folder rules, places accepted open, places this
  machine could not close, stored rows that can not be read), the agents waiting for a restart, the lists no setting
  relaxes, and every agent a rule may name.
* ``Permission`` and ``PermissionChange`` — one capability's setting, as ``permissions.list`` reads it and
  ``permissions.set`` changes it (moved here from ``records``: the permission records live together).
* The changes the card makes: ``PermissionClear``, ``FolderSet``, ``FolderClear``, ``OpenPlaceChange``, ``AgentStop``.

A path or project holding hidden characters carries ``*_shown`` beside it: the name with their code, as the person is
asked (``""`` when it holds none). Every record is the OWNER's. Standard library only, like ``records``; registered in
``models.MODELS`` by the package entry.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .records import one_of


@dataclass(frozen=True)
class CataloguePermission:
    """One permission as the card sets it: what it unlocks, what the agent meets while it is blocked, what relaxing it
    can cost, its strict ``default``, the ``modes`` it may take and the ``mode`` in force for the scope; ``set_here``
    when a rule for exactly that scope decides it (the card then offers the wider setting). ``applies`` "now" or "after
    restart", said in words in ``applies_line``. A permission that is not ``controllable`` yet says why in ``note``.
    ``ports``: it takes a list of ports (``local-ports``: the localhost ports still reachable while it is blocked,
    set with ``PermissionChange.ports``)."""

    id: str
    name: str
    unlocks: str = ""
    when_blocked: str = ""
    cost: str = ""
    default: str = one_of("block", "ask", "allow", default="block")
    modes: tuple[str, ...] = ()
    mode: str = one_of("block", "ask", "allow", default="block")
    set_here: bool = False
    applies: str = one_of("now", "after restart", default="now")
    applies_line: str = ""
    controllable: bool = True
    note: str = ""
    ports: bool = False


@dataclass(frozen=True)
class PermissionRule:
    """One rule for an agent and/or a project ("" = every one); ``target`` and ``ports`` narrow some permissions."""

    permission: str
    mode: str = one_of("block", "ask", "allow")
    agent: str = ""
    project: str = ""
    project_shown: str = ""
    target: str = ""
    ports: tuple[int, ...] = ()


@dataclass(frozen=True)
class FolderRule:
    """A folder kept from agents in one scope: ``none`` (no read, no write) or ``read`` (read only)."""

    path: str
    access: str = one_of("none", "read")
    agent: str = ""
    project: str = ""
    path_shown: str = ""
    project_shown: str = ""


@dataclass(frozen=True)
class UnreadRule:
    """A stored row that can not be read now, so it is not in force; ``id`` takes it out (``list`` says which)."""

    id: str
    list: str = one_of("permissions", "folders", "open_places")
    text: str = ""
    why: str = ""


@dataclass(frozen=True)
class OpenPlace:
    """A place this machine can not close to agents (Linux): accepted open, or lately not closed (``refused``: the
    agent was then not started)."""

    path: str
    path_shown: str = ""
    refused: bool = False


@dataclass(frozen=True)
class RestartNeeded:
    """A running agent that still has its old sandbox permissions: stopping it lets it restart with the new ones.
    ``pid``: its process, when the agent tracker knows it (None when not)."""

    instance: str
    agent: str = ""
    name: str = ""
    note: str = ""
    pid: Optional[int] = None


@dataclass(frozen=True)
class NamedRule:
    """One entry of a list no setting relaxes (always on, never allowed, not controllable, refused in every mode);
    ``permission``: the permission that lets an agent outside the sandbox through, when there is one."""

    name: str
    why: str = ""
    permission: str = ""


@dataclass(frozen=True)
class ScopeAgent:
    """An agent a rule may name, and whether it runs in the sandbox."""

    id: str
    name: str = ""
    sandboxed: bool = False


@dataclass(frozen=True)
class PermissionCatalogue:
    """The permissions card for one scope (``scope_words``: "every agent", or the agent and/or project it shows).
    ``hooks_only_note``: what applies to an agent outside the sandbox (only its hooks), as File Shield words it."""

    scope_agent: str = ""
    scope_project: str = ""
    scope_words: str = ""
    sandbox_unavailable: str = ""
    loosening_note: str = ""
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
    hooks_only_note: str = ""


@dataclass(frozen=True)
class AskHeldBack:
    """A permission Blackbox stopped asking an agent instance about after several denials (it refuses them until
    ``until``): one line for the person, never another question."""

    agent: str = ""
    instance: str = ""
    capability: str = ""
    asked: int = 0
    until: float = 0.0
    text: str = ""


@dataclass(frozen=True)
class PermissionClear:
    """Remove one rule — named by its words, or a stored row that can not be read by its ``row`` id. Removing a rule
    that blocks or asks is a loosening: it waits for the person."""

    permission: str = ""
    agent: str = ""
    project: str = ""
    target: str = ""
    row: str = ""


@dataclass(frozen=True)
class FolderSet:
    """Keep a folder from agents in one scope (``agent`` and/or ``project``; "" = every one): ``none`` (no read, no
    write) or ``read`` (read only). A new rule and a narrowing (read -> none) apply at once; a widening (none -> read)
    waits for the person."""

    path: str
    access: str = one_of("none", "read")
    agent: str = ""
    project: str = ""


@dataclass(frozen=True)
class FolderClear:
    """Remove one folder rule — by its path and scope, or a stored row that can not be read by its ``row`` id."""

    path: str = ""
    agent: str = ""
    project: str = ""
    row: str = ""


@dataclass(frozen=True)
class OpenPlaceChange:
    """A place to accept open (agents may start with it although this machine could not close it), or to stop
    accepting; ``row`` names a stored row that can not be read."""

    path: str = ""
    row: str = ""


@dataclass(frozen=True)
class AgentStop:
    """A running agent instance to stop so it restarts with its new permissions (the person confirms it)."""

    instance: str


@dataclass(frozen=True)
class Permission:
    """One capability's setting for an agent (or every agent) and a project (or every project)."""

    capability: str
    mode: str = one_of("allow", "ask", "block")
    agent: Optional[str] = None
    project: Optional[str] = None


@dataclass(frozen=True)
class PermissionChange:
    """Set one capability for some agents: tightening applies at once, loosening waits for the person. ``ports``
    (``local-ports`` only, 1-65535, at most 32): the localhost ports still reachable while it is blocked; a port added
    is a loosening."""

    capability: str
    mode: str = one_of("allow", "ask", "block")
    agents: tuple[str, ...] = ()
    project: Optional[str] = None
    ports: tuple[int, ...] = ()


__all__ = ["AgentStop", "AskHeldBack", "CataloguePermission", "FolderClear", "FolderRule", "FolderSet", "NamedRule", "OpenPlace", "OpenPlaceChange",
           "Permission", "PermissionCatalogue", "PermissionChange", "PermissionClear", "PermissionRule", "RestartNeeded", "ScopeAgent",
           "UnreadRule"]
