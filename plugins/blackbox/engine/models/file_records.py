"""The public records of the File Shield page (engine SDK A2, design §19; DEC-298), as File Shield's front gives them.

* ``ProtectedItem`` — one item the person protects, or one Blackbox protects from install (``built_in``).
* ``FileRefusal`` — one time an agent was refused a protected item, with the agent instance it belongs to.
* ``FileChange`` — one real-time change inside a protected item or watched folder, as the helper reported it.
* ``SandboxStatus`` (with ``SandboxLayer``, ``SandboxLaunch``, ``SandboxAgent``, ``SandboxApp``) — the OS sandbox.
* ``ProtectRequest`` / ``OpenInSandbox`` / ``SandboxOpened`` — the page's writes and what opening an editor says.

Every one is the OWNER's: the protected list is a map of what the person values most, and refusals and changes name
their paths. None carries a command, a file's contents or a prompt's text. Standard library only, like ``records``;
registered in ``models.MODELS`` by the package entry.
"""

from __future__ import annotations

from dataclasses import dataclass

from .records import one_of


@dataclass(frozen=True)
class ProtectedItem:
    """One protected item as the person wrote it: a file, a folder or (built in only) a pattern; whether it exists and
    how many times an agent was refused it lately. ``built_in``: protected from install by the engine's own list (not
    removable here); ``enforced``: refused, not only flagged, in Audit mode — the person's own items while File Shield
    is on (with it off they read false and "Not protected while File Shield is off"), a built-in one flagged there and
    enforced from install whatever the switch; ``enforcement``: the words it is enforced by, as File Shield's card shows them."""

    item: str
    kind: str = one_of("file", "folder", "pattern")
    exists: bool = False
    hits: int = 0
    built_in: bool = False
    enforced: bool = False
    enforcement: str = ""


@dataclass(frozen=True)
class FileRefusal:
    """One refusal: when, what kind, the protected ``item`` and the ``path`` asked for, the ``route`` it was reached by,
    the agent, its tool and the decision, and the agent ``instance`` (and ``sub_agent``) it belongs to ("" unknown)."""

    at: float
    kind: str
    item: str
    path: str
    route: str = ""
    agent: str = ""
    tool: str = ""
    decision: str = ""
    instance: str = ""
    sub_agent: str = ""


@dataclass(frozen=True)
class FileChange:
    """One change the system protection helper saw: a file ``created``, ``modified``, ``removed``, ``renamed`` or
    ``changed``, or an access the OS sandbox ``denied``; under which protected ``item`` or watched folder (``scope``).
    ``cursor`` orders changes: read on from the last one. ``program`` is "" when the OS can not say."""

    cursor: str
    at: float
    path: str
    kind: str = one_of("created", "modified", "removed", "renamed", "changed", "denied")
    item: str
    scope: str = one_of("protected", "watched")
    program: str = ""


@dataclass(frozen=True)
class SandboxLayer:
    """One layer of the OS sandbox (Linux has several; macOS's one is not listed apart): enforced "yes" or "no", why."""

    layer: str
    enforced: str = one_of("yes", "no")
    note: str = ""


@dataclass(frozen=True)
class SandboxLaunch:
    """One way of starting an agent, and whether the sandbox's launchers reach it (``how``: the startup file, or why
    not)."""

    launch: str
    covered: bool = False
    how: str = ""


@dataclass(frozen=True)
class SandboxAgent:
    """One coding agent: its commands, whether it is picked for the sandbox and its launchers are in place, and how it
    is protected: ``protection`` is the level (in the sandbox, only its shells, or hooks only) a program branches on,
    ``protection_label`` its words as a page shows them, and ``protection_note`` says why."""

    id: str
    name: str
    commands: tuple[str, ...] = ()
    sandboxed: bool = False
    launcher: bool = False
    protection: str = one_of("sandboxed", "shells", "hooks", default="hooks")
    protection_label: str = ""
    protection_note: str = ""


@dataclass(frozen=True)
class SandboxApp:
    """One GUI editor Blackbox can open inside the sandbox, and whether it is installed."""

    id: str
    name: str
    installed: bool = False
    note: str = ""


@dataclass(frozen=True)
class SandboxStatus:
    """The OS sandbox: ``unavailable`` says why it can not run here ("" when it can); its layers, its profile's place,
    whether its launchers are first on PATH, the restart note, the agents, which ways of starting one it reaches, and
    the editors it can open."""

    unavailable: str = ""
    layers: tuple[SandboxLayer, ...] = ()
    profile: str = ""
    on_path: bool = False
    restart_note: str = ""
    agents: tuple[SandboxAgent, ...] = ()
    coverage: tuple[SandboxLaunch, ...] = ()
    apps: tuple[SandboxApp, ...] = ()


@dataclass(frozen=True)
class ProtectRequest:
    """One file or folder, written from ``~/`` or ``/`` (never the whole disk, the home folder or a system folder)."""

    path: str


@dataclass(frozen=True)
class OpenInSandbox:
    """A GUI editor to relaunch inside the sandbox: ``cursor`` or ``windsurf``."""

    app: str


@dataclass(frozen=True)
class SandboxOpened:
    """What File Shield says about the editor it opened."""

    message: str = ""


__all__ = ["FileChange", "FileRefusal", "OpenInSandbox", "ProtectRequest", "ProtectedItem", "SandboxAgent",
           "SandboxApp", "SandboxLaunch", "SandboxLayer", "SandboxOpened", "SandboxStatus"]
