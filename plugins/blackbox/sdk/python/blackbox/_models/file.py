"""The engine SDK's file screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/file_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping

from .._record import _Record


@dataclass(frozen=True)
class ProtectedItem(_Record):
    """One protected item as the person wrote it: a file, a folder or (built in only) a pattern; whether it exists and how many times an agent was refused it lately. ``built_in``: protected from install by the engine's own list (not removable here); ``enforced``: refused, not only flagged, in Audit mode — the person's own items while File Shield is on (with it off they read false and "Not protected while File Shield is off"), a built-in one flagged there and enforced from install whatever the switch; ``enforcement``: the words it is enforced by, as File Shield's card shows them."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"item", "kind"})

    item: str = ""
    kind: Literal["file", "folder", "pattern"] | str = ""
    exists: bool = False
    hits: int = 0
    built_in: bool = False
    enforced: bool = False
    enforcement: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FileRefusal(_Record):
    """One refusal: when, what kind, the protected ``item`` and the ``path`` asked for, the ``route`` it was reached by, the agent, its tool and the decision, and the agent ``instance`` (and ``sub_agent``) it belongs to ("" unknown)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"at", "kind", "item", "path"})

    at: float = 0.0
    kind: str = ""
    item: str = ""
    path: str = ""
    route: str = ''
    agent: str = ''
    tool: str = ''
    decision: str = ''
    instance: str = ''
    sub_agent: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FileChange(_Record):
    """One change the system protection helper saw: a file ``created``, ``modified``, ``removed``, ``renamed`` or ``changed``, or an access the OS sandbox ``denied``; under which protected ``item`` or watched folder (``scope``). ``cursor`` orders changes: read on from the last one. ``program`` is "" when the OS can not say."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"cursor", "at", "path", "kind", "item", "scope"})

    cursor: str = ""
    at: float = 0.0
    path: str = ""
    kind: Literal["created", "modified", "removed", "renamed", "changed", "denied"] | str = ""
    item: str = ""
    scope: Literal["protected", "watched"] | str = ""
    program: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SandboxLayer(_Record):
    """One layer of the OS sandbox (Linux has several; macOS's one is not listed apart): enforced "yes" or "no", why."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"layer", "enforced"})

    layer: str = ""
    enforced: Literal["yes", "no"] | str = ""
    note: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SandboxLaunch(_Record):
    """One way of starting an agent, and whether the sandbox's launchers reach it (``how``: the startup file, or why not)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"launch"})

    launch: str = ""
    covered: bool = False
    how: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SandboxAgent(_Record):
    """One coding agent: its commands, whether it is picked for the sandbox and its launchers are in place, and how it is protected: ``protection`` is the level (in the sandbox, only its shells, or hooks only) a program branches on, ``protection_label`` its words as a page shows them, and ``protection_note`` says why."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id", "name"})

    id: str = ""
    name: str = ""
    commands: tuple[str, ...] = ()
    sandboxed: bool = False
    launcher: bool = False
    protection: Literal["sandboxed", "shells", "hooks"] | str = 'hooks'
    protection_label: str = ''
    protection_note: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SandboxApp(_Record):
    """One GUI editor Blackbox can open inside the sandbox, and whether it is installed."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id", "name"})

    id: str = ""
    name: str = ""
    installed: bool = False
    note: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SandboxStatus(_Record):
    """The OS sandbox: ``unavailable`` says why it can not run here ("" when it can); its layers, its profile's place, whether its launchers are first on PATH, the restart note, the agents, which ways of starting one it reaches, and the editors it can open."""

    _NESTED: ClassVar[dict[str, type]] = {"layers": SandboxLayer, "agents": SandboxAgent, "coverage": SandboxLaunch, "apps": SandboxApp}

    unavailable: str = ''
    layers: tuple[SandboxLayer, ...] = ()
    profile: str = ''
    on_path: bool = False
    restart_note: str = ''
    agents: tuple[SandboxAgent, ...] = ()
    coverage: tuple[SandboxLaunch, ...] = ()
    apps: tuple[SandboxApp, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ProtectRequest(_Record):
    """One file or folder, written from ``~/`` or ``/`` (never the whole disk, the home folder or a system folder)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"path"})

    path: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class OpenInSandbox(_Record):
    """A GUI editor to relaunch inside the sandbox: ``cursor`` or ``windsurf``."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"app"})

    app: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SandboxOpened(_Record):
    """What File Shield says about the editor it opened."""

    message: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["FileChange", "FileRefusal", "OpenInSandbox", "ProtectRequest", "ProtectedItem", "SandboxAgent", "SandboxApp", "SandboxLaunch", "SandboxLayer", "SandboxOpened", "SandboxStatus"]
