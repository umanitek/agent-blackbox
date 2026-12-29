"""The engine SDK's exposure screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/network/exposure_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from ..._record import _Record


@dataclass(frozen=True)
class ProgramSignature(_Record):
    """Who signed a program: how (``apple``, ``app_store``, ``developer_id``, ``development``, ``invalid``, ``unsigned`` …), the signer and team, whether Apple notarised it, and its bundle id, app name and version."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"kind"})

    kind: str = ""
    signer: str = ''
    team: str = ''
    notarised: bool = False
    bundle_id: str = ''
    app_name: str = ''
    version: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ExposedListener(_Record):
    """A program listening for connections: protocol, address and port, the program and its process, the service the port is known as ("" none), how risky and why, who signed it (None: not read or none), since when (None: not known), whether it is Blackbox's own, and whether it claims to be Blackbox's without being it."""

    _NESTED: ClassVar[dict[str, type]] = {"signature": ProgramSignature}

    protocol: str = ''
    address: str = ''
    port: int = 0
    program: str = ''
    pid: int = 0
    service: str = ''
    risk: Literal["critical", "high", "medium", "checking", "low"] | str = 'checking'
    why: str = ''
    signature: Optional[ProgramSignature] = None
    first_seen: Optional[float] = None
    own: bool = False
    claims_own: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class StartupItem(_Record):
    """Something that starts by itself (a launch agent or daemon, a login item, a profile, a kernel extension …): its kind and that in words, its id and label, the program it runs, how risky and why, who signed it, when it was added (None: not known), whether it is Blackbox's own, and whether it claims to be without being it."""

    _NESTED: ClassVar[dict[str, type]] = {"signature": ProgramSignature}

    kind: str = ''
    kind_name: str = ''
    id: str = ''
    label: str = ''
    program: str = ''
    risk: Literal["critical", "high", "medium", "checking", "low"] | str = 'checking'
    why: str = ''
    signature: Optional[ProgramSignature] = None
    added_at: Optional[float] = None
    own: bool = False
    claims_own: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class TamperStatus(_Record):
    """The tamper look: whether it was checked; with DNS Shield on, whether the system still asks Blackbox's resolver (``dns_ok``; None unchecked); the DNS servers in use, proxies set, VPNs up, the firewall's state, and whether the tamper guard is on (None unchecked)."""

    checked: bool = False
    dns_shield: Optional[bool] = None
    dns_servers: tuple[str, ...] = ()
    dns_ok: Optional[bool] = None
    proxy: tuple[str, ...] = ()
    vpn_count: int = 0
    firewall: str = ''
    guard: Optional[bool] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ExposureView(_Record):
    """What is exposed on this machine, from the helper's latest system report: ``watching`` False when there is none (then nothing else is filled), when it was taken, the listeners, the startup items and the tamper look."""

    _NESTED: ClassVar[dict[str, type]] = {"listeners": ExposedListener, "startup": StartupItem, "tamper": TamperStatus}

    watching: bool = False
    updated_at: Optional[float] = None
    listeners: tuple[ExposedListener, ...] = ()
    startup: tuple[StartupItem, ...] = ()
    tamper: Optional[TamperStatus] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PostureCheck(_Record):
    """One posture check: its id and title, its status, why, the one-click fix that would set it right ("" none), the System Settings link where the person sets it, more detail, and its weight in the score."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    title: str = ''
    status: Literal["ok", "warn", "bad", "unknown"] | str = 'unknown'
    why: str = ''
    fix: str = ''
    settings: str = ''
    detail: str = ''
    weight: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PostureView(_Record):
    """How well this machine is set up, from the helper's latest system report: whether it is watched and checked, when, the score out of 100 (None when no check is known), each check, the fixes the person wants and those the helper applied."""

    _NESTED: ClassVar[dict[str, type]] = {"checks": PostureCheck}

    watching: bool = False
    checked: bool = False
    updated_at: Optional[float] = None
    score: Optional[int] = None
    checks: tuple[PostureCheck, ...] = ()
    wanted: tuple[str, ...] = ()
    applied: tuple[str, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PostureFix(_Record):
    """Ask for a one-click fix (``apply`` true: at once) or its undo (false: undoing a fix the person wanted waits for the person); the system protection helper applies it."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"fix"})

    fix: str = ""
    apply: bool = True
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PostureFixes(_Record):
    """The fixes the person wants now."""

    wanted: tuple[str, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class PostureRefreshRequested(_Record):
    """The helper was asked for a fresh posture look (``refresh``: the request's counter)."""

    refresh: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class TamperGuardChange(_Record):
    """Switch the tamper guard on (at once) or off (while it is on, that waits for the person)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"on"})

    on: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class TamperGuardState(_Record):
    """Whether the tamper guard is on."""

    on: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["ExposedListener", "ExposureView", "PostureCheck", "PostureFix", "PostureFixes", "PostureRefreshRequested", "PostureView", "ProgramSignature", "StartupItem", "TamperGuardChange", "TamperGuardState", "TamperStatus"]
