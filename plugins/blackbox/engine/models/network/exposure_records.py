"""The engine SDK's records of what is exposed on this machine and how well it is set up (Network Shield's Exposure
and Posture views; a part of :mod:`engine.models`): what listens for connections, what starts by itself, the tamper
look, the posture checks and the changes to them (a fix, a fresh look, the tamper guard). Every one is the
OWNER's: program paths and process ids are the person's. Import them from ``engine.models``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ..choices import one_of

#: How risky a listener or a startup item is (``checking``: its signature is still being read).
RISKS = ("critical", "high", "medium", "checking", "low")


@dataclass(frozen=True)
class ProgramSignature:
    """Who signed a program: how (``apple``, ``app_store``, ``developer_id``, ``development``, ``invalid``,
    ``unsigned`` …), the signer and team, whether Apple notarised it, and its bundle id, app name and version."""

    kind: str
    signer: str = ""
    team: str = ""
    notarised: bool = False
    bundle_id: str = ""
    app_name: str = ""
    version: str = ""


@dataclass(frozen=True)
class ExposedListener:
    """A program listening for connections: protocol, address and port, the program and its process, the service the
    port is known as ("" none), how risky and why, who signed it (None: not read or none), since when (None: not
    known), whether it is Blackbox's own, and whether it claims to be Blackbox's without being it."""

    protocol: str = ""
    address: str = ""
    port: int = 0
    program: str = ""
    pid: int = 0
    service: str = ""
    risk: str = one_of(*RISKS, default="checking")
    why: str = ""
    signature: Optional[ProgramSignature] = None
    first_seen: Optional[float] = None
    own: bool = False
    claims_own: bool = False


@dataclass(frozen=True)
class StartupItem:
    """Something that starts by itself (a launch agent or daemon, a login item, a profile, a kernel extension …): its
    kind and that in words, its id and label, the program it runs, how risky and why, who signed it, when it was
    added (None: not known), whether it is Blackbox's own, and whether it claims to be without being it."""

    kind: str = ""
    kind_name: str = ""
    id: str = ""
    label: str = ""
    program: str = ""
    risk: str = one_of(*RISKS, default="checking")
    why: str = ""
    signature: Optional[ProgramSignature] = None
    added_at: Optional[float] = None
    own: bool = False
    claims_own: bool = False


@dataclass(frozen=True)
class TamperStatus:
    """The tamper look: whether it was checked; with DNS Shield on, whether the system still asks Blackbox's resolver
    (``dns_ok``; None unchecked); the DNS servers in use, proxies set, VPNs up, the firewall's state, and whether the
    tamper guard is on (None unchecked)."""

    checked: bool = False
    dns_shield: Optional[bool] = None
    dns_servers: tuple[str, ...] = ()
    dns_ok: Optional[bool] = None
    proxy: tuple[str, ...] = ()
    vpn_count: int = 0
    firewall: str = ""
    guard: Optional[bool] = None


@dataclass(frozen=True)
class ExposureView:
    """What is exposed on this machine, from the helper's latest system report: ``watching`` False when there is none
    (then nothing else is filled), when it was taken, the listeners, the startup items and the tamper look."""

    watching: bool = False
    updated_at: Optional[float] = None
    listeners: tuple[ExposedListener, ...] = ()
    startup: tuple[StartupItem, ...] = ()
    tamper: Optional[TamperStatus] = None


@dataclass(frozen=True)
class PostureCheck:
    """One posture check: its id and title, its status, why, the one-click fix that would set it right ("" none), the
    System Settings link where the person sets it, more detail, and its weight in the score."""

    id: str
    title: str = ""
    status: str = one_of("ok", "warn", "bad", "unknown", default="unknown")
    why: str = ""
    fix: str = ""
    settings: str = ""
    detail: str = ""
    weight: int = 0


@dataclass(frozen=True)
class PostureView:
    """How well this machine is set up, from the helper's latest system report: whether it is watched and checked,
    when, the score out of 100 (None when no check is known), each check, the fixes the person wants and those the
    helper applied."""

    watching: bool = False
    checked: bool = False
    updated_at: Optional[float] = None
    score: Optional[int] = None
    checks: tuple[PostureCheck, ...] = ()
    wanted: tuple[str, ...] = ()
    applied: tuple[str, ...] = ()


@dataclass(frozen=True)
class PostureFix:
    """Ask for a one-click fix (``apply`` true: at once) or its undo (false: undoing a fix the person wanted waits for
    the person); the system protection helper applies it."""

    fix: str
    apply: bool = True


@dataclass(frozen=True)
class PostureFixes:
    """The fixes the person wants now."""

    wanted: tuple[str, ...] = ()


@dataclass(frozen=True)
class PostureRefreshRequested:
    """The helper was asked for a fresh posture look (``refresh``: the request's counter)."""

    refresh: int = 0


@dataclass(frozen=True)
class TamperGuardChange:
    """Switch the tamper guard on (at once) or off (while it is on, that waits for the person)."""

    on: bool


@dataclass(frozen=True)
class TamperGuardState:
    """Whether the tamper guard is on."""

    on: bool = False


__all__ = ["RISKS", "ExposedListener", "ExposureView", "PostureCheck", "PostureFix", "PostureFixes",
           "PostureRefreshRequested", "PostureView", "ProgramSignature", "StartupItem", "TamperGuardChange",
           "TamperGuardState", "TamperStatus"]
