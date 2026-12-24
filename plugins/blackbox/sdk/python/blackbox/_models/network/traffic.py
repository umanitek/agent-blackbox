"""The engine SDK's traffic screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/network/traffic_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from ..._record import _Record


@dataclass(frozen=True)
class AddressInfo(_Record):
    """What this machine knows of one address it talks to: the name DNS Shield saw it looked up as (``domain``, "" when no lookup named it), when (``seen_at``, None when never), where that came from (``source``: "dns-shield" or ""), and its ``country`` and ``network``: always "unknown" (no source, and asking an outside service would tell it which addresses this machine talks to)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"ip"})

    ip: str = ""
    domain: str = ''
    seen_at: Optional[float] = None
    source: str = ''
    country: str = 'unknown'
    network: str = 'unknown'
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class DiskUse(_Record):
    """One mounted disk: where it is mounted, how full it is (percent), and its size, used and free space (bytes)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"mount"})

    mount: str = ""
    percent: float = 0.0
    total: int = 0
    used: int = 0
    free: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class MemoryUse(_Record):
    """Memory in detail (bytes): all of it, what is available, used, wired, active, inactive and free (0 where this system does not say), and swap: its size, what is used and that in percent."""

    total: int = 0
    available: int = 0
    used: int = 0
    wired: int = 0
    active: int = 0
    inactive: int = 0
    free: int = 0
    swap_total: int = 0
    swap_used: int = 0
    swap_percent: float = 0.0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NetworkInterface(_Record):
    """One network interface: its name, whether it is up, its speed (Mb/s, 0 unknown), whether it is the loopback, its bytes and packets in and out since boot, errors and drops, and its bytes per second now."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"name"})

    name: str = ""
    up: bool = False
    speed_mbps: int = 0
    loopback: bool = False
    bytes_in: int = 0
    bytes_out: int = 0
    packets_in: int = 0
    packets_out: int = 0
    errors: int = 0
    drops: int = 0
    rate_in: int = 0
    rate_out: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Battery(_Record):
    """The battery: how full (percent), whether it is plugged in, and the seconds left (None when it can not tell)."""

    percent: float = 0.0
    plugged: bool = False
    seconds_left: Optional[int] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SystemStatus(_Record):
    """The machine now: CPU use (percent; per core, the load averages, logical and physical cores), memory use (percent, and in detail), its disks, the disks' read and write bytes per second, the network interfaces, how many processes run, the battery (None without one), and how long it has been up (seconds)."""

    _NESTED: ClassVar[dict[str, type]] = {"disks": DiskUse, "memory": MemoryUse, "interfaces": NetworkInterface, "battery": Battery}

    taken_at: float = 0.0
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    disks: tuple[DiskUse, ...] = ()
    uptime_seconds: float = 0.0
    cpu_cores: tuple[float, ...] = ()
    cpu_load: tuple[float, ...] = ()
    cpu_logical: int = 0
    cpu_physical: int = 0
    memory: MemoryUse = field(default_factory=MemoryUse)
    disk_read_rate: int = 0
    disk_write_rate: int = 0
    interfaces: tuple[NetworkInterface, ...] = ()
    processes: int = 0
    battery: Optional[Battery] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AppConnection(_Record):
    """One open connection of a program: ``local`` for this machine talking to itself (127.0.0.0/8, ::1); the remote address and port; ``in`` when the remote side opened it; ``threat`` names the verified graph's listing of the remote address ("" none); its protocol, bytes and bytes per second; whether the Threat Firewall drops it (``dropped``) and whether the helper cut it in the last ten minutes (``cut``)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"remote_ip"})

    remote_ip: str = ""
    remote_port: int = 0
    direction: Literal["out", "in"] | str = 'out'
    local: bool = False
    threat: str = ''
    protocol: str = ''
    bytes_in: int = 0
    bytes_out: int = 0
    rate_in: int = 0
    rate_out: int = 0
    dropped: bool = False
    cut: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AppTraffic(_Record):
    """One program with open connections: its name, the AI agent it belongs to ("" none), its process, whether it is Blackbox's own, its bytes and bytes per second (internet; loopback apart), and its connections."""

    _NESTED: ClassVar[dict[str, type]] = {"connections": AppConnection}

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"name"})

    name: str = ""
    agent: str = ''
    connections: tuple[AppConnection, ...] = ()
    pid: int = 0
    blackbox: bool = False
    bytes_in: int = 0
    bytes_out: int = 0
    rate_in: int = 0
    rate_out: int = 0
    local_rate_in: int = 0
    local_rate_out: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NetworkTraffic(_Record):
    """Which programs talk to the internet now: bytes per second in and out (internet, then loopback), each program, and how many connections reach a listed address (``threats``). ``available`` False with ``reason`` when the system can not be read (then nothing else is filled)."""

    _NESTED: ClassVar[dict[str, type]] = {"apps": AppTraffic}

    taken_at: float = 0.0
    available: bool = True
    reason: str = ''
    rate_in: int = 0
    rate_out: int = 0
    local_rate_in: int = 0
    local_rate_out: int = 0
    apps: tuple[AppTraffic, ...] = ()
    threats: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["AddressInfo", "AppConnection", "AppTraffic", "Battery", "DiskUse", "MemoryUse", "NetworkInterface", "NetworkTraffic", "SystemStatus"]
