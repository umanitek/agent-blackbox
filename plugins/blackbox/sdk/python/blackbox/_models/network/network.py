"""The engine SDK's network screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/network/network_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from ..._record import _Record


@dataclass(frozen=True)
class PublicList(_Record):
    """One public blocklist: its id and name, how many names it holds, its ``problem`` ("" none), ``refused``: why its newest download was not taken, beside the copy in use ("" none; a new size the person may accept), and the date of the copy in use."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    name: str = ''
    names: int = 0
    problem: str = ''
    refused: str = ''
    copy_date: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class BruteForce(_Record):
    """The automatic block of addresses that fail to log in: on or off, after how many failures within how many minutes, for how many minutes."""

    enabled: bool = False
    failures: int = 0
    window_minutes: int = 0
    block_minutes: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AutoBlock(_Record):
    """Whether the automatic block is in force now, and ``because`` of what (``ssh-access``: SSH access's level puts it in force, so it can not be switched off here)."""

    in_force: bool = False
    because: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class BlockedAddress(_Record):
    """One address blocked from logging in: which, why, and until when (seconds since the epoch: every block has an end)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"ip"})

    ip: str = ""
    reason: str = ''
    until: float = 0.0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class FailedLogin(_Record):
    """One address that failed to log in lately: how many times, as which users, and when last."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"ip"})

    ip: str = ""
    count: int = 0
    users: tuple[str, ...] = ()
    last: float = 0.0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class EnforcerStatus(_Record):
    """The system protection helper as it last reported (each protection ``*_active`` only while the person's settings want it AND a fresh report says it is in effect, never a saved flag): installed, running, DNS Shield, the firewall, the cut, SSH lockdown and the remote lock in force; why a protection is not applied (``errors``: protection -> the helper's words); whether pf is really enabled and the resolver answers (None: the helper did not say); connections cut in all; when it reported (None: never); and its counts: DNS queries, firewall drops and names refused in all."""

    installed: bool = False
    running: bool = False
    dns_active: bool = False
    firewall_active: bool = False
    cut_active: bool = False
    ssh_lockdown_active: bool = False
    remote_lock_active: bool = False
    errors: Mapping[str, str] = field(default_factory=dict)
    pf_enabled: Optional[bool] = None
    resolver_ok: Optional[bool] = None
    cut_total: int = 0
    reported_at: Optional[float] = None
    queries: int = 0
    firewall_dropped: int = 0
    blocked_total: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class GraphState(_Record):
    """The threat graph as Network Shield uses it: ``ready`` (lists in hand and the graph answering), ``reachable`` (None: not asked yet), ``loading`` (no lists yet), ``keeping_last_lists`` (the graph does not answer, so the lists last applied stay), ``syncing``, ``complete`` (the whole graph read), and how many domains and addresses it lists."""

    ready: bool = False
    reachable: Optional[bool] = None
    loading: bool = False
    keeping_last_lists: bool = False
    syncing: bool = False
    complete: bool = False
    domains: int = 0
    ips: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class BlockedName(_Record):
    """A name the helper refused: the name, which list refused it (``verified``, the public ``lists``, the person's ``block``), how many times, and when (the latest)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"domain"})

    domain: str = ""
    list: str = ''
    count: int = 0
    at: float = 0.0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NetworkAlert(_Record):
    """One of the shield's alerts (SSH and login files, remote access, the system watch): its kind, when, how serious, one sentence, and a title ("" none)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"kind"})

    kind: str = ""
    at: float = 0.0
    severity: Literal["info", "low", "medium", "high", "critical"] | str = 'info'
    text: str = ''
    title: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class NetworkOverview(_Record):
    """The Network Shield page's top: the protections in force, whether it blocks, whether the system protection helper is installed and an add-on is registered, the enforcer, the threat graph's state, the busiest refused names and the latest alerts. The shield's settings are ``shields.settings``'s."""

    _NESTED: ClassVar[dict[str, type]] = {"enforcer": EnforcerStatus, "graph": GraphState, "top_blocked": BlockedName, "alerts": NetworkAlert}

    protections: tuple[str, ...] = ()
    blocking: bool = False
    helper: bool = False
    addons: bool = False
    enforcer: EnforcerStatus = field(default_factory=EnforcerStatus)
    graph: GraphState = field(default_factory=GraphState)
    top_blocked: tuple[BlockedName, ...] = ()
    alerts: tuple[NetworkAlert, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteWho(_Record):
    """Who a remote session comes from: its address, and the names this machine knows for it (its Tailscale name, its host name; "" when none)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"ip"})

    ip: str = ""
    tailscale_name: str = ''
    host: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteProcess(_Record):
    """A process running in a remote session: its process id, its name and its executable's path (never its arguments)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"pid"})

    pid: int = 0
    name: str = ''
    path: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteSession(_Record):
    """One remote session into this machine now: its id (what ``end_session`` names), how it came in (``how``: ssh, tailscale-ssh, screen-sharing, remote-desktop, smb, remote-apple-events) and that in words, how it logged in, the key it used, the user, the remote address and port, this machine's port, the session's process, when it started (unix seconds), how long it has run (seconds), who it is, and the processes in it."""

    _NESTED: ClassVar[dict[str, type]] = {"who": RemoteWho, "processes": RemoteProcess}

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    how: str = ''
    how_label: str = ''
    method: str = ''
    fingerprint: str = ''
    user: str = ''
    remote_ip: str = ''
    remote_port: int = 0
    local_port: int = 0
    pid: int = 0
    started: float = 0.0
    duration: int = 0
    who: Optional[RemoteWho] = None
    processes: tuple[RemoteProcess, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteAlert(_Record):
    """One recent remote-access event: its kind, when, how serious, one sentence, and the address it names ("" none)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"kind"})

    kind: str = ""
    at: float = 0.0
    severity: Literal["info", "low", "medium", "high", "critical"] | str = 'info'
    text: str = ''
    remote_ip: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteService(_Record):
    """One way into this machine the system can switch on (Remote Login, Screen Sharing …): its id, its name, on or off."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    label: str = ''
    on: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteTool(_Record):
    """A remote-control app (TeamViewer, AnyDesk …) or a tunnel (ngrok, an SSH port forward …) found running: its id and name, which it is, its processes, whether it holds a connection or listens now, and the local ports it listens on (a forward's)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"id"})

    id: str = ""
    name: str = ''
    kind: Literal["app", "tunnel"] | str = 'app'
    pids: tuple[int, ...] = ()
    active: bool = False
    ports: tuple[int, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteAccess(_Record):
    """Remote access to this machine: whether the helper reports it (``watching``), whether remote access is locked (``lock``, the saved setting) and whether that lock is in force now (``lock_active``, as the helper measured it), why a saved lock can not be in force (``lock_error``; "" while the helper has only not taken it yet), the automatic block (its settings and whether it is in force), the addresses it blocked and the failed logins; the live sessions, the recent alerts, the failed logins per minute over the last half hour (oldest first), the remote services, and the remote-control apps and tunnels running. ``listed_kinds`` are the kinds of session (``how``) the helper lists on this system: any other may be open and not shown. ``endable_kinds`` are those ``end_session`` can end here (none on Linux: block the address instead)."""

    _NESTED: ClassVar[dict[str, type]] = {"brute_force": BruteForce, "auto_block": AutoBlock, "blocked": BlockedAddress, "failed_logins": FailedLogin, "sessions": RemoteSession, "recent": RemoteAlert, "services": RemoteService, "apps": RemoteTool, "tunnels": RemoteTool}

    watching: bool = False
    lock: bool = False
    lock_active: bool = False
    brute_force: BruteForce = field(default_factory=BruteForce)
    auto_block: AutoBlock = field(default_factory=AutoBlock)
    blocked: tuple[BlockedAddress, ...] = ()
    failed_logins: tuple[FailedLogin, ...] = ()
    sessions: tuple[RemoteSession, ...] = ()
    recent: tuple[RemoteAlert, ...] = ()
    failed_timeline: tuple[int, ...] = ()
    services: tuple[RemoteService, ...] = ()
    apps: tuple[RemoteTool, ...] = ()
    tunnels: tuple[RemoteTool, ...] = ()
    listed_kinds: tuple[str, ...] = ()
    endable_kinds: tuple[str, ...] = ()
    lock_error: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteLock(_Record):
    """What a remote write answers: the lock, the automatic block's settings and the blocked addresses."""

    _NESTED: ClassVar[dict[str, type]] = {"brute_force": BruteForce, "blocked": BlockedAddress}

    lock: bool = False
    brute_force: BruteForce = field(default_factory=BruteForce)
    blocked: tuple[BlockedAddress, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SessionEnd(_Record):
    """End a live remote session (its ``RemoteSession.id``); the system protection helper ends it."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"session_id"})

    session_id: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SessionEndRequested(_Record):
    """The helper was asked to end this session."""

    requested: bool = True
    session_id: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AddressBlock(_Record):
    """Refuse an address inbound for *minutes* (5 to 10080; 60 when not given): applies at once (it only protects more). Never this machine's own address."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"ip"})

    ip: str = ""
    minutes: int = 60
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshSettingsChange(_Record):
    """Set SSH access's ``level`` (lowering it waits for the person) and/or remove stored approvals that are not in force, by their ``text`` (at once)."""

    level: Optional[str] = None
    remove_unreadable: tuple[str, ...] = ()
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshKeyApproval(_Record):
    """Approve the key with this fingerprint for these users, with a label the person gives it (that waits for the person; "" lets the shield label it with the key's comment)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"fingerprint"})

    fingerprint: str = ""
    users: tuple[str, ...] = ()
    label: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshKeyChoice(_Record):
    """One key, by its SHA256 fingerprint (an unapproval applies at once)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"fingerprint"})

    fingerprint: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshKeyRemoval(_Record):
    """Remove this key from this user's authorized-keys file (the helper does it)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"user", "fingerprint"})

    user: str = ""
    fingerprint: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class SshKeyRemovalRequested(_Record):
    """A removal was handed to the system protection helper (read SSH access again to see it gone)."""

    requested: bool = True
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ListSizeAcceptance(_Record):
    """Accept a public list's new size (that waits for the person); answers every list."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"list"})

    list: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class RemoteSettingsChange(_Record):
    """Lock or unlock remote access, switch the automatic block on or off, and/or set its rules: how many failed logins (``brute_force_failures``, 3 to 50) within how many minutes (``brute_force_window_minutes``, 1 to 120) block an address for how long (``brute_force_block_minutes``, 5 to 10080). Unlocking, switching it off and any looser rule (more failures, a shorter window, a shorter block) wait for the person; the rest apply at once."""

    lock: Optional[bool] = None
    brute_force_enabled: Optional[bool] = None
    brute_force_failures: Optional[int] = None
    brute_force_window_minutes: Optional[int] = None
    brute_force_block_minutes: Optional[int] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class AddressUnblock(_Record):
    """Unblock one address (that waits for the person)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"ip"})

    ip: str = ""
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Freeze(_Record):
    """Freeze this machine now, at the trusted level: only approved SSH keys and the organisation's addresses stay reachable, and the person can lift it themselves (``shields.network.unfreeze``, which waits for them). *reason* is shown with the freeze ("" says it was frozen by the person); *auto_release_seconds* lifts it by itself after that long (0 never). A full freeze, which only the organisation can lift, is never a client's."""

    reason: str = ''
    auto_release_seconds: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class Unfreeze(_Record):
    """Lift this machine's freeze: ``local`` (the person's own yes), ``code`` with the organisation's ``release_code``, or ``organisation`` with its signed release (``signature_hex``, an ed25519 signature, and the ``command_id``, ``expires_at`` and ``machine_id`` it is bound to). Lifting a freeze in force waits for the person; the held approval never keeps the release code."""

    by: Literal["local", "code", "organisation"] | str = 'local'
    release_code: str = ''
    signature_hex: str = ''
    command_id: str = ''
    expires_at: int = 0
    machine_id: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["AddressBlock", "AddressUnblock", "AutoBlock", "BlockedAddress", "BlockedName", "BruteForce", "EnforcerStatus", "FailedLogin", "Freeze", "GraphState", "ListSizeAcceptance", "NetworkAlert", "NetworkOverview", "PublicList", "RemoteAccess", "RemoteAlert", "RemoteLock", "RemoteProcess", "RemoteService", "RemoteSession", "RemoteSettingsChange", "RemoteTool", "RemoteWho", "SessionEnd", "SessionEndRequested", "SshKeyApproval", "SshKeyChoice", "SshKeyRemoval", "SshKeyRemovalRequested", "SshSettingsChange", "Unfreeze"]
