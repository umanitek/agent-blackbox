"""The public records of the Network Shield page (engine SDK A4, design §20; DEC-298), as Network Shield's front gives
them — every field and control the page shows, nothing it does not.

* The machine and its traffic (``SystemStatus``, ``NetworkTraffic`` and their parts) live in ``traffic_records``.
* ``PublicList`` — one public blocklist Network Shield reads, and whether its new size waits for the person.
* ``RemoteAccess`` (with ``BruteForce``, ``AutoBlock``, ``BlockedAddress``, ``FailedLogin``) — remote access to this
  machine, its lock and the automatic block; ``RemoteLock`` is what a remote write answers.
* The writes: ``SshSettingsChange``, ``SshKeyApproval``, ``SshKeyChoice``, ``SshKeyRemoval`` (and
  ``SshKeyRemovalRequested``), ``ListSizeAcceptance``, ``RemoteSettingsChange``, ``AddressUnblock``, ``Freeze``, ``Unfreeze``.

Every one is the OWNER's: user names, key fingerprints, remote addresses and program names are the person's. None
carries a key's public text, a file path or a command. Standard library only, like ``records``; registered in
``models.MODELS`` by the package entry. The SSH access view's parts live beside ``SshAccessStatus`` in ``shield_records``
(a record nests only records of its own client part).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Optional

from ..records import one_of


@dataclass(frozen=True)
class EnforcerStatus:
    """The system protection helper as it last reported (each protection ``*_active`` only while the person's settings want
    it AND a fresh report says it is in effect, never a saved flag): installed, running, DNS Shield, the firewall,
    the cut, SSH lockdown and the remote lock in force; why a protection is not applied (``errors``: protection ->
    the helper's words); whether pf is really enabled and the resolver answers (None: the helper did not say);
    connections cut in all; when it reported (None: never); and its counts: DNS queries, firewall drops and names
    refused in all."""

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


@dataclass(frozen=True)
class GraphState:
    """The threat graph as Network Shield uses it: ``ready`` (lists in hand and the graph answering), ``reachable``
    (None: not asked yet), ``loading`` (no lists yet), ``keeping_last_lists`` (the graph does not answer, so the lists
    last applied stay), ``syncing``, ``complete`` (the whole graph read), and how many domains and addresses it lists."""

    ready: bool = False
    reachable: Optional[bool] = None
    loading: bool = False
    keeping_last_lists: bool = False
    syncing: bool = False
    complete: bool = False
    domains: int = 0
    ips: int = 0


@dataclass(frozen=True)
class BlockedName:
    """A name the helper refused: the name, which list refused it (``verified``, the public ``lists``, the person's
    ``block``), how many times, and when (the latest)."""

    domain: str
    list: str = ""
    count: int = 0
    at: float = 0.0


@dataclass(frozen=True)
class NetworkAlert:
    """One of the shield's alerts (SSH and login files, remote access, the system watch): its kind, when, how serious,
    one sentence, and a title ("" none)."""

    kind: str
    at: float = 0.0
    severity: str = one_of("info", "low", "medium", "high", "critical", default="info")
    text: str = ""
    title: str = ""


@dataclass(frozen=True)
class NetworkOverview:
    """The Network Shield page's top: the protections in force, whether it blocks, whether the system protection helper
    is installed and an add-on is registered, the enforcer, the threat graph's state, the busiest refused names and
    the latest alerts. The shield's settings are ``shields.settings``'s."""

    protections: tuple[str, ...] = ()
    blocking: bool = False
    helper: bool = False
    addons: bool = False
    enforcer: EnforcerStatus = field(default_factory=EnforcerStatus)
    graph: GraphState = field(default_factory=GraphState)
    top_blocked: tuple[BlockedName, ...] = ()
    alerts: tuple[NetworkAlert, ...] = ()


@dataclass(frozen=True)
class PublicList:
    """One public blocklist: its id and name, how many names it holds, its ``problem`` ("" none), ``refused``: why its
    newest download was not taken, beside the copy in use ("" none; a new size the person may accept), and the date
    of the copy in use."""

    id: str
    name: str = ""
    names: int = 0
    problem: str = ""
    refused: str = ""
    copy_date: str = ""


@dataclass(frozen=True)
class BruteForce:
    """The automatic block of addresses that fail to log in: on or off, after how many failures within how many
    minutes, for how many minutes."""

    enabled: bool = False
    failures: int = 0
    window_minutes: int = 0
    block_minutes: int = 0


@dataclass(frozen=True)
class AutoBlock:
    """Whether the automatic block is in force now, and ``because`` of what (``ssh-access``: SSH access's level puts it
    in force, so it can not be switched off here)."""

    in_force: bool = False
    because: str = ""


@dataclass(frozen=True)
class BlockedAddress:
    """One address blocked from logging in: which, why, and until when (seconds since the epoch: every block has an end)."""

    ip: str
    reason: str = ""
    until: float = 0.0


@dataclass(frozen=True)
class FailedLogin:
    """One address that failed to log in lately: how many times, as which users, and when last."""

    ip: str
    count: int = 0
    users: tuple[str, ...] = ()
    last: float = 0.0


@dataclass(frozen=True)
class RemoteWho:
    """Who a remote session comes from: its address, and the names this machine knows for it (its Tailscale name,
    its host name; "" when none)."""

    ip: str
    tailscale_name: str = ""
    host: str = ""


@dataclass(frozen=True)
class RemoteProcess:
    """A process running in a remote session: its process id, its name and its executable's path (never its
    arguments)."""

    pid: int
    name: str = ""
    path: str = ""


@dataclass(frozen=True)
class RemoteSession:
    """One remote session into this machine now: its id (what ``end_session`` names), how it came in (``how``:
    ssh, tailscale-ssh, screen-sharing, remote-desktop, smb, remote-apple-events) and that in words, how it logged in,
    the key it used, the user, the remote address and port, this machine's port, the session's process, when it
    started (unix seconds), how long it has run (seconds), who it is, and the processes in it."""

    id: str
    how: str = ""
    how_label: str = ""
    method: str = ""
    fingerprint: str = ""
    user: str = ""
    remote_ip: str = ""
    remote_port: int = 0
    local_port: int = 0
    pid: int = 0
    started: float = 0.0
    duration: int = 0
    who: Optional[RemoteWho] = None
    processes: tuple[RemoteProcess, ...] = ()


@dataclass(frozen=True)
class RemoteAlert:
    """One recent remote-access event: its kind, when, how serious, one sentence, and the address it names ("" none)."""

    kind: str
    at: float = 0.0
    severity: str = one_of("info", "low", "medium", "high", "critical", default="info")
    text: str = ""
    remote_ip: str = ""


@dataclass(frozen=True)
class RemoteService:
    """One way into this machine the system can switch on (Remote Login, Screen Sharing …): its id, its name, on or off."""

    id: str
    label: str = ""
    on: bool = False


@dataclass(frozen=True)
class RemoteTool:
    """A remote-control app (TeamViewer, AnyDesk …) or a tunnel (ngrok, an SSH port forward …) found running: its id
    and name, which it is, its processes, whether it holds a connection or listens now, and the local ports it listens
    on (a forward's)."""

    id: str
    name: str = ""
    kind: str = one_of("app", "tunnel", default="app")
    pids: tuple[int, ...] = ()
    active: bool = False
    ports: tuple[int, ...] = ()


@dataclass(frozen=True)
class RemoteAccess:
    """Remote access to this machine: whether the helper reports it (``watching``), whether remote access is locked
    (``lock``, the saved setting) and whether that lock is in force now (``lock_active``, as the helper measured it),
    why a saved lock can not be in force (``lock_error``; "" while the helper has only not taken it yet),
    the automatic block (its settings and whether it is in force), the addresses it blocked and the failed logins; the
    live sessions, the recent alerts, the failed logins per minute over the last half hour (oldest first), the remote
    services, and the remote-control apps and tunnels running. ``listed_kinds`` are the kinds of session (``how``) the
    helper lists on this system: any other may be open and not shown. ``endable_kinds`` are those ``end_session`` can
    end here (none on Linux: block the address instead)."""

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
    lock_error: str = ""


@dataclass(frozen=True)
class RemoteLock:
    """What a remote write answers: the lock, the automatic block's settings and the blocked addresses."""

    lock: bool = False
    brute_force: BruteForce = field(default_factory=BruteForce)
    blocked: tuple[BlockedAddress, ...] = ()


# -- the page's writes ----------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class SshSettingsChange:
    """Set SSH access's ``level`` (lowering it waits for the person) and/or remove stored approvals that are not in
    force, by their ``text`` (at once)."""

    level: Optional[str] = None
    remove_unreadable: tuple[str, ...] = ()


@dataclass(frozen=True)
class SshKeyApproval:
    """Approve the key with this fingerprint for these users, with a label the person gives it (that waits for the
    person; "" lets the shield label it with the key's comment)."""

    fingerprint: str
    users: tuple[str, ...] = ()
    label: str = ""


@dataclass(frozen=True)
class SshKeyChoice:
    """One key, by its SHA256 fingerprint (an unapproval applies at once)."""

    fingerprint: str


@dataclass(frozen=True)
class SshKeyRemoval:
    """Remove this key from this user's authorized-keys file (the helper does it)."""

    user: str
    fingerprint: str


@dataclass(frozen=True)
class SshKeyRemovalRequested:
    """A removal was handed to the system protection helper (read SSH access again to see it gone)."""

    requested: bool = True


@dataclass(frozen=True)
class ListSizeAcceptance:
    """Accept a public list's new size (that waits for the person); answers every list."""

    list: str


@dataclass(frozen=True)
class RemoteSettingsChange:
    """Lock or unlock remote access, switch the automatic block on or off, and/or set its rules: how many failed logins
    (``brute_force_failures``, 3 to 50) within how many minutes (``brute_force_window_minutes``, 1 to 120) block an
    address for how long (``brute_force_block_minutes``, 5 to 10080). Unlocking, switching it off and any looser rule
    (more failures, a shorter window, a shorter block) wait for the person; the rest apply at once."""

    lock: Optional[bool] = None
    brute_force_enabled: Optional[bool] = None
    brute_force_failures: Optional[int] = None
    brute_force_window_minutes: Optional[int] = None
    brute_force_block_minutes: Optional[int] = None


@dataclass(frozen=True)
class SessionEnd:
    """End a live remote session (its ``RemoteSession.id``); the system protection helper ends it."""

    session_id: str


@dataclass(frozen=True)
class SessionEndRequested:
    """The helper was asked to end this session."""

    requested: bool = True
    session_id: str = ""


@dataclass(frozen=True)
class AddressBlock:
    """Refuse an address inbound for *minutes* (5 to 10080; 60 when not given): applies at once (it only protects
    more). Never this machine's own address."""

    ip: str
    minutes: int = 60


@dataclass(frozen=True)
class AddressUnblock:
    """Unblock one address (that waits for the person)."""

    ip: str


@dataclass(frozen=True)
class Freeze:
    """Freeze this machine now, at the trusted level: only approved SSH keys and the organisation's addresses stay
    reachable, and the person can lift it themselves (``shields.network.unfreeze``, which waits for them). *reason* is
    shown with the freeze ("" says it was frozen by the person); *auto_release_seconds* lifts it by itself after that
    long (0 never). A full freeze, which only the organisation can lift, is never a client's."""

    reason: str = ""
    auto_release_seconds: int = 0


@dataclass(frozen=True)
class Unfreeze:
    """Lift this machine's freeze: ``local`` (the person's own yes), ``code`` with the organisation's
    ``release_code``, or ``organisation`` with its signed release (``signature_hex``, an ed25519 signature, and the
    ``command_id``, ``expires_at`` and ``machine_id`` it is bound to). Lifting a freeze in force waits for the person;
    the held approval never keeps the release code."""

    by: str = one_of("local", "code", "organisation", default="local")
    release_code: str = ""
    signature_hex: str = ""
    command_id: str = ""
    expires_at: int = 0
    machine_id: str = ""


__all__ = ["AddressBlock", "AddressUnblock", "AutoBlock", "BlockedAddress", "BlockedName", "BruteForce",
           "EnforcerStatus", "FailedLogin", "Freeze", "GraphState", "ListSizeAcceptance", "NetworkAlert",
           "NetworkOverview", "PublicList", "RemoteAccess", "RemoteAlert", "RemoteLock", "RemoteProcess",
           "RemoteService", "RemoteSession", "RemoteSettingsChange", "RemoteTool", "RemoteWho", "SessionEnd",
           "SessionEndRequested", "SshKeyApproval", "SshKeyChoice", "SshKeyRemoval", "SshKeyRemovalRequested",
           "SshSettingsChange", "Unfreeze"]
