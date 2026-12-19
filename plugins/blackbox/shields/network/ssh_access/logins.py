"""Who can log in, and who is in: the keys the root helper found (:func:`inventory`) and the live
SSH sessions into and out of this machine (:func:`sessions`), each judged against the approved
list in force (:func:`..organisation.effective`). Read-only: nothing here changes the system.

Approval rules (one place, :func:`approves`):

* a key is approved when an approved ``key`` entry has its fingerprint and, when the entry names
  users, the account is one of them, and, when it names sources, the address is in one of them;
* a certificate login is approved when its certificate authority is an approved ``authority``
  entry (same user and source rules);
* a password or keyboard-interactive login is never approved; a session sshd logged no key for
  is "could not tell" (None), never approved.

Usage::

    inventory()     # Inventory(keys=(KeyEntry(...), ...), read_at=…, complete=True, reason="")
    sessions()      # (Session(direction="in", ...), Session(direction="out", ...))
"""

from __future__ import annotations

import ipaddress
import getpass
import time
from typing import Any, Iterable, Mapping, Optional

import psutil

from ..monitor import nettop, remote_access
from .model import ApprovedEntry, Effective, Inventory, KeyEntry, Session
from .organisation import effective
from .report_part import inventory_part

NOT_REPORTED = "the system protection helper has not reported the keys yet"
SSH_HOWS = ("ssh", "tailscale-ssh")
#: Programs whose outgoing connections are SSH sessions.
SSH_CLIENTS = frozenset({"ssh", "autossh", "sftp", "scp", "mosh-client"})
PASSWORD_METHODS = ("password", "keyboard-interactive")


def _from(address: str, sources: tuple[str, ...]) -> bool:
    if not sources:
        return True
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in ipaddress.ip_network(source, strict=False) for source in sources)


def approves(approved: Iterable[ApprovedEntry], fingerprint: str, user: str, kind: str = "key", address: str = "") -> bool:
    """True when an entry of *kind* with *fingerprint* lets *user* in (from *address*, when known)."""
    for entry in approved:
        if entry.kind == kind and entry.fingerprint == fingerprint and (not entry.users or user in entry.users) \
                and (not address or _from(address, entry.sources)):
            return True
    return False


def inventory(now: Optional[float] = None, current: Optional[Effective] = None) -> Inventory:
    """The keys the helper last reported, each judged; incomplete with why when it reported none."""
    raw = inventory_part(now)
    if not raw:
        return Inventory(keys=(), read_at=0.0, complete=False, reason=NOT_REPORTED)
    current = current or effective(now)
    keys = tuple(KeyEntry(user=item["user"], fingerprint=item["fingerprint"], key_type=item["key_type"], comment=item["comment"],
                          file=item["file"], cert_authority=item["cert_authority"],
                          approved=approves(current.approved, item["fingerprint"], item["user"],
                                            "authority" if item["cert_authority"] else "key"))
                 for item in raw["keys"])
    return Inventory(keys=keys, read_at=float(raw["read_at"]), complete=bool(raw["complete"]), reason=str(raw["reason"]))


def _incoming(session: Mapping[str, Any], approved: tuple[ApprovedEntry, ...]) -> Session:
    method, fingerprint, ca = str(session.get("method") or ""), str(session.get("fingerprint") or ""), str(session.get("ca_fingerprint") or "")
    user, address = str(session.get("user") or ""), str(session["remote_ip"])
    verdict: Optional[bool] = None
    if method in PASSWORD_METHODS:
        verdict = False
    elif ca:
        verdict = approves(approved, ca, user, "authority", address)
    elif fingerprint:
        verdict = approves(approved, fingerprint, user, "key", address)
    return Session(direction="in", user=user, remote_ip=address, remote_port=int(session.get("remote_port") or 0),
                   local_port=int(session.get("local_port") or 0), pid=int(session.get("pid") or 0),
                   started=float(session.get("started") or 0), method=method, fingerprint=ca or fingerprint, approved=verdict,
                   program=str(session.get("how") or "ssh"))


def _outgoing(now: float) -> list[Session]:
    """This machine's own SSH sessions out (the connection table; no fingerprint to judge)."""
    if nettop.available():
        return []
    out = []
    for process in nettop.read():
        if process.name.rsplit("/", 1)[-1] not in SSH_CLIENTS:
            continue
        for connection in process.connections:
            if connection.direction == "out" and not connection.local and connection.protocol.startswith("tcp") \
                    and connection.state.lower() == "established":
                out.append(Session(direction="out", user="", remote_ip=connection.remote_ip, remote_port=connection.remote_port,
                                   local_port=connection.local_port, pid=process.pid, started=now, method="", fingerprint="",
                                   approved=None, program=process.name))
    return out


#: The programs whose privileged process names one SSH session (OpenSSH 9.8+ splits ``sshd-session``).
SSHD_PROGRAMS = frozenset({"sshd", "sshd-session"})


def own_account() -> str:
    """The account this process (the dashboard) runs as: the person's."""
    try:
        return getpass.getuser()
    except (KeyError, OSError):
        return ""


def session_of_process(process: Any) -> int:
    """The SSH session *process* (a psutil process) runs in: the pid of its nearest privileged sshd
    process (``sshd: <user> [priv]`` — the pid the helper reports the session by), 0 when it runs
    in none (a local terminal, a companion app)."""
    for each in [process, *process.parents()]:
        try:
            # WHY strip: sshd rewrites its title over argv, and the kernel hands it back with the
            # old arguments' room as empty strings (['sshd: admin [priv]', '', ''] on Ubuntu 24.04).
            title = " ".join(each.cmdline()).strip()
            if each.name() in SSHD_PROGRAMS and title.endswith("[priv]"):
                return each.pid
        except psutil.Error:
            continue
    return 0


def caller_session(peer: Any) -> Optional[int]:
    """The SSH session a dashboard request came from, from its connection (``ShieldContext.peer``),
    never from what the request says: its privileged sshd pid, 0 when the asking process is in no
    SSH session, None when the asking process could not be found (a browser through an SSH port
    forward: the forwarding sshd process is not readable by the person)."""
    from ...files.sandbox.platform import connection_pid   # lazy: the one socket -> process reader
    pid = connection_pid(peer)
    if not pid:
        return None
    try:
        return session_of_process(psutil.Process(pid))
    except psutil.Error:
        return None


def sessions(now: Optional[float] = None, current: Optional[Effective] = None) -> tuple[Session, ...]:
    """Every live SSH session: in (the helper's report) and out (the connection table)."""
    now = time.time() if now is None else now
    approved = (current or effective(now)).approved
    incoming = [_incoming(session, approved) for session in remote_access.live_sessions(now) if session.get("how") in SSH_HOWS]
    return tuple(incoming + _outgoing(now))
