"""The hook sender's connection, found by the kernel (BB-058): one ``NETLINK_SOCK_DIAG`` lookup of an
exact loopback connection, then a process's own ``/proc/<pid>/fd``.

WHY: the dashboard checks that a hook event came over a connection the agent's own hook runner
holds. psutil answers that by listing every TCP socket of the machine and matching ports, about
6 ms per thousand rows; a busy server pays it on every event. Here ONE sock_diag lookup asks the
kernel for the exact connection (sender port to dashboard port, on loopback), which gives its
inode, and the runner's own /proc/<pid>/fd names it or not: constant work, whatever the machine.

Usage::

    holds_connection(pid, sender_port, 9700)   # True / False, None when it can not tell
    connection_owner(client_port, 9700)        # the one pid of this user holding it, or None
"""

from __future__ import annotations

import os
import socket
import struct

PROC_ROOT = "/proc"

#: netlink's sock_diag family, its message type, and the request / error flags (linux/sock_diag.h,
#: linux/netlink.h).
NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
NLM_F_REQUEST = 1
NLMSG_ERROR = 2
#: inet_diag's "no cookie": find the socket by its addresses and ports alone.
INET_DIAG_NOCOOKIE = 0xFFFFFFFF
_TCP = 6
_NLMSG_HEADER = struct.Struct("=IHHII")
#: The loopback forms a hook runner's connection to the dashboard can take.
_LOOPBACK = ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1"), (socket.AF_INET6, "::ffff:127.0.0.1"))
_MAX_FDS = 4096
#: The most descriptors looked through for ONE known process (holds_connection). WHY larger (BB-065,
#: live round): a busy runner or editor past 4,096 descriptors read as could-not-tell, so the slow
#: path ran on every event; one process's list is still bounded work (one readlink each).
_MAX_FDS_ONE = 65536


def sock_diag_request(family: int, sender_port: int, dashboard_port: int, address: str, sequence: int = 1) -> bytes:
    """One SOCK_DIAG_BY_FAMILY request for the exact TCP socket *address*:*sender_port* to
    *address*:*dashboard_port* (an inet_diag_req_v2 with its sockid; not a dump)."""
    raw = socket.inet_pton(family, address)
    words = raw + b"\0" * (16 - len(raw))
    sockid = struct.pack("!HH", sender_port, dashboard_port) + words + words + struct.pack("=III", 0, INET_DIAG_NOCOOKIE, INET_DIAG_NOCOOKIE)
    body = struct.pack("=BBBBI", family, _TCP, 0, 0, 0xFFFFFFFF) + sockid
    return _NLMSG_HEADER.pack(_NLMSG_HEADER.size + len(body), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST, sequence, 0) + body


#: TCP_ESTABLISHED (linux/tcp_states.h): the only state a hook runner's live connection is in.
_TCP_ESTABLISHED = 1


def sock_diag_inode(reply: bytes) -> int | None:
    """The socket inode an inet_diag reply names, when it is an ESTABLISHED connection; None for an
    error reply (ENOENT: no such socket), any other state, or anything that is not a whole answer.
    WHY established only (review): with no such connection the kernel's lookup can answer with a
    socket LISTENING on that port, whose inode says nothing about the runner."""
    if len(reply) < _NLMSG_HEADER.size:
        return None
    length, kind, _flags, _sequence, _pid = _NLMSG_HEADER.unpack_from(reply)
    # inet_diag_msg: 4 bytes, the 48-byte sockid, expires, rqueue, wqueue, uid, inode.
    inode_at = _NLMSG_HEADER.size + 4 + 48 + 16
    if kind != SOCK_DIAG_BY_FAMILY or length < inode_at + 4 or len(reply) < inode_at + 4:
        return None
    if reply[_NLMSG_HEADER.size + 1] != _TCP_ESTABLISHED:
        return None
    return struct.unpack_from("=I", reply, inode_at)[0]


def _connection_inode(sender_port: int, dashboard_port: int) -> int | None:
    """The inode of the loopback connection *sender_port* -> *dashboard_port*; None when the
    kernel names none in any loopback form (or can not be asked)."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG) as link:   # type: ignore[attr-defined]
        link.settimeout(1.0)
        for sequence, (family, address) in enumerate(_LOOPBACK, start=1):
            link.send(sock_diag_request(family, sender_port, dashboard_port, address, sequence))
            inode = sock_diag_inode(link.recv(8192))
            if inode:
                return inode
    return None


def _loopback_inode(client_port: int, server_port: int) -> int | None:
    """The client end's inode of the loopback connection *client_port* -> *server_port*, or None."""
    if not (0 < client_port < 65536 and 0 < server_port < 65536):
        return None
    try:
        return _connection_inode(client_port, server_port) or None
    except (OSError, AttributeError, ValueError):
        return None


def _holds_socket(fd_folder: str, wanted: str, cap: int = _MAX_FDS) -> bool | None:
    """Whether a descriptor in *fd_folder* names *wanted*; None when unreadable or past *cap*
    (never a guessed False)."""
    try:
        names = os.listdir(fd_folder)
    except OSError:
        return None
    if len(names) > cap:
        return None
    for name in names:
        try:
            if os.readlink(os.path.join(fd_folder, name)) == wanted:
                return True
        except OSError:
            continue
    return False


def holds_connection(pid: int, sender_port: int, dashboard_port: int, proc_root: str = PROC_ROOT) -> bool | None:
    """Whether process *pid* holds the loopback TCP connection from *sender_port* to
    *dashboard_port*: True or False when the kernel named the connection and *pid*'s descriptors
    could be read; None when it could not tell (no such connection in any loopback form, netlink
    refused, the descriptors unreadable) — the caller then asks psutil, as before."""
    inode = _loopback_inode(sender_port, dashboard_port) if pid > 0 else None
    return _holds_socket(os.path.join(proc_root, str(pid), "fd"), f"socket:[{inode}]", _MAX_FDS_ONE) if inode else None


#: The most of this user's processes looked through for a connection's holder.
MAX_PROCESSES = 4096


def _real_uid(folder: str) -> int | None:
    """The real uid ``/proc/<pid>/status`` names (readable even for an undumpable process, whose
    ``/proc/<pid>`` folder belongs to root); None when it can not be read."""
    try:
        with open(os.path.join(folder, "status"), encoding="ascii", errors="replace") as status:
            for line in status:
                if line.startswith("Uid:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


def _holders(wanted: str, proc_root: str, uid: int) -> set[int] | None:
    """Pids of *uid*'s processes with a descriptor naming *wanted*; None past MAX_PROCESSES, or when
    one of *uid*'s processes could not be looked through (review: an undumpable or hidden holder
    must make the answer "could not tell", never leave a sibling named alone). A process is *uid*'s
    by the real uid in its status, never by who owns its /proc folder."""
    try:
        folders = [os.path.join(proc_root, name) for name in os.listdir(proc_root) if name.isdigit()]
    except OSError:
        return None
    found: set[int] = set()
    looked = 0
    for folder in folders:
        if _real_uid(folder) != uid:
            continue   # another user's, or gone
        looked += 1
        if looked > MAX_PROCESSES:
            return None
        holds = _holds_socket(os.path.join(folder, "fd"), wanted)
        if holds is None and os.path.exists(folder):
            return None   # this user's, but its descriptors could not be read
        if holds:
            found.add(int(os.path.basename(folder)))
    return found


def connection_owner(client_port: int, server_port: int, proc_root: str = PROC_ROOT, uid: int | None = None) -> int | None:
    """The pid of the ONE process of *uid* (this user) holding the client end of the ESTABLISHED
    loopback connection *client_port* -> *server_port*. None is could-not-tell: no such connection,
    netlink refused, two holders (a fork), another user's process, or the cap reached."""
    inode = _loopback_inode(client_port, server_port)
    holders = _holders(f"socket:[{inode}]", proc_root, os.getuid() if uid is None else uid) if inode else None  # windows-footgun: ok (Linux only)
    return next(iter(holders)) if holders is not None and len(holders) == 1 else None
