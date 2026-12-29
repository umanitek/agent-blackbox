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
import time

from .holder_states import ended as _ended, unexeced_fork
from .login_processes import users_own_manager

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


def sock_diag_socket(reply: bytes) -> tuple[int, int] | None:
    """``(inode, uid)`` of the ESTABLISHED connection an inet_diag reply names (the uid that made the socket sits just
    before its inode); None as :func:`sock_diag_inode`."""
    inode = sock_diag_inode(reply)
    return (inode, struct.unpack_from("=I", reply, _NLMSG_HEADER.size + 4 + 48 + 12)[0]) if inode else None


def _connection_socket(sender_port: int, dashboard_port: int) -> tuple[int, int] | None:
    """``(inode, uid)`` of the loopback connection *sender_port* -> *dashboard_port*; None when the kernel names none
    in any loopback form (or can not be asked)."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG) as link:   # type: ignore[attr-defined]
        link.settimeout(1.0)
        for sequence, (family, address) in enumerate(_LOOPBACK, start=1):
            link.send(sock_diag_request(family, sender_port, dashboard_port, address, sequence))
            found = sock_diag_socket(link.recv(8192))
            if found:
                return found
    return None


def _loopback_socket(client_port: int, server_port: int) -> tuple[int, int] | None:
    """``(inode, uid)`` of the client end of the loopback connection *client_port* -> *server_port*, or None."""
    if not (0 < client_port < 65536 and 0 < server_port < 65536):
        return None
    try:
        return _connection_socket(client_port, server_port)
    except (OSError, AttributeError, ValueError):
        return None


def _loopback_inode(client_port: int, server_port: int) -> int | None:
    """The client end's inode of the loopback connection *client_port* -> *server_port*, or None."""
    found = _loopback_socket(client_port, server_port)
    return found[0] if found else None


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
        except FileNotFoundError:
            continue   # closed meanwhile: it no longer holds anything
        except OSError:
            return None   # BB-LINUX-115: a link that can not be read (EACCES) may be the socket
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


#: _real_uid's answer for a status that exists but could not be read: whose it is can not be told.
UNKNOWN_UID = -1


def _real_uid(folder: str) -> int | None:
    """The real uid ``/proc/<pid>/status`` names (readable even for an undumpable process, whose
    ``/proc/<pid>`` folder belongs to root); None when the process is gone; :data:`UNKNOWN_UID` when its
    status could not be read for another reason."""
    try:
        with open(os.path.join(folder, "status"), encoding="ascii", errors="replace", newline="\n") as status:   # the kernel's line end only
            for line in status:
                if line.startswith("Uid:"):
                    return int(line.split()[1])
    except (FileNotFoundError, ProcessLookupError):
        return None
    except (OSError, ValueError, IndexError):
        return UNKNOWN_UID
    return UNKNOWN_UID


#: The most descriptors ONE lookup reads past the scan's per-process bound, across all its processes. WHY (review
#: of b83b651e9a): an agent can park many processes with tens of thousands of descriptors; each lookup would then
#: read up to _MAX_FDS_ONE of every one with no total, stalling the dashboard for seconds.
REREAD_BUDGET = 100_000
#: :func:`_looks_through`'s answer for a readable process it did not finish reading (past both bounds).
UNREAD = "unread"


def _looks_through(folder: str, wanted: str, budget: list[int]) -> bool | str | None:
    """Whether the readable process at *folder* holds *wanted*: True / False; None when it can not be read at all (its
    descriptor folder or a link refused: undumpable, another credential); :data:`UNREAD` when it is readable but holds
    more descriptors than the scan reads and the lookup's *budget* allows (it may hold the socket too)."""
    holds = _holds_socket(os.path.join(folder, "fd"), wanted)
    if holds is not None:
        return holds
    if _ended(folder):
        return False   # exited, not yet reaped: it holds no descriptor (its fd folder refuses all the same)
    try:
        count = len(os.listdir(os.path.join(folder, "fd")))
    except OSError:
        return None
    if count <= _MAX_FDS:
        return None   # listed but a link refused (EACCES): it can not be read
    if count > min(_MAX_FDS_ONE, budget[0]):
        budget[0] = 0
        return UNREAD
    budget[0] -= count
    return _holds_socket(os.path.join(folder, "fd"), wanted, _MAX_FDS_ONE)   # None: a link refused, it can not be read


def _holders(wanted: str, proc_root: str, uid: int) -> set[int] | None:
    """Pids of *uid*'s READABLE processes holding a descriptor naming *wanted*; None past MAX_PROCESSES, or when the one
    holder's parent or a child of it could not be read (:func:`_an_unreadable_relative`, :data:`UNREAD` included). A
    process is *uid*'s by the real uid in its status.

    Positive placement (review: the person's paired browser was refused because gpg-agent, which git's commit
    signing starts and which makes itself undumpable, could not be read): a process whose descriptors can not be
    read is IGNORED, never named and never a reason the one readable holder is not named. Before, an unreadable
    process that could share the socket (by ancestry or cgroup) made the answer could-not-tell, and rules told the
    login's own unreadable processes apart (the ssh-agent, the person's service manager, setuid programs); each was
    an attack surface and every login carries more of them. One exception
    (review C1): an unreadable PARENT or CHILD of the one readable holder is where an inherited copy of the connection
    sits, so it makes the answer could-not-tell (:func:`_an_unreadable_relative`), the person's own service manager
    as the parent excepted. What this leaves, stated (the accepted residual, DEC-395): a copy of the
    browser's connection held by an unsandboxed agent's process that is neither its parent nor its child is not
    seen. Two ways get there: a DOUBLE FORK (the agent's undumpable process opens the connection, forks a middle
    process that starts the browser and exits, so the browser is reparented and the agent's process is no longer its
    parent), or an SCM_RIGHTS message (the copy sent to, or taken back by, a process of the agent's). An agent
    inside Blackbox's sandbox can do neither to a browser outside it; the fix is pairing proven by a code the person
    types (BB-LINUX-113). With no readable holder the answer is could-not-tell: the v1 scope then answers UNIDENTIFIED with
    a HIGH finding when the owner key was used. The root helper, which could read every process, is not asked: it
    has no such query yet (DEC-393 and its successor).

    The dashboard itself (this process) is never named (A1): it holds the server end of what it judges, and a
    client end it holds is its own call, never a program asking."""
    try:
        folders = [os.path.join(proc_root, name) for name in os.listdir(proc_root) if name.isdigit()]
    except OSError:
        return None
    found: set[int] = set()
    budget, looked, read = [REREAD_BUDGET], 0, {}   # read: each looked-at pid's answer, for the relatives check
    for folder in folders:
        if _real_uid(folder) != uid or int(os.path.basename(folder)) == os.getpid():
            continue   # gone, another user's, whose it is unreadable, or the dashboard itself
        looked += 1
        if looked > MAX_PROCESSES:
            return None
        holds = read[int(os.path.basename(folder))] = _looks_through(folder, wanted, budget)
        # An UNREAD process (readable, too many descriptors for the bounds) is skipped like an unreadable one, unless
        # it is the holder's parent or child (the relatives check reads it from `read`). WHY not the whole lookup
        # (BB-LINUX-PENDING-6a354f): any program holding many files (an editor, a build) refused every pairing.
        if holds is True:
            found.add(int(os.path.basename(folder)))
    found = _without_own_forks(found, proc_root)
    if len(found) > 1:
        found = _still_holding(found, wanted, proc_root, budget, read)
    if len(found) == 1 and _an_unreadable_relative(next(iter(found)), wanted, proc_root, uid, budget, read):
        return None
    return found


def _without_own_forks(found: set[int], proc_root: str) -> set[int]:
    """*found* without each holder that is a fork of another holder which has NOT exec'd since
    (:func:`.holder_states.unexeced_fork`): a child between its fork and its exec holds every descriptor of its parent.
    WHY (live round 2026-12-24): a browser starts helpers all the time, and under load such a child made every read
    see two holders. It runs the holder's own code: its copy. A child that exec'd stays a second holder."""
    return {pid for pid in found if not ((parent := _ppid(pid, proc_root)) in found and parent != pid
                                         and unexeced_fork(pid, parent, proc_root))}


def _still_holding(found: set[int], wanted: str, proc_root: str, budget: list[int], read: dict) -> set[int]:
    """*found* without each child of another holder that a fresh look shows holding the socket no more: its descriptors
    read whole without it, or it has exited. WHY (BB-305): a helper that a browser starts holds the browser's descriptors
    until its exec closes them; one read in that instant and exec'd before it was judged counted as a second holder.
    One that can not be read now stays, as does an exec'd child that was handed the socket (it still holds it). What
    goes is forgotten in *read* too, so :func:`_an_unreadable_relative` judges the program it became, never the fork."""
    gone = set()
    for pid in found:
        folder, parent = os.path.join(proc_root, str(pid)), _ppid(pid, proc_root)
        # No parent to read: it was there a moment ago, so it has exited (its status is gone with it).
        exited = parent is None and _real_uid(folder) is None
        if exited or (parent in found and parent != pid and _looks_through(folder, wanted, budget) is False):
            gone.add(pid)
            read.pop(pid, None)
    return found - gone


def _ppid(pid: int, proc_root: str) -> int | None:
    """*pid*'s parent (``stat``); None when it can not be read."""
    try:
        with open(os.path.join(proc_root, str(pid), "stat"), encoding="ascii", errors="replace") as stat:
            return int(stat.read().rpartition(")")[2].split()[1])
    except (OSError, ValueError, IndexError):
        return None


#: How many times one read of a process's children starts again when one of its threads ended while it was read.
CHILDREN_READS = 8


def _children(pid: int, proc_root: str) -> list[int] | None:
    """*pid*'s children, from every thread's ``task/<tid>/children``; None when any can not be read.

    A thread that ended between the task listing and its ``children`` file starts the read again, :data:`CHILDREN_READS`
    times at most. WHY again and not skipped: its children move to another thread, perhaps one already read. WHY it is
    not could-not-tell: the process is visible (its task folder listed), so a vanished thread ended (live round
    2026-12-24: a browser's thread pools made the paired tab's owner key read as unplaced)."""
    task = os.path.join(proc_root, str(pid), "task")
    for _ in range(CHILDREN_READS):
        try:
            found: list[int] = []
            for thread in os.listdir(task):
                with open(os.path.join(task, thread, "children"), encoding="ascii") as listed:
                    found += [int(child) for child in listed.read().split()]
            return found
        except FileNotFoundError:
            if not os.path.isdir(task):
                return None   # the process itself is gone, or never there
        except (OSError, ValueError):
            return None
    return None


def _unreadable(pid: int, wanted: str, proc_root: str, uid: int, budget: list[int], read: dict) -> bool:
    """Whether *pid* is a process of *uid*'s (or of an owner that can not be told) whose descriptors can not be read
    through, or one this reader can not see at all (hidepid=2 hides the person's undumpable processes). The scan's
    own answer for it (*read*) is used when there is one: a process is never read twice in one lookup."""
    if pid in read:
        return read[pid] in (None, UNREAD)
    owner = _real_uid(os.path.join(proc_root, str(pid)))
    if owner is None or owner == UNKNOWN_UID:
        return True   # not there to this reader, or whose it is can not be told
    if owner != uid:
        return False  # another user's: not the person's program, never an agent's
    return _looks_through(os.path.join(proc_root, str(pid)), wanted, budget) in (None, UNREAD)


def _an_unreadable_relative(holder: int, wanted: str, proc_root: str, uid: int, budget: list[int], read: dict) -> bool:
    """Whether the one readable *holder*'s parent or a child of it can not be read (review C1 of the positive placement).

    WHY these two and nothing else: a socket reaches a second process by inheritance, so an agent outside the sandbox
    can start an undumpable process detached (``systemd-run --user``, ``setsid``), have it open the connection and
    then start the real browser as its child, which inherits the socket: the browser is then the one readable holder
    while the agent writes on the connection. The holder's parent and children are where such a copy sits; any
    other unreadable process (gpg-agent, the login's ssh-agent, a process in the same cgroup) stays ignored. The
    one parent accepted while unreadable is the person's own service manager (:func:`users_own_manager`), the parent
    of every program GNOME starts. Anything that can not be read here (the parent's stat, a children list) is
    could-not-tell."""
    parent = _ppid(holder, proc_root)
    if parent is None:
        return True
    if parent > 1 and _unreadable(parent, wanted, proc_root, uid, budget, read) and not users_own_manager(parent, uid, proc_root):
        return True
    children = _children(holder, proc_root)
    if children is None:
        return True
    doubted = [child for child in children if _unreadable(child, wanted, proc_root, uid, budget, read)]
    if not doubted:
        return False
    # A child that can not be read may have ENDED between the scan and now (a browser's short-lived helpers). It is
    # judged again, never from the scan's answer, and only then is the holder's children list read again: a child the
    # kernel no longer lists there has ended (reaped) and held nothing. A hidden or undumpable child stays listed and
    # stays could-not-tell (the C1 residual). WHY this order: a child reaped between a re-listing and its judgement
    # has no status, which reads like a hidden one.
    still = [child for child in doubted if _unreadable(child, wanted, proc_root, uid, budget, {})]
    if not still:
        return False
    again = _children(holder, proc_root)
    return again is None or any(child in again for child in still)


def connection_owner(client_port: int, server_port: int, proc_root: str = PROC_ROOT, uid: int | None = None) -> int | None:
    """The pid of the ONE readable process of *uid* (this user) holding the client end of the ESTABLISHED loopback
    connection *client_port* -> *server_port*. The connection's own socket comes from the kernel (sock_diag: its inode
    and the uid that made it); a socket another user made is not this user's to place. None is could-not-tell: no
    such connection, netlink refused, another user's socket, no readable holder, two (a fork), or a bound reached."""
    found = _loopback_socket(client_port, server_port)
    uid = os.getuid() if uid is None else uid   # windows-footgun: ok (Linux only)
    if found is None or found[1] != uid:
        return None
    for attempt in range(PLACEMENT_READS):
        if attempt:
            time.sleep(PLACEMENT_PAUSE_SECONDS)
        holders = _holders(f"socket:[{found[0]}]", proc_root, uid)
        if holders is not None and len(holders) == 1:
            return next(iter(holders))
    return None


#: How many times :func:`connection_owner` reads the process table for one connection before it answers could-not-tell.
#: WHY more than once (live round 2026-12-24): a holder that starts processes and threads all the time (a browser)
#: changes while it is read: a child between its fork and its exec still holds the parent's socket (two holders), and
#: a child ending makes its descriptors unreadable. Each read is the WHOLE check, so a read that names one holder is
#: as sound as a first one: a copy an agent really holds is there on every read, and every read answers could-not-tell.
PLACEMENT_READS = 4
#: The pause before each read after the first. WHY (BB-305): on a loaded machine the child that spoiled a read is often
#: waiting for a CPU halfway through its exec or its exit, so reads made back to back all met the same child.
PLACEMENT_PAUSE_SECONDS = 0.005
