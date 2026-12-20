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
    status could not be read for another reason (BB-LINUX-115: an EACCES was taken for "another user's",
    so a holder of the person's could be skipped)."""
    try:
        with open(os.path.join(folder, "status"), encoding="ascii", errors="replace") as status:
            for line in status:
                if line.startswith("Uid:"):
                    return int(line.split()[1])
    except (FileNotFoundError, ProcessLookupError):
        return None
    except (OSError, ValueError, IndexError):
        return UNKNOWN_UID
    return UNKNOWN_UID


def _holders(wanted: str, proc_root: str, uid: int, cgroup_root: str) -> set[int] | None:
    """Pids of *uid*'s processes with a descriptor naming *wanted*; None past MAX_PROCESSES, or when
    one of *uid*'s processes could not be looked through and could share the one holder's socket
    (review: an undumpable or hidden holder must make the answer "could not tell", never leave a
    sibling named alone; :func:`_could_share`). A process is *uid*'s by the real uid in its status,
    never by who owns its /proc folder."""
    try:
        folders = [os.path.join(proc_root, name) for name in os.listdir(proc_root) if name.isdigit()]
    except OSError:
        return None
    found: set[int] = set()
    unreadable: list[int] = []
    owners: dict[int, int] = {}   # every listed process whose status answered (UNKNOWN_UID when it could not be read)
    looked = 0
    for folder in folders:
        owner = _real_uid(folder)
        if owner is None:
            continue   # gone
        owners[int(os.path.basename(folder))] = owner
        if owner not in (uid, UNKNOWN_UID):
            continue   # another user's
        looked += 1
        if looked > MAX_PROCESSES:
            return None
        if owner == UNKNOWN_UID:
            continue   # whose it is can not be told: it counts only if it is the holder's relative (below)
        holds = _holds_socket(os.path.join(folder, "fd"), wanted)
        if holds is None and os.path.exists(folder) and not _never_the_asker(int(os.path.basename(folder)), proc_root):
            unreadable.append(int(os.path.basename(folder)))   # this user's, but its descriptors could not be read
        if holds:
            found.add(int(os.path.basename(folder)))
    if len(found) != 1:
        return found if not unreadable else None
    holder = next(iter(found))
    relatives = _relatives(holder, proc_root, cgroup_root)
    if relatives is None:
        return None   # its relatives could not all be listed: never read as "none"
    # A relative unseen (hidepid=2) or unreadable (hidepid=1) may be the person's undumpable process holding
    # the socket; an unrelated one could not have it (DEC-254).
    unseen = [pid for pid in relatives if owners.get(pid, UNKNOWN_UID) == UNKNOWN_UID and not _never_the_asker(pid, proc_root)]
    candidates = [hidden for hidden in unreadable if hidden in relatives or _could_share(hidden, holder, proc_root)] + unseen
    budget = [REREAD_BUDGET]   # one lookup's re-reads share it (_holds_none_of)
    if any(not _holds_none_of(hidden, wanted, proc_root, budget) for hidden in candidates):
        return None
    return found


#: The most descriptors ONE lookup reads again across all its could-share candidates (_holds_none_of).
#: WHY (review of b83b651e9a): an unsandboxed agent can park many processes with tens of thousands of
#: descriptors in the session's cgroup; each pairing would then read up to _MAX_FDS_ONE of every one with no
#: total, stalling the dashboard for seconds. Past it the answer is could-not-tell, never a name.
REREAD_BUDGET = 100_000


def _holds_none_of(pid: int, wanted: str, proc_root: str, budget: list[int]) -> bool:
    """Whether process *pid*, past the scan's per-process bound, holds no descriptor naming *wanted* when
    read up to the one-process bound, spending its descriptors from *budget* (one lookup's
    :data:`REREAD_BUDGET`). WHY (CI, GitHub's runner; a VM's system service): a READABLE parent with
    5,000 descriptors counted as unreadable, and as the asker's ancestor made every answer could-not-tell.
    Only a process that could share the socket is read again; one that really can not be read, holds the
    socket too, is past the one-process bound or would overdraw the budget still makes the answer
    could-not-tell."""
    if budget[0] <= 0:
        return False
    folder = os.path.join(proc_root, str(pid), "fd")
    try:
        names = os.listdir(folder)
    except OSError:
        return False
    if len(names) > min(_MAX_FDS_ONE, budget[0]):
        budget[0] = 0
        return False
    budget[0] -= len(names)
    for name in names:
        try:
            if os.readlink(os.path.join(folder, name)) == wanted:
                return False
        except FileNotFoundError:
            continue   # closed meanwhile: it no longer holds anything
        except OSError:
            return False   # BB-LINUX-115: a link that can not be read (EACCES) may be the socket
    return True


#: The title root's sshd gives its privileged monitor, the parent of the person's sshd session process
#: ("sshd: admin [priv]"; OpenSSH 9.8+ "sshd-session: admin [priv]").
_SSHD_TITLES = (b"sshd:", b"sshd-session:", b"/usr/sbin/sshd")


def _never_the_asker(pid: int, proc_root: str) -> bool:
    """Whether unreadable process *pid* is one that can not hold the asker's connection, whatever its
    relation to it (live round, bb-r37-u24c: pairing failed on every Linux machine).

    * The dashboard itself (this process): it holds the server end, never the asker's.
    * The person's sshd session process ("sshd: admin@notty"), undumpable because it changed user from
      root: its parent is root's sshd (a root process's title the person can not set, never pid 1), and
      an undumpable process still runs its parent's code (an exec would have made it readable again).
      sshd never hands a connection to the dashboard down to the shell it starts; one it forwards
      itself it holds itself, and that reads as no readable holder (could not tell).
    An agent's undumpable process orphaned to init, run from the person's crontab or under a parent
    that only names itself sshd has none of this, and still makes the answer could-not-tell."""
    if pid == os.getpid():
        return True
    above = _parents(pid, proc_root)
    if not above or above[0] <= 1 or _real_uid(os.path.join(proc_root, str(above[0]))) != 0:
        return False
    try:
        with open(os.path.join(proc_root, str(above[0]), "cmdline"), "rb") as command:   # windows-footgun: ok (binary)
            return command.read(64).startswith(_SSHD_TITLES)
    except OSError:
        return False


#: How far up a process's parents are followed to relate it to the holder (well past any real tree).
_MAX_DEPTH = 256


def _ppid(pid: int, proc_root: str) -> int | None:
    """*pid*'s parent (``stat``); None when it can not be read or is not there to this reader."""
    try:
        with open(os.path.join(proc_root, str(pid), "stat"), encoding="ascii", errors="replace") as stat:
            return int(stat.read().rpartition(")")[2].split()[1])
    except (OSError, ValueError, IndexError):
        return None


def _parents(pid: int, proc_root: str) -> list[int] | None:
    """*pid*'s ancestors, nearest first, from each one's ``stat`` (readable for an undumpable process
    too); None when one could not be read before the top."""
    chain: list[int] = []
    current = pid
    while current > 1 and len(chain) < _MAX_DEPTH:
        if (parent := _ppid(current, proc_root)) is None:
            return None
        chain.append(parent)
        current = parent
    return chain


#: Where the cgroup v2 hierarchy is mounted (a cgroup's members are in its ``cgroup.procs``).
CGROUP_ROOT = "/sys/fs/cgroup"


def _children(pid: int, proc_root: str) -> list[int] | None:
    """*pid*'s children, from every thread's ``task/<tid>/children``; None when any can not be read."""
    try:
        threads = os.listdir(os.path.join(proc_root, str(pid), "task"))
        found: list[int] = []
        for thread in threads:
            with open(os.path.join(proc_root, str(pid), "task", thread, "children"), encoding="ascii") as listed:
                found += [int(child) for child in listed.read().split()]
        return found
    except (OSError, ValueError):
        return None


def _relatives(holder: int, proc_root: str, cgroup_root: str) -> set[int] | None:
    """The processes that could have *holder*'s socket by inheritance, from what a reader sees even with
    /proc hidepid=1 or 2 (BB-LINUX-117, checked live): ancestors (``stat``; the first unreadable one counts
    and ends the walk), descendants (``task/<tid>/children``) and cgroup members (``cgroup.procs``).
    None when a children list or the members can not be read: could-not-tell, never "no relatives"."""
    found: set[int] = set()
    current = holder
    while len(found) < _MAX_DEPTH:
        if (parent := _ppid(current, proc_root)) is None:
            if current == holder:
                return None
            break   # current, an ancestor already counted, can not be read: it counts as it is
        if parent <= 1:
            break
        found.add(parent)
        current = parent
    queue, seen = [holder], {holder}
    while queue:
        children = _children(queue.pop(), proc_root)
        if children is None or len(seen) > MAX_PROCESSES:
            return None
        for child in children:
            if child not in seen:
                seen.add(child)
                found.add(child)
                queue.append(child)
    cgroup = _cgroup(holder, proc_root)
    if not cgroup:
        return None
    try:
        with open(os.path.join(cgroup_root, cgroup.lstrip("/"), "cgroup.procs"), encoding="ascii") as members:
            found.update(int(pid) for pid in members.read().split())
    except (OSError, ValueError):
        return None
    found.discard(holder)
    found.discard(os.getpid())   # the dashboard itself: never the asker (_never_the_asker)
    return found


def _cgroup(pid: int, proc_root: str) -> str:
    """*pid*'s cgroup (v2's ``0::<path>`` line, readable for an undumpable process too); "" unreadable."""
    try:
        with open(os.path.join(proc_root, str(pid), "cgroup"), encoding="ascii", errors="replace") as cgroup:
            return next((line.strip()[3:] for line in cgroup if line.startswith("0::")), "")
    except OSError:
        return ""


def _could_share(hidden: int, holder: int, proc_root: str) -> bool:
    """Whether process *hidden*, whose descriptors can not be read, could hold *holder*'s socket.

    WHY these and nothing else (CI, BB-LINUX: every systemd login has undumpable processes of the
    person's own — (sd-pam), ssh-agent, gpg-agent — so the owner was never named and browser pairing
    failed on every Linux desktop): a socket reaches a second process by inheritance (a fork), by
    SCM_RIGHTS (the holder must take it) or by pidfd_getfd (the taker must be able to ptrace the
    holder, and then owns it anyway). By inheritance the two are ancestor and descendant, or share an
    ancestor whose cgroup both keep. So *hidden* could share it when it is the holder's ancestor or
    descendant, when both are in one cgroup, or when any of that can not be read.

    What this can NOT see, stated (review of DEC-252/253):
    * A socket in transit: an agent hands its copy of the connection to a real browser it started
      detached, parks its own copy inside an SCM_RIGHTS message on a socket pair of its own while the
      dashboard looks through /proc, then takes it back and reads the answer. A socket in flight is
      in no process's descriptor table, so no reader of descriptors sees it (the root helper's
      neither). It needs no undumpable process and no cgroup move, and it was there before this
      check too.
    * An agent's undumpable process that moved itself to another cgroup of the person's own manager
      before handing a real browser its connection.
    Who that leaves exposed in 1.9.0: Linux ships the root helper, and every agent started through
    Blackbox's launchers runs in the sandbox by default; a browser started from inside it stays in
    the agent's scope (it can not leave it) and never pairs. Exposed are agents run WITHOUT the
    sandbox: a kernel with no unprivileged user namespaces (hooks only), an agent the person took
    out of the sandbox or with File Shield off, and an agent not started through a launcher. The
    fix for both is pairing proven by a code the person types into the page (BB-LINUX-PENDING-bf01e7),
    not a better reading of /proc."""
    hidden_cgroup, holder_cgroup = _cgroup(hidden, proc_root), _cgroup(holder, proc_root)
    if not hidden_cgroup or not holder_cgroup or hidden_cgroup == holder_cgroup:
        return True
    above_holder, above_hidden = _parents(holder, proc_root), _parents(hidden, proc_root)
    if above_holder is None or above_hidden is None:
        return True
    return hidden in above_holder or holder in above_hidden


def connection_owner(client_port: int, server_port: int, proc_root: str = PROC_ROOT, uid: int | None = None,
                     cgroup_root: str | None = None) -> int | None:
    """The pid of the ONE process of *uid* (this user) holding the client end of the ESTABLISHED
    loopback connection *client_port* -> *server_port*. None is could-not-tell: no such connection,
    netlink refused, two holders (a fork), another user's process, or the cap reached."""
    inode = _loopback_inode(client_port, server_port)
    holders = (_holders(f"socket:[{inode}]", proc_root, os.getuid() if uid is None else uid, cgroup_root or CGROUP_ROOT)  # windows-footgun: ok (Linux only)
               if inode else None)
    return next(iter(holders)) if holders is not None and len(holders) == 1 else None
