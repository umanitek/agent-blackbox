"""Who listens on a loopback TCP port, on Linux: the Python twin of the TypeScript client's ``src/platform/linux.ts``.

Usage (inside :mod:`blackbox.listener` only)::

    listening_owner(9700)   # the pid of the one process listening on 127.0.0.1/::1/any:9700, or None
    start_ticks(pid)        # when it started, in clock ticks after boot, or None
    started_at(pid)         # when it started (unix seconds), or None
    listening_marks(9700)   # {(inode, cookie, uid)} of every listener there, from the kernel; None: not asked

How: the LISTEN rows of ``/proc/net/tcp`` and ``/proc/net/tcp6`` (state 0A) on that port give each socket's inode; the
owner is the process whose ``/proc/<pid>/fd`` holds ``socket:[inode]``, among this user's processes (no one else's
descriptors are readable), at most :data:`MAX_PROCESSES` of them. None means COULD NOT TELL, never "nobody": no
listener, two owners, another user's listener, a cut read.

The dashboard makes itself undumpable, so its descriptors can not be read and the pid path can never name it. It
records each of its listening sockets' inode and cookie instead (``agent-hooks/dashboard.json``, ``listeners``), and
:func:`listening_marks` reads the same marks from the kernel's socket table: one ``NETLINK_SOCK_DIAG`` dump of LISTEN
sockets (bounded by how many listeners the machine has, never by its connections). The hook runner reads them the same
way (its ``agent_hooks/protect/platform/linux.py``); this client can not import it, so the reading is repeated here.
"""

from __future__ import annotations

import os
import re
import socket
import struct
from typing import Optional

PROC_ROOT = "/proc"
#: The most processes looked through, and the most of a /proc/net table read (a busy machine's connections).
MAX_PROCESSES = 4096
MAX_TABLE_BYTES = 8 * 1024 * 1024
_LISTEN = "0A"
#: A listener bound to loopback, every address, or v4-mapped of either answers on 127.0.0.1 / ::1.
_LOOPBACK_OR_ANY = frozenset({"0100007F", "00000000", "00000000000000000000000001000000",
                              "00000000000000000000000000000000", "0000000000000000FFFF00000100007F",
                              "0000000000000000FFFF000000000000"})


def listener_inodes(table: str, port: int) -> set[str]:
    """The inodes of the LISTEN sockets on *port* in one /proc/net table's text."""
    inodes = set()
    for line in table.split("\n")[1:]:
        columns = line.split()
        if len(columns) < 10:
            continue
        address, _, port_hex = columns[1].partition(":")
        try:
            listening_port = int(port_hex, 16)
        except ValueError:
            continue
        if columns[3] == _LISTEN and listening_port == port and address.upper() in _LOOPBACK_OR_ANY and columns[9] != "0":
            inodes.add(columns[9])
    return inodes


def _read_bounded(path: str) -> Optional[str]:
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_TABLE_BYTES + 1)
    except OSError:
        return None
    return None if len(data) > MAX_TABLE_BYTES else data.decode("latin-1")


def listening_owner(port: int, root: str = PROC_ROOT) -> Optional[int]:
    inodes: set[str] = set()
    for table in ("net/tcp", "net/tcp6"):
        text = _read_bounded(f"{root}/{table}")
        if text is None:
            return None
        inodes |= listener_inodes(text, port)
    if not inodes:
        return None
    wanted = {f"socket:[{inode}]" for inode in inodes}
    try:
        pids = [name for name in os.listdir(root) if name.isascii() and name.isdigit()][:MAX_PROCESSES]
    except OSError:
        return None
    owners = set()
    for pid in pids:
        try:
            descriptors = os.listdir(f"{root}/{pid}/fd")
        except OSError:
            continue   # another user's process, or gone: its descriptors are not ours to read
        for descriptor in descriptors:
            try:
                if os.readlink(f"{root}/{pid}/fd/{descriptor}") in wanted:
                    owners.add(int(pid))
            except OSError:
                continue   # a descriptor closed while we looked
    return owners.pop() if len(owners) == 1 else None


#: linux/netlink.h, linux/sock_diag.h, linux/inet_diag.h, linux/tcp_states.h.
NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
_NLM_F_REQUEST_DUMP = 0x1 | 0x300
_NLMSG_DONE, _NLMSG_ERROR = 3, 2
_TCP_LISTEN = 10
_HEADER = struct.Struct("=IHHII")
_RECEIVE = 65536
_LOOPBACK_OR_ANY_TEXT = frozenset({"127.0.0.1", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1", "::ffff:0.0.0.0"})


def _dump_request(family: int, sequence: int) -> bytes:
    """A SOCK_DIAG_BY_FAMILY dump of every LISTEN TCP socket of *family* (an inet_diag_req_v2)."""
    body = struct.pack("=BBBBI", family, socket.IPPROTO_TCP, 0, 0, 1 << _TCP_LISTEN) + b"\0" * 48
    return _HEADER.pack(_HEADER.size + len(body), SOCK_DIAG_BY_FAMILY, _NLM_F_REQUEST_DUMP, sequence, 0) + body


def marks_in_reply(data: bytes, port: int) -> tuple[set[tuple[int, int, int]], bool]:
    """``(inode, cookie, uid)`` of each LISTEN socket on *port* bound to loopback or every address in one batch of
    inet_diag messages (the cookie at 44, the uid that made it at 64, the inode at 68), and whether the batch ended the
    dump. Raises OSError on an error message or a cut batch: a dump that stopped part way may have dropped a second
    listener, so it is never taken as whole."""
    marks: set[tuple[int, int, int]] = set()
    offset = 0
    while offset + _HEADER.size <= len(data):
        length, kind, _flags, _sequence, _pid = _HEADER.unpack_from(data, offset)
        if length < _HEADER.size or offset + length > len(data):
            raise OSError("a cut sock_diag batch")
        if kind == _NLMSG_ERROR:
            raise OSError("sock_diag answered an error")
        if kind == _NLMSG_DONE:
            return marks, True
        message = offset + _HEADER.size
        if kind == SOCK_DIAG_BY_FAMILY and length >= _HEADER.size + 72:
            family, state = data[message], data[message + 1]
            sport = struct.unpack_from("!H", data, message + 4)[0]
            cookie_low, cookie_high = struct.unpack_from("=II", data, message + 44)
            uid, inode = struct.unpack_from("=I", data, message + 64)[0], struct.unpack_from("=I", data, message + 68)[0]
            raw = data[message + 8:message + 8 + (4 if family == socket.AF_INET else 16)]
            if state == _TCP_LISTEN and sport == port and inode and _loopback_or_any(family, raw):
                marks.add((inode, cookie_low | cookie_high << 32, uid))
        offset += (length + 3) & ~3
    return marks, False


def _loopback_or_any(family: int, raw: bytes) -> bool:
    try:
        return socket.inet_ntop(family, raw) in _LOOPBACK_OR_ANY_TEXT
    except (OSError, ValueError):
        return False


def listening_marks(port: int) -> Optional[set[tuple[int, int, int]]]:
    """``(inode, cookie, uid)`` of every LISTEN socket on TCP *port* bound to loopback or every address, from one
    sock_diag dump; None when the kernel can not be asked (``/proc/net/tcp`` has no cookie, so it is no stand-in)."""
    if not 0 < port < 65536:
        return None
    found: set[tuple[int, int, int]] = set()
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG) as link:   # type: ignore[attr-defined]
            link.settimeout(1.0)
            for sequence, family in enumerate((socket.AF_INET, socket.AF_INET6), start=1):
                link.send(_dump_request(family, sequence))
                done = False
                while not done:
                    marks, done = marks_in_reply(link.recv(_RECEIVE), port)
                    found |= marks
    except (OSError, AttributeError, ValueError):
        return None
    return found


def start_ticks(pid: int, root: str = PROC_ROOT) -> Optional[int]:
    """When *pid* started, in clock ticks after boot (``stat`` field 22): what the dashboard records; None unread."""
    try:
        with open(f"{root}/{pid}/stat", "rb") as handle:
            stat = handle.read(4096).decode("latin-1")
        return int(stat[stat.rindex(")") + 2:].split(" ")[19])
    except (OSError, ValueError, IndexError):
        return None


def started_at(pid: int, root: str = PROC_ROOT, ticks_per_second: Optional[int] = None) -> Optional[float]:
    """When *pid* started (unix seconds): its start in clock ticks after boot and the boot time."""
    ticks = start_ticks(pid, root)
    try:
        with open(f"{root}/stat", "rb") as handle:
            found = re.search(rb"^btime (\d+)$", handle.read(65536), re.MULTILINE)
        rate = ticks_per_second or os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError):
        return None
    if ticks is None or found is None or int(found.group(1)) <= 0:
        return None
    return int(found.group(1)) + ticks / rate


__all__ = ["MAX_PROCESSES", "MAX_TABLE_BYTES", "PROC_ROOT", "listener_inodes", "listening_marks", "listening_owner",
           "marks_in_reply", "start_ticks", "started_at"]
