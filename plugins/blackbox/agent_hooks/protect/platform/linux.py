"""Who listens on a loopback TCP port, on Linux: the hook runner's check that the dashboard it asks
is Blackbox's own (DEC-176).

Standard library only and import-free of the plugin, like every file copied beside ``runner.py``.

Usage::

    listening_owner(9700)   # -> the pid of the one process listening on 127.0.0.1/::1:9700, or None
    listening_marks(9700)   # -> {(inode, cookie, uid)} of every listener there, None when the kernel can not be asked
    python3 -I dashboard_lookup.py --marks 9700   # the same, as one JSON line, for a program that is not Python

How: the listening sockets on that port come from the kernel — one ``NETLINK_SOCK_DIAG`` dump of
LISTEN sockets only (bounded by how many listeners the machine has, never by its connections; LES-183),
else ``/proc/net/tcp`` and ``/proc/net/tcp6`` — giving each socket's inode; the owner is the process
whose ``/proc/<pid>/fd`` holds ``socket:[inode]``, looked for among this user's processes only (the
runner can read no one else's descriptors).

None means COULD NOT TELL, never "nobody": no listener, more than one owner (two processes sharing a
port), a listener of another user (its descriptors are not readable), or the kernel not asked. What
the runner does then is its caller's decision.
"""

from __future__ import annotations

import json
import os
import socket
import struct
import sys

PROC_ROOT = "/proc"
#: linux/netlink.h, linux/sock_diag.h, linux/inet_diag.h, linux/tcp_states.h.
NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
NLM_F_REQUEST = 0x1
NLM_F_DUMP = 0x300
NLMSG_DONE = 3
NLMSG_ERROR = 2
TCP_LISTEN = 10
_HEADER = struct.Struct("=IHHII")
#: A listener bound to loopback or to every address answers on 127.0.0.1 / ::1.
_LOOPBACK_OR_ANY = {"0100007F", "00000000", "00000000000000000000000001000000", "00000000000000000000000000000000",
                    "0000000000000000FFFF00000100007F", "0000000000000000FFFF000000000000"}
#: The most processes looked through (a runner must answer inside its hook's deadline).
MAX_PROCESSES = 4096
_RECEIVE = 65536


def _loopback_or_any(family: int, raw: bytes) -> bool:
    """A listener bound here answers on 127.0.0.1 or ::1 (loopback, every address, or v4-mapped)."""
    try:
        address = socket.inet_ntop(family, raw)
    except (OSError, ValueError):
        return False
    return address in ("127.0.0.1", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1", "::ffff:0.0.0.0")


def dump_request(family: int, sequence: int = 1) -> bytes:
    """A SOCK_DIAG_BY_FAMILY dump of every LISTEN TCP socket of *family* (an inet_diag_req_v2)."""
    body = struct.pack("=BBBBI", family, socket.IPPROTO_TCP, 0, 0, 1 << TCP_LISTEN) + b"\0" * 48
    return _HEADER.pack(_HEADER.size + len(body), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, sequence, 0) + body


def listeners_in_reply(data: bytes, port: int) -> tuple[set[int], bool]:
    """The inodes of LISTEN sockets on *port* in one batch of inet_diag messages, and whether the
    batch ended the dump (NLMSG_DONE). Raises OSError on an error message or a cut batch: a dump
    that stopped part way may have dropped a second listener, so it is never taken as whole."""
    marks, done = marks_in_reply(data, port)
    return {inode for inode, _cookie, _uid in marks}, done


def marks_in_reply(data: bytes, port: int) -> tuple[set[tuple[int, int, int]], bool]:
    """``(inode, cookie, uid)`` of each LISTEN socket on *port* in one batch (inet_diag_msg: the socket's cookie,
    ``idiag_cookie``, at 44; the uid that made it at 64; its inode at 68), and whether the batch ended the dump;
    raises OSError as :func:`listeners_in_reply`."""
    marks: set[tuple[int, int, int]] = set()
    offset = 0
    while offset + _HEADER.size <= len(data):
        length, kind, _flags, _sequence, _pid = _HEADER.unpack_from(data, offset)
        if length < _HEADER.size or offset + length > len(data):
            raise OSError("a cut sock_diag batch")
        if kind == NLMSG_ERROR:
            raise OSError("sock_diag answered an error")
        if kind == NLMSG_DONE:
            return marks, True
        message = offset + _HEADER.size
        if kind == SOCK_DIAG_BY_FAMILY and length >= _HEADER.size + 72:
            state = data[message + 1]
            sport = struct.unpack_from("!H", data, message + 4)[0]
            cookie_low, cookie_high, uid, inode = (*struct.unpack_from("=II", data, message + 44),
                                                   *struct.unpack_from("=I", data, message + 64), struct.unpack_from("=I", data, message + 68)[0])
            family = data[message]
            address = data[message + 8:message + 8 + (4 if family == socket.AF_INET else 16)]
            if state == TCP_LISTEN and sport == port and inode and _loopback_or_any(family, address):
                marks.add((inode, cookie_low | cookie_high << 32, uid))
        offset += (length + 3) & ~3
    return marks, False


def _kernel_listeners(port: int) -> set[int]:
    """Every LISTEN socket on *port* bound to loopback or every address (a dashboard binds loopback,
    a squatter may bind all addresses and still answer on loopback), by sock_diag. Raises OSError
    when it can not ask."""
    return {inode for inode, _cookie, _uid in _kernel_marks(port)}


def _kernel_marks(port: int) -> set[tuple[int, int, int]]:
    found: set[tuple[int, int, int]] = set()
    with socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG) as link:   # type: ignore[attr-defined]
        link.settimeout(1.0)
        for sequence, family in enumerate((socket.AF_INET, socket.AF_INET6), start=1):
            link.send(dump_request(family, sequence))
            done = False
            while not done:
                marks, done = marks_in_reply(link.recv(_RECEIVE), port)
                found |= marks
    return found


def listeners_in_table(text: str, port: int) -> set[int]:
    """The inodes of LISTEN rows on *port* bound to loopback or every address in one
    /proc/net/tcp(6) table."""
    found: set[int] = set()
    for line in text.splitlines()[1:]:
        words = line.split()
        if len(words) < 10 or words[3] != "0A":
            continue
        address, _, hex_port = words[1].partition(":")
        if int(hex_port, 16) == port and address.upper() in _LOOPBACK_OR_ANY and words[9].isdigit() and int(words[9]):
            found.add(int(words[9]))
    return found


def _table_listeners(port: int, proc_root: str) -> set[int]:
    found: set[int] = set()
    for name in ("tcp", "tcp6"):
        try:
            with open(os.path.join(proc_root, "net", name), encoding="ascii", errors="replace") as table:
                found |= listeners_in_table(table.read(), port)
        except OSError:
            continue
    return found


def owners(inodes: set[int], proc_root: str = PROC_ROOT, uid: int | None = None) -> dict[int, set[int]] | None:
    """Each of *inodes* with the pids among *uid*'s processes (this user's by default) holding it
    (an empty set: no holder visible); None when more processes than MAX_PROCESSES had to be looked
    through."""
    wanted = {f"socket:[{inode}]": inode for inode in inodes}
    uid = os.getuid() if uid is None else uid  # windows-footgun: ok (a Linux-only file)
    found: dict[int, set[int]] = {inode: set() for inode in inodes}
    try:
        names = [name for name in os.listdir(proc_root) if name.isdigit()]
    except OSError:
        return None
    looked = 0
    for name in names:
        folder = os.path.join(proc_root, name)
        try:
            if os.stat(folder).st_uid != uid:
                continue
            looked += 1
            if looked > MAX_PROCESSES:
                return None
            for fd in os.listdir(os.path.join(folder, "fd")):
                inode = wanted.get(os.readlink(os.path.join(folder, "fd", fd)))
                if inode is not None:
                    found[inode].add(int(name))
        except OSError:
            continue
    return found


def listening_owner(port: int, proc_root: str = PROC_ROOT) -> int | None:
    """The pid of the ONE process listening on TCP *port* (loopback or every address); None when it
    can not tell (see the module doc)."""
    if not 0 < port < 65536:
        return None
    try:
        inodes = _kernel_listeners(port) if proc_root == PROC_ROOT else _table_listeners(port, proc_root)
    except (OSError, AttributeError, ValueError):
        inodes = _table_listeners(port, proc_root)
    if not inodes:
        return None
    holders = owners(inodes, proc_root)
    # WHY every listener needs a visible holder (review): a second listener whose holder is hidden
    # (another user's, or a process that made itself undumpable) would otherwise leave the one
    # visible holder named, though either may answer the runner.
    if holders is None or any(not pids for pids in holders.values()):
        return None
    pids = set().union(*holders.values())
    return next(iter(pids)) if len(pids) == 1 else None


def listening_marks(port: int) -> set[tuple[int, int, int]] | None:
    """``(inode, cookie, uid)`` of every LISTEN socket on TCP *port* bound to loopback or every address, from one
    sock_diag dump; None when the kernel can not be asked (``/proc/net/tcp`` has no cookie, so it is no stand-in).
    WHY (BB-LINUX-PENDING-027e91): the dashboard makes itself undumpable, so :func:`listening_owner` can never
    read its descriptors on Linux; the socket's own cookie, which the kernel gives each socket once per boot and
    which the dashboard records, proves the listener without them (``identity.prove_dashboard``)."""
    if not 0 < port < 65536:
        return None
    try:
        return _kernel_marks(port)
    except (OSError, AttributeError, ValueError):
        return None


def main(argv: list[str]) -> int:
    """``dashboard_lookup.py --marks <port>``: :func:`listening_marks` as one JSON line on stdout,
    ``{"marks": [[inode, cookie, uid], ...]}``, or ``{"marks": null}`` when the kernel can not be asked. WHY a command
    too: the SDK's TypeScript client (OpenClaw's verdict client among its users) is Node, which has no netlink; it
    runs THIS file with the interpreter the hook runner was recorded with, so there is one reader of the kernel's
    socket marks, not a second one in TypeScript (the macOS lookup's command alike)."""
    if len(argv) != 3 or argv[1] != "--marks":
        print(json.dumps({"marks": None}))
        return 2
    try:
        port = int(argv[2])
    except ValueError:
        print(json.dumps({"marks": None}))
        return 2
    marks = listening_marks(port)
    print(json.dumps({"marks": None if marks is None else sorted([inode, cookie, uid] for inode, cookie, uid in marks)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
