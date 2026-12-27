"""macOS: who holds a loopback socket, and when a process started — read from the kernel (libproc, sysctl).

The ONE implementation of this lookup on macOS, written to stand alone (standard library only, nothing of the plugin):
the hook runner copies it beside itself as ``dashboard_lookup.py`` (``agent_hooks.RUNNER_LOOKUPS``) and imports nothing
else, and the agent observer's macOS module (``observe/platform/macos.py``) imports it.

Usage::

    listening_owner(9700)        # -> the pid of the ONE process of this user listening on TCP 9700, or None
    connection_owner(51000, 9700)   # -> the pid holding the client end of a connection to 9700, or None
    started(4242)                # -> when it started (whole seconds since the epoch, the kernel's), or None

    python3 -I dashboard_lookup.py 9700   # the same, for a program that is not Python (the TS SDK: OpenClaw):
                                          # prints {"pid": 4242, "start": 1766400000}, or {} when it can not tell

None always means could not tell: the caller trusts nothing (DEC-176). Another user's process is never seen.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import functools
import json
import os
import struct
import sys

_CTL_KERN, _KERN_PROCARGS2 = 1, 49
_KERN_PROC, _KERN_PROC_PID = 14, 1
#: ``struct kinfo_proc`` (sys/sysctl.h) on 64-bit macOS: its size, where the start time
#: (``kp_proc.p_starttime``, a timeval), the short program name (``kp_proc.p_comm``, 17 bytes)
#: and the parent (``kp_eproc.e_ppid``) are. Checked against ``ps`` on macOS 27.2 (2026-11-22).
_KINFO_SIZE, _START_AT, _COMM_AT, _COMM_SIZE, _PPID_AT = 648, 0, 243, 17, 560


@functools.cache
def _libc() -> ctypes.CDLL:
    """The C library, loaded once. WHY cached (BB-PENDING-24d0ec, the hook latency release blocker):
    ``find_library`` searches the disk each time and ran about five times per hook event while its
    ancestry was read: ~6 ms of a call, and 40 hooks in flight queued on it past their 0.6 s budget."""
    return ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)


def _kinfo(libc: ctypes.CDLL, pid: int) -> tuple[int, float, str] | None:
    """(parent pid, start time, short program name) of *pid* from the kernel; None when gone."""
    mib = (ctypes.c_int * 4)(_CTL_KERN, _KERN_PROC, _KERN_PROC_PID, int(pid))
    size = ctypes.c_size_t(_KINFO_SIZE)
    buffer = ctypes.create_string_buffer(_KINFO_SIZE)
    if libc.sysctl(mib, 4, buffer, ctypes.byref(size), None, 0) != 0 or size.value != _KINFO_SIZE:
        return None   # no such process (the kernel answers an empty record)
    seconds = struct.unpack_from("q", buffer.raw, _START_AT)[0]
    parent = struct.unpack_from("i", buffer.raw, _PPID_AT)[0]
    name = buffer.raw[_COMM_AT:_COMM_AT + _COMM_SIZE].split(b"\0")[0].decode("utf-8", "replace")
    return parent, float(seconds), name


#: libproc's socket records (sys/proc_info.h), measured with the SDK on macOS 27.2.1 (offsetof, cycle 28;
#: test_blackbox_agent_hooks_macos_socket_owner.py compiles the same probe and compares):
#: ``struct socket_fdinfo`` is 792 bytes; within it the TCP socket's state and its local / foreign ports
#: (``insi_lport`` / ``insi_fport``: an int holding the port in network order).
_SOCKET_FDINFO_SIZE, _PROC_FDINFO_SIZE = 792, 8
_SOI_KIND_AT, _LPORT_AT, _FPORT_AT, _TCP_STATE_AT = 256, 268, 264, 344
_PROC_UID_ONLY, _PROC_PIDLISTFDS, _PROC_PIDFDSOCKETINFO = 4, 1, 3
_PROX_FDTYPE_SOCKET, _SOCKINFO_TCP, _TSI_S_LISTEN, _TSI_S_ESTABLISHED = 2, 2, 1, 4
MAX_PIDS, MAX_FDS = 8192, 4096


def _port(raw: bytes, at: int) -> int:
    return int.from_bytes(raw[at:at + 2], "big")   # the low 16 bits of the int, stored big-endian


class _Truncated(Exception):
    """A process's sockets can not all be told: more descriptors than one read lists, or the listing
    failed for a reason other than the process having gone (ESRCH)."""


def _tcp_sockets(libc: ctypes.CDLL, pid: int):
    """(state, local port, foreign port) of each TCP socket *pid* holds; nothing when it can not be read;
    raises :class:`_Truncated` when the list filled the whole buffer (a socket past it would be missed)."""
    fds = ctypes.create_string_buffer(_PROC_FDINFO_SIZE * MAX_FDS)
    ctypes.set_errno(0)
    size = libc.proc_pidinfo(ctypes.c_int(int(pid)), ctypes.c_int(_PROC_PIDLISTFDS), ctypes.c_uint64(0), fds, ctypes.c_int(len(fds)))
    if size >= len(fds):
        raise _Truncated(pid)
    if size <= 0 and ctypes.get_errno() not in (0, errno.ESRCH):
        raise _Truncated(pid)   # its sockets could not be read (not "it holds none"); a process gone since is fine
    listed = fds.raw[:max(0, size)]   # once: ``raw`` copies all 32 KB, and every request asks this of every process (BB-422)
    for at in range(0, len(listed) - _PROC_FDINFO_SIZE + 1, _PROC_FDINFO_SIZE):
        fd, kind = struct.unpack_from("<iI", listed, at)
        if kind != _PROX_FDTYPE_SOCKET:
            continue
        info = ctypes.create_string_buffer(_SOCKET_FDINFO_SIZE)
        if libc.proc_pidfdinfo(int(pid), fd, _PROC_PIDFDSOCKETINFO, info, _SOCKET_FDINFO_SIZE) != _SOCKET_FDINFO_SIZE:
            continue
        raw = info.raw
        if struct.unpack_from("<i", raw, _SOI_KIND_AT)[0] == _SOCKINFO_TCP:
            yield struct.unpack_from("<i", raw, _TCP_STATE_AT)[0], _port(raw, _LPORT_AT), _port(raw, _FPORT_AT)


def _socket_owner(wanted) -> int | None:
    """The ONE process of this user holding a TCP socket *wanted* (state, local, foreign) accepts; None
    when none does, when more than one does (two listeners on the same port at different addresses,
    SO_REUSEPORT: which one answers can not be told — cycle 28 review), or when a process's sockets can
    not all be read. None means could not tell: the caller trusts nothing."""
    libc = _libc()
    pids = (ctypes.c_int * MAX_PIDS)()
    count = libc.proc_listpids(_PROC_UID_ONLY, os.getuid(), pids, ctypes.sizeof(pids)) // ctypes.sizeof(ctypes.c_int)   # windows-footgun: ok (macOS module)
    if count <= 0:
        raise OSError("proc_listpids answered nothing")
    if count >= MAX_PIDS:
        return None   # the list may be cut: the owner could be past it (could not tell, never a silent cut)
    owners = set()
    for pid in pids[:count]:
        try:
            if pid > 0 and any(wanted(*sock) for sock in _tcp_sockets(libc, pid)):
                owners.add(int(pid))
        except _Truncated:
            return None
    return owners.pop() if len(owners) == 1 else None


def listening_owner(port: int) -> int | None:
    """The process of THIS user listening on TCP *port* (libproc over this user's processes); None when
    none of this user's processes does, or it can not be told (DEC-176: the hook runner takes a verdict
    only from Blackbox's own dashboard, so None means trust nothing). Another user's listener is never
    seen: never trusted. WHY no lsof fallback: the observer is a pure reader that starts no program but
    the process list (test_blackbox_agent_instances), so a libproc failure is could-not-tell."""
    try:
        return _socket_owner(lambda state, local, _foreign: state == _TSI_S_LISTEN and local == int(port))
    except (OSError, ValueError, AttributeError, TypeError):
        return None


def connection_owner(client_port: int, server_port: int) -> int | None:
    """The process of THIS user holding the client end of a TCP connection from local port
    *client_port* to *server_port* (the dashboard's), so the dashboard can NAME who asks (DEC-176);
    None when it is not one of this user's or can not be told."""
    try:
        return _socket_owner(lambda state, local, foreign: state == _TSI_S_ESTABLISHED and local == int(client_port)
                             and foreign == int(server_port))
    except (OSError, ValueError, AttributeError, TypeError):
        return None


def started(pid: int) -> int | None:
    """When *pid* started: the kernel's ``kp_proc.p_starttime``, whole seconds since the epoch; None when it is gone
    or can not be read. The dashboard records its own start the same way (``agent_hooks.process_facts.started``), so a
    pid another program took after the dashboard ended has another start (review of DEC-176: a reused pid)."""
    try:
        found = _kinfo(_libc(), int(pid))
    except (OSError, ValueError, AttributeError, TypeError):
        return None
    return int(found[1]) if found is not None else None


def main(argv: list[str]) -> int:
    """``dashboard_lookup.py <port>``: who listens on *port* and when it started, as one JSON line on stdout.
    WHY a command too: OpenClaw's verdict client is Node and can not call libproc; it runs THIS file with the
    interpreter the hook runner was recorded with, so there is one lookup, not a second one in TypeScript."""
    try:
        port = int(argv[1])
    except (IndexError, ValueError):
        print("{}")
        return 2
    owner = listening_owner(port)
    print(json.dumps({"pid": owner, "start": started(owner)} if owner is not None else {}))
    return 0


__all__ = ["MAX_FDS", "MAX_PIDS", "connection_owner", "listening_owner", "main", "started"]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
