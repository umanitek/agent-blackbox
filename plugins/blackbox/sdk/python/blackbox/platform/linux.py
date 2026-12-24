"""Who listens on a loopback TCP port, on Linux: the Python twin of the TypeScript client's ``src/platform/linux.ts``.

Usage (inside :mod:`blackbox.listener` only)::

    listening_owner(9700)   # the pid of the one process listening on 127.0.0.1/::1/any:9700, or None
    start_ticks(pid)        # when it started, in clock ticks after boot, or None
    started_at(pid)         # when it started (unix seconds), or None

How: the LISTEN rows of ``/proc/net/tcp`` and ``/proc/net/tcp6`` (state 0A) on that port give each socket's inode; the
owner is the process whose ``/proc/<pid>/fd`` holds ``socket:[inode]``, among this user's processes (no one else's
descriptors are readable), at most :data:`MAX_PROCESSES` of them. None means COULD NOT TELL, never "nobody": no
listener, two owners, another user's listener, a cut read.
"""

from __future__ import annotations

import os
import re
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


__all__ = ["MAX_PROCESSES", "MAX_TABLE_BYTES", "PROC_ROOT", "listener_inodes", "listening_owner", "start_ticks",
           "started_at"]
