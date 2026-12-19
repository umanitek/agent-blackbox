"""Linux: who listens on a loopback port, read from the kernel's socket table (``/proc/net/tcp``,
readable by every user, owner uid per socket — no privilege and no process listing needed)."""

from __future__ import annotations

from typing import Optional

from ...bounded_files import read_small_text

SOCKET_TABLE = "/proc/net/tcp"
#: The table's listening state, and the local addresses a connection to 127.0.0.1 can reach
#: (127.0.0.1 itself, and the wildcard 0.0.0.0) in the table's little-endian hex.
_LISTEN = "0A"
_REACHES_LOOPBACK = ("0100007F", "00000000")
_MAX_TABLE_BYTES = 8 * 1024 * 1024


def owner_of(table: str, port: int) -> Optional[int]:
    """The uid listening on *port* in *table* (``/proc/net/tcp`` text) where 127.0.0.1 reaches it;
    None when nobody does, or two different users do."""
    owners = set()
    for line in table.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 8 or fields[3] != _LISTEN:
            continue
        address, _, hex_port = fields[1].partition(":")
        if address in _REACHES_LOOPBACK and hex_port.upper() == f"{port:04X}" and fields[7].isdigit():
            owners.add(int(fields[7]))
    return owners.pop() if len(owners) == 1 else None


def listening_uid(port: int) -> Optional[int]:
    """The uid listening on 127.0.0.1:*port*, None when it cannot be told."""
    return owner_of(read_small_text(SOCKET_TABLE, _MAX_TABLE_BYTES) or "", int(port))
