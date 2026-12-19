"""Who listens on the dashboard's loopback port, on Linux (DEC-176, the hook runner's check that the
dashboard it asks is Blackbox's own; red test on eng/dashboard-identity).

Contracts:
* the kernel is asked for LISTEN sockets only (a dump bounded by listeners, never connections);
* a listener on loopback or every address counts, one on another address or port does not;
* the owner is the one process of this user holding the socket; none, two, or more processes than
  the cap is could-not-tell (None), never a guess;
* on Linux: a real listener in this process is found by both the kernel and the /proc tables.
"""

from __future__ import annotations

import os
import socket
import struct
import sys

import pytest

from plugins.blackbox.agent_hooks.protect.platform import linux

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="sock_diag and /proc/net are Linux's")


def _message(family: int, state: int, port: int, address: str, inode: int) -> bytes:
    raw = socket.inet_pton(family, address)
    body = struct.pack("=BBBB", family, state, 0, 0) + struct.pack("!HH", port, 0) + raw + b"\0" * (16 - len(raw)) + b"\0" * 16
    body += struct.pack("=III", 0, 0, 0) + struct.pack("=IIIII", 0, 0, 0, 1000, inode)
    return struct.pack("=IHHII", 16 + len(body), linux.SOCK_DIAG_BY_FAMILY, 2, 1, 0) + body


def test_the_kernel_is_asked_for_listeners_only():
    raw = linux.dump_request(socket.AF_INET6, sequence=3)
    _length, kind, flags, sequence, _pid = struct.unpack_from("=IHHII", raw)
    assert (kind, flags & linux.NLM_F_DUMP, sequence) == (linux.SOCK_DIAG_BY_FAMILY, linux.NLM_F_DUMP, 3)
    assert raw[16] == socket.AF_INET6 and struct.unpack_from("=I", raw, 20)[0] == 1 << linux.TCP_LISTEN


def test_only_a_loopback_or_any_listener_on_the_port_counts():
    batch = (_message(socket.AF_INET, linux.TCP_LISTEN, 9700, "127.0.0.1", 11)
             + _message(socket.AF_INET6, linux.TCP_LISTEN, 9700, "::", 12)
             + _message(socket.AF_INET, linux.TCP_LISTEN, 9700, "192.0.2.5", 13)
             + _message(socket.AF_INET, linux.TCP_LISTEN, 9701, "127.0.0.1", 14)
             + _message(socket.AF_INET, 1, 9700, "127.0.0.1", 15))
    assert linux.listeners_in_reply(batch, 9700) == ({11, 12}, False)
    done = struct.pack("=IHHII", 20, linux.NLMSG_DONE, 2, 1, 0) + b"\0" * 4
    assert linux.listeners_in_reply(done, 9700) == (set(), True)
    error = struct.pack("=IHHII", 36, linux.NLMSG_ERROR, 0, 1, 0) + struct.pack("=i", -4) + b"\0" * 16
    with pytest.raises(OSError):
        linux.listeners_in_reply(batch[:92] + error, 9700)
    with pytest.raises(OSError):
        linux.listeners_in_reply(batch[:120], 9700)  # the second message started, then cut
    table = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
             "   0: 0100007F:25E4 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 21 1\n"
             "   1: 0500000A:25E4 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 22 1\n"
             "   2: 0100007F:25E4 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 23 1\n")
    assert linux.listeners_in_table(table, 9700) == {21}


def _proc(root, pid: int, links: list[str]) -> None:
    fd = root / str(pid) / "fd"
    fd.mkdir(parents=True)
    for number, target in enumerate(links):
        os.symlink(target, fd / str(number))


def test_one_owner_is_named_and_two_or_none_is_could_not_tell(tmp_path):
    (tmp_path / "net").mkdir()
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    (tmp_path / "net" / "tcp").write_text(header + "   0: 0100007F:25E4 00000000:0000 0A 0:0 00:0 0 1000 0 77 1\n", encoding="ascii")
    _proc(tmp_path, 400, ["/dev/null", "socket:[77]"])
    _proc(tmp_path, 401, ["socket:[78]"])
    assert linux.listening_owner(9700, proc_root=str(tmp_path)) == 400
    assert linux.listening_owner(9701, proc_root=str(tmp_path)) is None, "nobody listening: could not tell"
    _proc(tmp_path, 402, ["socket:[77]"])
    assert linux.listening_owner(9700, proc_root=str(tmp_path)) is None, "two holders: could not tell"
    assert linux.owners({77}, str(tmp_path), uid=os.getuid() + 1) == {77: set()}, "another user's processes are not looked at"


def test_a_second_listener_with_no_visible_holder_is_could_not_tell(tmp_path):
    (tmp_path / "net").mkdir()
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    (tmp_path / "net" / "tcp").write_text(header + "   0: 0100007F:25E4 00000000:0000 0A 0:0 00:0 0 1000 0 77 1\n", encoding="ascii")
    (tmp_path / "net" / "tcp6").write_text(header + "   0: 00000000000000000000000001000000:25E4 00000000000000000000000000000000:0000 0A 0:0 00:0 0 1001 0 88 1\n", encoding="ascii")
    _proc(tmp_path, 400, ["socket:[77]"])
    assert linux.listening_owner(9700, proc_root=str(tmp_path)) is None, "the ::1 listener's holder is not visible: either may answer"


@linux_only
def test_a_real_listener_is_found_by_the_kernel_and_the_tables():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    try:
        port = server.getsockname()[1]
        assert linux.listening_owner(port) == os.getpid()
        assert linux._kernel_listeners(port) == linux._table_listeners(port, "/proc")
    finally:
        server.close()
