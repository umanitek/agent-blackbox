"""Who holds a loopback socket on macOS: ``listening_owner(port)`` and ``connection_owner(client_port,
server_port)`` in the hook runner's macOS lookup (the observer's macOS module imports it) (LOOP-001 cycle 28, DEC-176 for the Engine Lead:
the hook runner takes a verdict only from Blackbox's own dashboard, and the dashboard names the
process that asks). libproc over this user's processes; None means could not tell.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys

import pytest

from plugins.blackbox.agent_hooks.protect.platform import macos as lookup_macos   # the one implementation

MAC = pytest.mark.skipif(sys.platform != "darwin", reason="libproc is macOS's")
CLIENT = """import socket, sys, time
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
print(s.getsockname()[1], flush=True)
time.sleep(30)
"""
PROBE = r"""
#include <libproc.h>
#include <sys/proc_info.h>
#include <stddef.h>
#include <stdio.h>
int main(void) {
  printf("%zu %zu %zu %zu %zu %zu\n", sizeof(struct socket_fdinfo), sizeof(struct proc_fdinfo),
         offsetof(struct socket_fdinfo, psi.soi_kind),
         offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport),
         offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport),
         offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_state));
  return 0;
}
"""


@pytest.fixture
def listener():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    yield server
    server.close()


@MAC
def test_the_listening_process_of_this_user_is_named(listener):
    assert lookup_macos.listening_owner(listener.getsockname()[1]) == os.getpid()


@MAC
def test_a_port_nobody_listens_on_names_no_one(listener):
    port = listener.getsockname()[1]
    listener.close()
    assert lookup_macos.listening_owner(port) is None


@MAC
def test_the_client_end_of_a_connection_is_named_not_the_server(listener):
    port = listener.getsockname()[1]
    client = subprocess.Popen([sys.executable, "-c", CLIENT, str(port)], stdout=subprocess.PIPE, text=True)
    try:
        accepted, _ = listener.accept()
        client_port = int(client.stdout.readline())
        assert lookup_macos.connection_owner(client_port, port) == client.pid
        assert lookup_macos.connection_owner(client_port, port + 1 if port < 65535 else port - 1) is None
        accepted.close()
    finally:
        client.kill()
        client.wait()


@MAC
def test_the_struct_layout_matches_this_mac_s_sdk(tmp_path):
    """The offsets are libproc's ABI: a compiled probe against the SDK must agree (else the reads are wrong)."""
    if not shutil.which("cc"):
        pytest.skip("no C compiler to read the SDK's layout")
    (tmp_path / "probe.c").write_text(PROBE, encoding="utf-8")
    built = subprocess.run(["cc", "-o", str(tmp_path / "probe"), str(tmp_path / "probe.c")], capture_output=True, check=False)
    if built.returncode != 0:
        pytest.skip("the SDK headers are not installed")
    measured = [int(word) for word in subprocess.run([str(tmp_path / "probe")], capture_output=True, text=True, check=True).stdout.split()]
    assert measured == [lookup_macos._SOCKET_FDINFO_SIZE, lookup_macos._PROC_FDINFO_SIZE, lookup_macos._SOI_KIND_AT,
                        lookup_macos._LPORT_AT, lookup_macos._FPORT_AT, lookup_macos._TCP_STATE_AT]


LISTEN6 = """import socket, sys, time
s = socket.socket(socket.AF_INET6)
s.bind(("::1", int(sys.argv[1]))); s.listen(1); print("up", flush=True)
time.sleep(30)
"""


@MAC
def test_two_listeners_on_the_same_port_name_no_one(listener):
    """Cycle 28 review: a second process of this user on [::1] at the dashboard's port was named as its
    owner. Which one answers can not be told, so neither is."""
    port = listener.getsockname()[1]
    other = subprocess.Popen([sys.executable, "-c", LISTEN6, str(port)], stdout=subprocess.PIPE, text=True)
    try:
        if other.stdout.readline().strip() != "up":
            pytest.skip("::1 is not available here")
        assert lookup_macos.listening_owner(port) is None
    finally:
        other.kill()
        other.wait()


class _FakeLibc:
    """libproc as a fake: *pids* this user's processes; *listing(pid)* that pid's PIDLISTFDS answer as
    (listed bytes, errno); a pid in *holders* holds one listening TCP socket on port 8080 (fd 3)."""

    def __init__(self, pids, listing, holders=()):
        self.pids, self.listing, self.holders = pids, listing, set(holders)

    def proc_listpids(self, _kind, _uid, buffer, _size):
        for index, pid in enumerate(self.pids[:len(buffer)]):
            buffer[index] = pid
        return len(self.pids[:len(buffer)]) * 4

    def proc_pidinfo(self, pid, _flavor, _arg, buffer, _size):
        import ctypes
        import struct
        number = int(pid.value)
        if number in self.holders:
            ctypes.memmove(buffer, struct.pack("<iI", 3, lookup_macos._PROX_FDTYPE_SOCKET), lookup_macos._PROC_FDINFO_SIZE)
            return lookup_macos._PROC_FDINFO_SIZE
        size, error = self.listing(number)
        ctypes.set_errno(error)
        return size

    def proc_pidfdinfo(self, _pid, _fd, _flavor, buffer, size):
        import ctypes
        import struct
        raw = bytearray(size)
        struct.pack_into("<i", raw, lookup_macos._SOI_KIND_AT, lookup_macos._SOCKINFO_TCP)
        raw[lookup_macos._LPORT_AT:lookup_macos._LPORT_AT + 2] = (8080).to_bytes(2, "big")
        struct.pack_into("<i", raw, lookup_macos._TCP_STATE_AT, lookup_macos._TSI_S_LISTEN)
        ctypes.memmove(buffer, bytes(raw), size)
        return size


LISTENING_8080 = staticmethod(lambda state, local, _foreign: state == lookup_macos._TSI_S_LISTEN and local == 8080)


def test_the_fake_holder_is_named_when_everything_reads(monkeypatch):
    monkeypatch.setattr(lookup_macos, "_libc", lambda: _FakeLibc([10, 11], lambda _pid: (0, 0), holders=[10]))
    assert lookup_macos._socket_owner(LISTENING_8080) == 10


def test_a_process_list_that_fills_every_slot_is_could_not_tell(monkeypatch):
    """The follow-up (Linux's rule): the real owner could be past a full list, so a holder found in
    it is not proof."""
    full = list(range(1, lookup_macos.MAX_PIDS + 1))
    monkeypatch.setattr(lookup_macos, "_libc", lambda: _FakeLibc(full, lambda _pid: (0, 0), holders=[5]))
    assert lookup_macos._socket_owner(LISTENING_8080) is None


def test_a_process_whose_sockets_can_not_be_listed_is_could_not_tell_but_a_gone_one_is_not(monkeypatch):
    """The follow-up: another process failing PIDLISTFDS (not ESRCH) might hold a second listener."""
    import errno
    monkeypatch.setattr(lookup_macos, "_libc", lambda: _FakeLibc([10, 11], lambda pid: (0, errno.EPERM), holders=[10]))
    assert lookup_macos._socket_owner(LISTENING_8080) is None, "an unreadable process: could not tell"
    monkeypatch.setattr(lookup_macos, "_libc", lambda: _FakeLibc([10, 11], lambda pid: (0, errno.ESRCH), holders=[10]))
    assert lookup_macos._socket_owner(LISTENING_8080) == 10, "a process gone since holds nothing"



# -- U3: the same file is the hook runner's macOS lookup (copied as dashboard_lookup.py) ------------------------------

def test_the_lookup_stands_alone_the_runner_imports_nothing_else():
    """The runner copies this ONE file beside itself: it may import the standard library only, never the plugin."""
    import ast
    tree = ast.parse(open(lookup_macos.__file__, encoding="utf-8").read())
    names = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    names |= {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.level == 0}
    assert not any(isinstance(node, ast.ImportFrom) and node.level for node in ast.walk(tree)), "a relative import"
    assert names <= set(sys.stdlib_module_names) | {"__future__"}, names - set(sys.stdlib_module_names)


def test_the_lookups_command_refuses_a_port_that_is_not_one(capsys):
    assert lookup_macos.main(["dashboard_lookup.py", "x"]) == 2 and capsys.readouterr().out.strip() == "{}"


@MAC
def test_the_lookups_command_names_this_listener_and_when_it_started(capsys):
    """What OpenClaw's verdict client reads (the TS SDK runs this file): this process, and the kernel's start time."""
    import json
    import time
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        assert lookup_macos.main(["dashboard_lookup.py", str(listener.getsockname()[1])]) == 0
    answer = json.loads(capsys.readouterr().out)
    assert answer["pid"] == os.getpid() and answer["start"] == lookup_macos.started(os.getpid())
    assert 0 < answer["start"] <= time.time()


def test_a_process_with_many_files_costs_one_copy_of_its_list(monkeypatch):
    """Every request to the dashboard asks who sent it, of every process: a copy per open file kept the hooks waiting (BB-422)."""
    from types import SimpleNamespace

    from plugins.blackbox.agent_hooks.protect.platform import macos
    copies = []

    class Listed:
        def __len__(self) -> int:
            return macos._PROC_FDINFO_SIZE * macos.MAX_FDS

        @property
        def raw(self) -> bytes:
            copies.append(1)
            return bytes(len(self))   # 4096 descriptors, none a socket

    monkeypatch.setattr(macos.ctypes, "create_string_buffer", lambda _size: Listed())
    libc = SimpleNamespace(proc_pidinfo=lambda *_asked: macos._PROC_FDINFO_SIZE * 2000)
    assert list(macos._tcp_sockets(libc, 1)) == [] and len(copies) == 1
