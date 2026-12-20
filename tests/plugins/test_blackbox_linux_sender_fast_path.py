"""The hook sender's connection found by one kernel lookup on Linux (BB-058).

The dashboard checks that a hook event came over a connection the agent's own hook runner holds.
psutil lists every TCP socket of the machine to answer it (about 6 ms per thousand rows);
``holds_connection`` asks the kernel once, by ``NETLINK_SOCK_DIAG``, for the exact loopback
connection (sender port to dashboard port) and looks for its inode among the runner's own
descriptors.

Contracts:
* the request names exactly that connection (family, TCP, ports in network order, the loopback
  address on both ends, no cookie) and is a lookup, not a dump;
* a reply's inode is read from its inet_diag_msg; an error reply (no such socket) is None;
* on Linux: a real loopback connection is held by this process and not by another, a port nobody
  connected from is "could not tell" (None, so psutil decides), and a lookup stays fast with many
  sockets open.
"""

from __future__ import annotations

import os
import socket
import struct
import sys
import time

import pytest

from plugins.blackbox.agent_hooks.observe.platform import linux
from plugins.blackbox.agent_hooks.observe.platform.linux import connections

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="NETLINK_SOCK_DIAG is Linux's")


def test_the_request_names_exactly_the_loopback_connection():
    raw = linux.sock_diag_request(socket.AF_INET, 40001, 9700, "127.0.0.1", sequence=7)
    length, kind, flags, sequence, _pid = struct.unpack_from("=IHHII", raw)
    assert (length, kind, flags, sequence) == (len(raw), linux.SOCK_DIAG_BY_FAMILY, linux.NLM_F_REQUEST, 7), "a lookup, never a dump"
    family, protocol = raw[16], raw[17]
    assert (family, protocol) == (socket.AF_INET, 6)
    sport, dport = struct.unpack_from("!HH", raw, 24)
    assert (sport, dport) == (40001, 9700)
    assert raw[28:32] == socket.inet_aton("127.0.0.1") and raw[44:48] == socket.inet_aton("127.0.0.1")
    assert struct.unpack_from("=II", raw, 64) == (linux.INET_DIAG_NOCOOKIE, linux.INET_DIAG_NOCOOKIE)
    v6 = linux.sock_diag_request(socket.AF_INET6, 1, 2, "::1")
    assert v6[28:44] == socket.inet_pton(socket.AF_INET6, "::1")


def test_a_replys_inode_is_read_and_an_error_reply_is_none():
    inode = 424242
    message = struct.pack("=BBBB", socket.AF_INET, 1, 0, 0) + b"\0" * 48 + struct.pack("=IIIII", 0, 0, 0, 1000, inode)
    reply = struct.pack("=IHHII", 16 + len(message), linux.SOCK_DIAG_BY_FAMILY, 0, 1, 0) + message
    assert linux.sock_diag_inode(reply) == inode
    error = struct.pack("=IHHII", 36, linux.NLMSG_ERROR, 0, 1, 0) + struct.pack("=i", -2) + b"\0" * 16
    assert linux.sock_diag_inode(error) is None
    assert linux.sock_diag_inode(reply[:40]) is None, "a cut reply is not an answer"
    listening = struct.pack("=BBBB", socket.AF_INET, 10, 0, 0) + b"\0" * 48 + struct.pack("=IIIII", 0, 0, 0, 1000, inode)
    reply = struct.pack("=IHHII", 16 + len(listening), linux.SOCK_DIAG_BY_FAMILY, 0, 1, 0) + listening
    assert linux.sock_diag_inode(reply) is None, "a LISTENING socket on that port says nothing about the runner"


def test_bad_input_is_could_not_tell():
    assert linux.holds_connection(0, 1, 2) is None
    assert linux.holds_connection(os.getpid(), 0, 9700) is None


@linux_only
def test_a_real_loopback_connection_is_held_by_this_process():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    client = socket.create_connection(server.getsockname())
    accepted, _ = server.accept()
    try:
        sender_port, dashboard_port = client.getsockname()[1], server.getsockname()[1]
        assert linux.holds_connection(os.getpid(), sender_port, dashboard_port) is True
        assert linux.holds_connection(os.getppid(), sender_port, dashboard_port) in (False, None), "another process does not hold it"
        unused = socket.socket()
        unused.bind(("127.0.0.1", 0))
        port = unused.getsockname()[1]
        unused.close()
        assert linux.holds_connection(os.getpid(), port, dashboard_port) is None, "no such connection: psutil decides"
    finally:
        for sock in (client, accepted, server):
            sock.close()


@linux_only
def test_the_lookup_stays_fast_with_many_sockets_open():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(512)
    clients, accepted = [], []
    try:
        for _ in range(400):
            clients.append(socket.create_connection(server.getsockname()))
            accepted.append(server.accept()[0])
        sender_port = clients[-1].getsockname()[1]
        started = time.perf_counter()
        for _ in range(20):
            assert linux.holds_connection(os.getpid(), sender_port, server.getsockname()[1]) is True
        each_ms = (time.perf_counter() - started) * 1000 / 20
        assert each_ms < 5, f"{each_ms:.2f} ms per lookup with 800 sockets open"
    finally:
        for sock in clients + accepted + [server]:
            sock.close()


def _proc(root, pid: int, links: list[str], uid: int | None = None) -> None:
    fd = root / str(pid) / "fd"
    fd.mkdir(parents=True)
    (root / str(pid) / "status").write_text(f"Name:\tx\nUid:\t{os.getuid() if uid is None else uid}\t0\t0\t0\n", encoding="ascii")
    for number, target in enumerate(links):
        os.symlink(target, fd / str(number))


def test_the_one_holder_of_this_user_is_the_owner_and_two_is_could_not_tell(tmp_path, monkeypatch):
    monkeypatch.setattr(connections, "_connection_inode", lambda client, server: 555)
    _proc(tmp_path, 300, ["/dev/null", "socket:[555]"])
    _proc(tmp_path, 301, ["socket:[556]"])
    assert linux.connection_owner(40001, 9700, proc_root=str(tmp_path)) == 300
    assert linux.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=os.getuid() + 1) is None, "another user's: could not tell"
    _proc(tmp_path, 302, ["socket:[555]"])
    assert linux.connection_owner(40001, 9700, proc_root=str(tmp_path)) is None, "shared across a fork: could not tell"
    monkeypatch.setattr(connections, "_connection_inode", lambda client, server: None)
    assert linux.connection_owner(40001, 9700, proc_root=str(tmp_path)) is None, "no such connection"
    assert linux.connection_owner(0, 9700) is None


@linux_only
def test_a_real_connection_s_client_end_belongs_to_this_process():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    client = socket.create_connection(server.getsockname())
    accepted, _ = server.accept()
    try:
        assert linux.connection_owner(client.getsockname()[1], server.getsockname()[1]) == os.getpid()
    finally:
        for sock in (client, accepted, server):
            sock.close()


def test_a_holder_of_this_user_that_can_not_be_looked_through_is_could_not_tell(tmp_path, monkeypatch):
    """Review: an undumpable or hidden process of this user (its /proc folder root's, its fds
    unreadable) holding the socket left a forked sibling named alone. It is this user's by the real
    uid in its status, and an unreadable one makes the answer could-not-tell."""
    monkeypatch.setattr(connections, "_connection_inode", lambda client, server: 555)
    _proc(tmp_path, 300, ["socket:[555]"])
    hidden = tmp_path / "301"
    (hidden).mkdir()
    (hidden / "status").write_text(f"Uid:\t{os.getuid()}\t0\t0\t0\n", encoding="ascii")   # no fd folder: unreadable
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) is None
    _proc(tmp_path, 302, ["socket:[555]"], uid=os.getuid() + 7)
    (hidden / "status").write_text(f"Uid:\t{os.getuid() + 7}\t0\t0\t0\n", encoding="ascii")
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) == 300, "another user's processes are not looked at"


def test_one_known_process_with_many_descriptors_still_gets_an_answer(tmp_path, monkeypatch):
    """BB-065 (live round): a runner past 4,096 descriptors that does not hold the connection read as
    could-not-tell, so the slow path ran on every event. One known process is looked through up to a
    much larger bound; past it, still could-not-tell, never a guessed answer."""
    monkeypatch.setattr(connections, "_connection_inode", lambda client, server: 555)
    _proc(tmp_path, 400, ["/dev/null"] * 5000)
    assert connections.holds_connection(400, 40001, 9700, proc_root=str(tmp_path)) is False
    monkeypatch.setattr(connections, "_MAX_FDS_ONE", 100)
    assert connections.holds_connection(400, 40001, 9700, proc_root=str(tmp_path)) is None



def _family(root, pid: int, parent: int, cgroup: str, links: list[str] | None = None) -> None:
    """A process of this user with its parent (stat) and cgroup; *links* None = descriptors unreadable
    (an undumpable process: its /proc folder is root's)."""
    folder = root / str(pid)
    if links is None:
        folder.mkdir(parents=True)
        (folder / "status").write_text(f"Uid:\t{os.getuid()}\t0\t0\t0\n", encoding="ascii")
    else:
        _proc(root, pid, links)
    (folder / "stat").write_text(f"{pid} (x) S {parent} {pid} {pid} 0 -1 0\n", encoding="ascii")
    (folder / "cgroup").write_text(f"0::{cgroup}\n", encoding="ascii")


BROWSER_SCOPE = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-1.scope"


def test_an_undumpable_process_that_could_not_share_the_socket_does_not_hide_the_owner(tmp_path, monkeypatch):
    """CI (GitHub's Linux runner) and every systemd login: (sd-pam), ssh-agent and gpg-agent are this
    user's and undumpable, so the owner was never named and browser pairing was refused. A process
    that is neither the holder's ancestor nor its descendant, in another cgroup, could not have
    the socket by inheritance: it does not hide the holder."""
    monkeypatch.setattr(connections, "_connection_inode", lambda client, server: 555)
    _family(tmp_path, 900, 1, "/user.slice/user-1000.slice/user@1000.service/init.scope", ["socket:[1]"])   # systemd --user
    _family(tmp_path, 901, 900, "/user.slice/user-1000.slice/user@1000.service/init.scope")                 # (sd-pam): unreadable
    _family(tmp_path, 950, 900, "/user.slice/user-1000.slice/user@1000.service/app.slice/ssh-agent.service")  # ssh-agent: unreadable
    _family(tmp_path, 300, 900, BROWSER_SCOPE, ["socket:[555]"])
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) == 300


@pytest.mark.parametrize("relation", ["ancestor", "descendant", "same cgroup", "cgroup unreadable"])
def test_an_undumpable_process_that_could_share_the_socket_still_makes_it_could_not_tell(tmp_path, monkeypatch, relation):
    """An agent's undumpable process that made the connection and started a real browser with it
    (inherited), or one of the browser's own children, could write on the browser's connection: the
    owner stays could-not-tell, as before."""
    monkeypatch.setattr(connections, "_connection_inode", lambda client, server: 555)
    other = "/user.slice/user-1000.slice/user@1000.service/app.slice/other.scope"
    if relation == "ancestor":
        _family(tmp_path, 299, 1, other)
        _family(tmp_path, 300, 299, BROWSER_SCOPE, ["socket:[555]"])
    elif relation == "descendant":
        _family(tmp_path, 300, 1, BROWSER_SCOPE, ["socket:[555]"])
        _family(tmp_path, 301, 300, other)
    elif relation == "same cgroup":
        _family(tmp_path, 300, 1, BROWSER_SCOPE, ["socket:[555]"])
        _family(tmp_path, 301, 1, BROWSER_SCOPE)
    else:
        _family(tmp_path, 300, 1, BROWSER_SCOPE, ["socket:[555]"])
        _family(tmp_path, 301, 1, other)
        (tmp_path / "301" / "cgroup").unlink()
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) is None, relation


def _root(root, pid: int, parent: int, command: bytes) -> None:
    """A root process (another user's: only its stat, status and cmdline are read)."""
    folder = root / str(pid)
    folder.mkdir(parents=True)
    (folder / "status").write_text("Uid:\t0\t0\t0\t0\n", encoding="ascii")
    (folder / "stat").write_text(f"{pid} (sshd) S {parent} {pid} {pid} 0 -1 0\n", encoding="ascii")
    (folder / "cmdline").write_bytes(command)


SESSION = "/user.slice/user-1000.slice/session-4.scope"


def _ssh_session(root, monitor: bytes = b"sshd: admin [priv]\x00", monitor_pid: int = 1380) -> None:
    """Live round (bb-r37-u24c, curl over ssh): the person's sshd session process (undumpable: it changed
    user from root) is the asker's ancestor and in its session scope; its parent is root's sshd."""
    _root(root, monitor_pid, 1, monitor)
    _family(root, 1393, monitor_pid, SESSION)                       # "sshd: admin@notty": unreadable
    _family(root, 1394, 1393, SESSION, ["socket:[7]"])              # the shell
    _family(root, 1400, 1394, SESSION, ["socket:[555]"])            # curl, the asker


def test_the_persons_ssh_session_the_dashboard_and_sd_pam_do_not_hide_the_asker(tmp_path, monkeypatch):
    """Live round (bb-r37-u24c): pairing answered 403 "could not tell which program asked" on every Linux
    machine. Unreadable there: the dashboard itself, (sd-pam), and the sshd session the asker runs in.
    The dashboard is never the program that asks; the sshd session's parent is root's sshd, so it runs
    sshd's own code (an undumpable process keeps its code), which never hands a dashboard connection down."""
    monkeypatch.setattr(connections, "_connection_inode", lambda client, server: 555)
    _ssh_session(tmp_path)
    _family(tmp_path, 907, 1, "/user.slice/user-1000.slice/user@1000.service/init.scope", ["socket:[1]"])
    _family(tmp_path, 935, 907, "/user.slice/user-1000.slice/user@1000.service/init.scope")    # (sd-pam)
    _family(tmp_path, os.getpid(), 907, SESSION)                                                  # the dashboard
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) == 1400


@pytest.mark.parametrize("parent", ["init", "cron", "a title the person set"])
def test_an_unreadable_ancestor_whose_parent_is_not_roots_sshd_still_makes_it_could_not_tell(tmp_path, monkeypatch, parent):
    """An agent's undumpable process orphaned to init, run from the person's crontab, or under a parent
    that only CALLS itself sshd (the person's own process) could have made the connection and started
    the asker with it."""
    monkeypatch.setattr(connections, "_connection_inode", lambda client, server: 555)
    if parent == "init":
        _family(tmp_path, 1393, 1, SESSION)
    elif parent == "cron":
        _root(tmp_path, 1380, 1, b"/usr/sbin/CRON\x00-f\x00")
        _family(tmp_path, 1393, 1380, SESSION)
    else:
        _family(tmp_path, 1380, 1, SESSION, ["socket:[3]"])
        (tmp_path / "1380" / "cmdline").write_bytes(b"sshd: admin [priv]\x00")
        _family(tmp_path, 1393, 1380, SESSION)
    _family(tmp_path, 1400, 1393, SESSION, ["socket:[555]"])
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) is None, parent


def test_the_sender_fast_path_reads_only_the_runners_own_descriptors(tmp_path, monkeypatch):
    """holds_connection asks about ONE known process: unreadable processes elsewhere never change it."""
    monkeypatch.setattr(connections, "_connection_inode", lambda client, server: 555)
    _ssh_session(tmp_path)
    _family(tmp_path, 935, 1, SESSION)
    assert connections.holds_connection(1400, 40001, 9700, proc_root=str(tmp_path)) is True
    assert connections.holds_connection(1394, 40001, 9700, proc_root=str(tmp_path)) is False
