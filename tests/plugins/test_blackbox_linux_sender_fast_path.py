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


#: How many times faster than the scan it replaced the lookup must be. Measured with 800 sockets open: about 4x on
#: the Ubuntu 24.04 droplet (7 ms vs 29 ms), however loaded; a lookup that fell back to listing every socket is about
#: 1x. WHY a ratio, measured on the same machine in the same run, and not milliseconds: a shared CI runner measured
#: 5.31 ms against the old 5 ms limit with the code unchanged since 1.9.0 (BB-LINUX-124), while a slower lookup that
#: is still the right kind of lookup is no regression.
FASTER_THAN_THE_SCAN = 2.0
#: The ceiling a single lookup may never pass, whatever the machine (a lookup that hangs or loops).
CEILING_MS = 50.0
#: Rounds and calls per round; each measure is the median of its rounds, and the rounds interleave the two ways so the
#: runner's noise falls on both.
ROUNDS, CALLS = 7, 5


def _per_call_ms(lookup, calls: int) -> float:
    started = time.perf_counter()
    for _ in range(calls):
        assert lookup() is True
    return (time.perf_counter() - started) * 1000 / calls


def _scan(sender_port: int, dashboard_port: int) -> bool:
    """The scan the kernel lookup replaced: every TCP socket of the machine (psutil), then this process's."""
    import psutil
    return any(each.laddr and each.laddr.port == sender_port and each.raddr and each.raddr.port == dashboard_port
               and each.pid == os.getpid() for each in psutil.net_connections(kind="tcp"))


def _lookup_against_the_scan(lookup) -> tuple[float, float]:
    """(median ms per lookup, median ms per scan) with 800 sockets of this process open."""
    import statistics
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(512)
    clients, accepted = [], []
    try:
        for _ in range(400):
            clients.append(socket.create_connection(server.getsockname()))
            accepted.append(server.accept()[0])
        ports = (clients[-1].getsockname()[1], server.getsockname()[1])
        fast, slow = [], []
        for _ in range(ROUNDS):
            fast.append(_per_call_ms(lambda: lookup(*ports), CALLS))
            slow.append(_per_call_ms(lambda: _scan(*ports), 2))
        return statistics.median(fast), statistics.median(slow)
    finally:
        for sock in clients + accepted + [server]:
            sock.close()


@linux_only
def test_the_lookup_stays_fast_with_many_sockets_open():
    """BB-058's kernel lookup stays the cheap one with 800 sockets open: several times faster than the scan of every
    socket it replaced, on the same machine in the same run (see FASTER_THAN_THE_SCAN), and under a ceiling."""
    fast, slow = _lookup_against_the_scan(lambda sender, dashboard: linux.holds_connection(os.getpid(), sender, dashboard))
    assert fast < CEILING_MS, f"{fast:.2f} ms per lookup with 800 sockets open"
    assert slow / fast >= FASTER_THAN_THE_SCAN, f"the lookup ({fast:.2f} ms) is not {FASTER_THAN_THE_SCAN}x faster than the scan ({slow:.2f} ms)"


@linux_only
def test_a_lookup_that_scans_every_socket_is_caught():
    """The bound is not too loose: a "lookup" that lists every socket, as the code did before BB-058, fails it."""
    fast, slow = _lookup_against_the_scan(_scan)
    assert slow / fast < FASTER_THAN_THE_SCAN, (fast, slow)


CGROUP = "_cgroup"   # where the built tables keep their /sys/fs/cgroup (inside the built /proc: not a pid)
TEST_SCOPE = "/test.scope"


def _register(root, pid: int, parent: int, cgroup: str, readable: bool = True) -> None:
    """*pid*'s stat (its parent), cgroup line, children list (when *readable*), and its place in its
    parent's children list and its cgroup's cgroup.procs, as the kernel would show them."""
    folder = root / str(pid)
    (folder / "stat").write_text(f"{pid} (x) S {parent} {pid} {pid} 0 -1 0\n", encoding="ascii")
    (folder / "cgroup").write_text(f"0::{cgroup}\n", encoding="ascii")
    if readable:
        (folder / "task" / str(pid)).mkdir(parents=True, exist_ok=True)
        (folder / "task" / str(pid) / "children").touch()
    siblings = root / str(parent) / "task" / str(parent) / "children"
    if siblings.exists():
        siblings.write_text(siblings.read_text(encoding="ascii") + f"{pid} ", encoding="ascii")
    members = root / CGROUP / cgroup.lstrip("/") / "cgroup.procs"
    members.parent.mkdir(parents=True, exist_ok=True)
    with members.open("a", encoding="ascii") as listed:
        listed.write(f"{pid}\n")


def _uids(uid: int) -> str:
    """A status ``Uid:`` line's four ids for an ordinary process of *uid* (real, effective, saved, filesystem). WHY
    all four: ``<uid> 0 0 0`` is a setuid-root program, which the lookup treats as root's code (A2)."""
    return "\t".join([str(uid)] * 4)


def _proc(root, pid: int, links: list[str], uid: int | None = None, parent: int = 1, cgroup: str = TEST_SCOPE) -> None:
    fd = root / str(pid) / "fd"
    fd.mkdir(parents=True)
    (root / str(pid) / "status").write_text(f"Name:\tx\nUid:\t{_uids(os.getuid() if uid is None else uid)}\n", encoding="ascii")
    for number, target in enumerate(links):
        os.symlink(target, fd / str(number))
    _register(root, pid, parent, cgroup)


def test_the_one_holder_of_this_user_is_the_owner_and_two_is_could_not_tell(tmp_path, monkeypatch):
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, os.getuid()))
    _proc(tmp_path, 300, ["/dev/null", "socket:[555]"])
    _proc(tmp_path, 301, ["socket:[556]"])
    assert linux.connection_owner(40001, 9700, proc_root=str(tmp_path)) == 300
    assert linux.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=os.getuid() + 1) is None, "another user's: could not tell"
    _proc(tmp_path, 302, ["socket:[555]"])
    assert linux.connection_owner(40001, 9700, proc_root=str(tmp_path)) is None, "shared across a fork: could not tell"
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: None)
    assert linux.connection_owner(40001, 9700, proc_root=str(tmp_path)) is None, "no such connection"
    assert linux.connection_owner(0, 9700) is None


def own_view(root, *pids: int, parent: dict[int, int] | None = None) -> str:
    """A /proc of only *pids*: its root. Each process's
    descriptors and status are the kernel's real ones (links to /proc/<pid>); its parent (*parent*, else
    1), cgroup and children are built. WHY (CI, PR #75): on GitHub's runner a process of the same user
    related to the test (its ancestor or in its cgroup) can not be read, so the host's whole /proc
    rightly answers could-not-tell; a test of the real lookup must not depend on the machine it runs on.
    The rule for unreadable and hidden relatives is proven on built tables above."""
    parent = parent or {}
    for pid in pids:
        folder = root / str(pid)
        folder.mkdir(parents=True)
        for real in ("fd", "status"):
            os.symlink(f"/proc/{pid}/{real}", folder / real)
        _register(root, pid, parent.get(pid, 1), TEST_SCOPE)
    for pid in pids:   # a child listed before its parent's children file existed
        if parent.get(pid, 1) in pids and str(pid) not in (root / str(parent[pid]) / "task" / str(parent[pid]) / "children").read_text(encoding="ascii").split():
            with (root / str(parent[pid]) / "task" / str(parent[pid]) / "children").open("a", encoding="ascii") as listed:
                listed.write(f"{pid} ")
    return str(root)


@linux_only
def test_a_real_connection_s_client_end_belongs_to_the_process_holding_it(tmp_path):
    """The real kernel names the connection (sock_diag) and a real process's real descriptors hold it; a second
    real process holding it too (inherited) makes it could-not-tell. WHY child processes hold the client end,
    not this one (A1): the lookup never names the process it runs in, which is the dashboard's."""
    import subprocess
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    client = socket.create_connection(server.getsockname())
    accepted, _ = server.accept()
    ports = (client.getsockname()[1], server.getsockname()[1])
    holders = [subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE,
                                pass_fds=[client.fileno()]) for _ in range(2)]
    client.close()   # only the two children hold the client end now
    try:
        one = own_view(tmp_path / "one", holders[0].pid)
        assert linux.connection_owner(*ports, proc_root=one) == holders[0].pid
        two = own_view(tmp_path / "two", holders[0].pid, holders[1].pid)
        assert linux.connection_owner(*ports, proc_root=two) is None
    finally:
        for holder in holders:
            holder.communicate(b"", timeout=30)
        for sock in (accepted, server):
            sock.close()


def test_an_unreadable_process_of_this_user_never_stops_the_readable_holder_being_named(tmp_path, monkeypatch):
    """Positive placement (security review; A3 refused): an undumpable process of this user (its /proc folder root's,
    its fds unreadable) proves nothing either way, so it is ignored and the one readable holder is named. Before,
    it made the answer could-not-tell, which refused the person's browser beside gpg-agent."""
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, os.getuid()))
    _proc(tmp_path, 300, ["socket:[555]"])
    hidden = tmp_path / "301"
    (hidden).mkdir()
    (hidden / "status").write_text(f"Uid:\t{_uids(os.getuid())}\n", encoding="ascii")   # no fd folder: unreadable
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) == 300
    _proc(tmp_path, 302, ["socket:[555]"], uid=os.getuid() + 7)
    (hidden / "status").write_text(f"Uid:\t{_uids(os.getuid() + 7)}\n", encoding="ascii")
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) == 300, "another user's processes are not looked at"


def test_one_known_process_with_many_descriptors_still_gets_an_answer(tmp_path, monkeypatch):
    """BB-065 (live round): a runner past 4,096 descriptors that does not hold the connection read as
    could-not-tell, so the slow path ran on every event. One known process is looked through up to a
    much larger bound; past it, still could-not-tell, never a guessed answer."""
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, os.getuid()))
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
        (folder / "status").write_text(f"Uid:\t{_uids(os.getuid())}\n", encoding="ascii")
        _register(root, pid, parent, cgroup, readable=False)
    else:
        _proc(root, pid, links, parent=parent, cgroup=cgroup)


BROWSER_SCOPE = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-1.scope"


def test_an_undumpable_process_that_could_not_share_the_socket_does_not_hide_the_owner(tmp_path, monkeypatch):
    """CI (GitHub's Linux runner) and every systemd login: (sd-pam), ssh-agent and gpg-agent are this
    user's and undumpable, so the owner was never named and browser pairing was refused. A process
    that is neither the holder's ancestor nor its descendant, in another cgroup, could not have
    the socket by inheritance: it does not hide the holder."""
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, os.getuid()))
    _family(tmp_path, 900, 1, "/user.slice/user-1000.slice/user@1000.service/init.scope", ["socket:[1]"])   # systemd --user
    _family(tmp_path, 901, 900, "/user.slice/user-1000.slice/user@1000.service/init.scope")                 # (sd-pam): unreadable
    _family(tmp_path, 950, 900, "/user.slice/user-1000.slice/user@1000.service/app.slice/ssh-agent.service")  # ssh-agent: unreadable
    _family(tmp_path, 300, 900, BROWSER_SCOPE, ["socket:[555]"])
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) == 300


@pytest.mark.parametrize("relation", ["ancestor", "descendant", "same cgroup", "cgroup unreadable"])
def test_an_undumpable_parent_or_child_is_could_not_tell_and_any_other_is_ignored(tmp_path, monkeypatch, relation):
    """Positive placement with its one exception (review C1): an undumpable PARENT or CHILD of the one readable holder
    is where an inherited copy of the connection sits, so the answer is could-not-tell; an undumpable process merely
    in the browser's cgroup, or with no cgroup to read, is ignored and the browser is named. What this gives up,
    stated: an agent's undumpable process sharing the connection but neither (through a parent that exited, or an
    SCM_RIGHTS message) is not seen; only an agent outside Blackbox's sandbox can do that (BB-LINUX-113)."""
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, os.getuid()))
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
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) == (None if relation in ("ancestor", "descendant") else 300), relation


def _root(root, pid: int, parent: int, command: bytes, cgroup: str = "/system.slice/ssh.service") -> None:
    """A root process (another user's: only its stat, status and cmdline are read)."""
    folder = root / str(pid)
    folder.mkdir(parents=True)
    (folder / "status").write_text("Uid:\t0\t0\t0\t0\n", encoding="ascii")
    (folder / "cmdline").write_bytes(command)
    _register(root, pid, parent, cgroup)


SESSION = "/user.slice/user-1000.slice/session-4.scope"


def _ssh_session(root, monitor: bytes = b"sshd: admin [priv]\x00", monitor_pid: int = 1380) -> None:
    """Live round (bb-r37-u24c, curl over ssh): the person's sshd session process (undumpable: it changed
    user from root) is the asker's ancestor and in its session scope; its parent is root's sshd."""
    _root(root, monitor_pid, 1, monitor, SESSION)
    _family(root, 1393, monitor_pid, SESSION)                       # "sshd: admin@notty": unreadable
    _family(root, 1394, 1393, SESSION, ["socket:[7]"])              # the shell
    _family(root, 1400, 1394, SESSION, ["socket:[555]"])            # curl, the asker


def test_the_persons_ssh_session_the_dashboard_and_sd_pam_do_not_hide_the_asker(tmp_path, monkeypatch):
    """Live round (bb-r37-u24c): pairing answered 403 "could not tell which program asked" on every Linux
    machine. Unreadable there: the dashboard itself, (sd-pam), and the sshd session the asker runs in.
    The dashboard is never the program that asks; the sshd session's parent is root's sshd, so it runs
    sshd's own code (an undumpable process keeps its code), which never hands a dashboard connection down."""
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, os.getuid()))
    _ssh_session(tmp_path)
    _family(tmp_path, 907, 1, "/user.slice/user-1000.slice/user@1000.service/init.scope", ["socket:[1]"])
    _family(tmp_path, 935, 907, "/user.slice/user-1000.slice/user@1000.service/init.scope")    # (sd-pam)
    _family(tmp_path, os.getpid(), 907, SESSION)                                                  # the dashboard
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) == 1400


@pytest.mark.parametrize("parent", ["init", "cron", "a title the person set"])
def test_an_unreadable_parent_under_any_parent_makes_it_could_not_tell(tmp_path, monkeypatch, parent):
    """An undumpable PARENT of the asker, orphaned to init, run from the person's crontab, or under a parent that
    only calls itself sshd, could have made the connection and started the asker with it (review C1 of the positive
    placement): could-not-tell. The person's own sshd session is the asker's grandparent (its shell between), so a
    real ssh login still names the asker (the ssh session test above)."""
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, os.getuid()))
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
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, os.getuid()))
    _ssh_session(tmp_path)
    _family(tmp_path, 935, 1, SESSION)
    assert connections.holds_connection(1400, 40001, 9700, proc_root=str(tmp_path)) is True
    assert connections.holds_connection(1394, 40001, 9700, proc_root=str(tmp_path)) is False


@pytest.mark.parametrize("holds_it", [False, True])
def test_a_related_process_past_the_scan_s_bound_is_read_whole_before_it_hides_the_owner(tmp_path, monkeypatch, holds_it):
    """CI (GitHub's runner) and a VM's system service: a READABLE parent with 5,000 descriptors was past
    the scan's per-process bound (4,096) and so counted as unreadable: as the asker's ancestor it made
    every answer could-not-tell. A related process past that bound is read again up to the one-process
    bound: one that does not hold the socket does not hide the owner, one that does is a second holder."""
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, os.getuid()))
    links = ["/dev/null"] * 5000 + (["socket:[555]"] if holds_it else [])
    _family(tmp_path, 299, 1, BROWSER_SCOPE, links)
    _family(tmp_path, 300, 299, BROWSER_SCOPE, ["socket:[555]"])
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) == (None if holds_it else 300)


def test_an_unread_process_that_is_no_relative_of_the_holder_is_skipped(tmp_path, monkeypatch):
    """BB-LINUX-PENDING-6a354f (red-team): one readable process of the person's with more descriptors than the
    lookup's re-read budget made the WHOLE lookup could-not-tell, so any program holding many files (an editor, a
    build) refused every pairing. An unread process that is neither the holder nor its parent or child is skipped,
    as an unreadable one is; the budget still bounds the work (review of b83b651e9a)."""
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, os.getuid()))
    monkeypatch.setattr(connections, "REREAD_BUDGET", 1_000)
    _family(tmp_path, 300, 1, BROWSER_SCOPE, ["socket:[555]"])
    _family(tmp_path, 301, 1, BROWSER_SCOPE, ["/dev/null"] * 5000)        # past the scan's bound and the budget
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) == 300


@pytest.mark.parametrize("relation", ["parent", "child"])
def test_an_unread_parent_or_child_of_the_holder_is_still_could_not_tell(tmp_path, monkeypatch, relation):
    """The same bound on the holder's parent or child: it may hold an inherited copy, and it was not read through,
    so the answer stays could-not-tell, never the holder's name (review C1)."""
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, os.getuid()))
    monkeypatch.setattr(connections, "REREAD_BUDGET", 1_000)
    if relation == "parent":
        _family(tmp_path, 299, 1, BROWSER_SCOPE, ["/dev/null"] * 5000)
        _family(tmp_path, 300, 299, BROWSER_SCOPE, ["socket:[555]"])
    else:
        _family(tmp_path, 300, 1, BROWSER_SCOPE, ["socket:[555]"])
        _family(tmp_path, 301, 300, BROWSER_SCOPE, ["/dev/null"] * 5000)
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) is None, relation


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
@pytest.mark.parametrize("descriptors", [1, 5000], ids=["read by the scan", "read again past the scan's bound"])
def test_a_process_whose_descriptors_are_listed_but_not_readable_is_ignored(tmp_path, monkeypatch, descriptors):
    """BB-LINUX-115 made a listable-but-unreadable process (mode 0444, or one toggling PR_SET_DUMPABLE) could-not-tell
    instead of "holds nothing"; under positive placement it is unreadable, so it is ignored, whether the scan or the
    re-read past its bound meets the refused link, and the readable holder is named. It is never taken as holding
    nothing to name ITSELF: a process whose links can not be read is never named."""
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, os.getuid()))
    _family(tmp_path, 300, 1, BROWSER_SCOPE, ["socket:[555]"])
    _family(tmp_path, 301, 1, BROWSER_SCOPE, ["/dev/null"] * (descriptors - 1) + ["socket:[555]"])
    fd = tmp_path / "301" / "fd"
    fd.chmod(0o444)   # listable, its links not readable
    try:
        assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) == 300
        (tmp_path / "300" / "fd" / "0").unlink()   # the readable one no longer holds it: only the unreadable one does
        assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) is None
    finally:
        fd.chmod(0o755)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
def test_a_process_whose_status_can_not_be_read_is_ignored(tmp_path, monkeypatch):
    """Whose a process is can not be told when its status can not be read (hidepid, a race): it is ignored like any
    process that can not be read, and the readable holder is named; a process gone between the listing and the read
    changes nothing."""
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, os.getuid()))
    _family(tmp_path, 300, 1, BROWSER_SCOPE, ["socket:[555]"])
    _family(tmp_path, 301, 1, BROWSER_SCOPE, ["socket:[555]"])
    status = tmp_path / "301" / "status"
    status.chmod(0)
    try:
        assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) == 300
    finally:
        status.chmod(0o644)
    (tmp_path / "302").mkdir()   # gone between the listing and the read: no status at all
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path)) is None   # 301 readable again: two holders


# -- BB-LINUX-117: /proc mounted hidepid=1 (noaccess) or hidepid=2 (invisible) ----------------------------
# Live on bb-r37-u24c at 7f8ffb74e0: hidepid=1 refused every pairing (every other user's process read as
# UNKNOWN_UID), and hidepid=2 NAMED the asker under an undumpable parent (the person's own undumpable
# processes are invisible, so a hidden holder was never listed). What an unprivileged reader can still see
# under both (checked there): the holder's own stat chain, its processes' children lists and its cgroup's
# cgroup.procs name the hidden processes; their own /proc entries are EACCES (1) or missing (2).

SERVICE = "/system.slice/run-u30.service"
LAYOUTS = ("ssh", "plain service", "undumpable parent", "5,000-fd parent")


def _server(root, layout: str) -> tuple[int, list[int]]:
    """A single-user server as the live round had it: (the asker's pid, the pids hidepid hides from the
    person: the person's undumpable processes and every other user's)."""
    hidden = [600, 935]
    _root(root, 600, 1, b"/usr/lib/systemd/systemd-journald\x00", "/system.slice/systemd-journald.service")
    _family(root, 907, 1, "/user.slice/user-1000.slice/user@1000.service/init.scope", ["socket:[1]"])   # systemd --user
    _family(root, 935, 907, "/user.slice/user-1000.slice/user@1000.service/init.scope")                 # (sd-pam)
    if layout == "ssh":
        _ssh_session(root)
        return 1400, hidden + [1380, 1393]
    if layout == "undumpable parent":
        _family(root, 2000, 1, SERVICE)
        hidden.append(2000)
    else:
        _family(root, 2000, 1, SERVICE, ["/dev/null"] * (5000 if layout == "5,000-fd parent" else 1))
    _family(root, 2001, 2000, SERVICE, ["socket:[555]"])
    return 2001, hidden


def _hide(root, pids: list[int], mode: int) -> None:
    """hidepid=1: their /proc entries are listed but nothing in them can be read; 2: they are not there."""
    import shutil
    for pid in pids:
        if mode == 1:
            (root / str(pid)).chmod(0)
        elif mode == 2:
            shutil.rmtree(root / str(pid))


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
@pytest.mark.parametrize("mode", [0, 1, 2], ids=["hidepid=0", "hidepid=1", "hidepid=2"])
@pytest.mark.parametrize("layout", LAYOUTS)
def test_pairing_on_a_server_answers_the_same_whatever_proc_hides(tmp_path, monkeypatch, mode, layout):
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, os.getuid()))
    asker, hidden = _server(tmp_path, layout)
    _hide(tmp_path, hidden, mode)
    try:
        owner = connections.connection_owner(40001, 9700, proc_root=str(tmp_path))
    finally:
        for pid in hidden:
            if (tmp_path / str(pid)).exists():
                (tmp_path / str(pid)).chmod(0o755)
    # Positive placement: whatever /proc hides, the hidden and unreadable processes (the person's undumpable ones,
    # the sshd session, other users') are ignored, never a reason not to name the one readable holder; but an
    # undumpable PARENT of it is where an inherited copy sits (review C1), whatever /proc hides: could-not-tell.
    assert owner == (None if layout == "undumpable parent" else asker)


