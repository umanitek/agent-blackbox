"""Red-team of the Linux positive socket placement (connections.connection_owner, FIX-1233/DEC-393): the
asker is the ONE readable process of the person holding exactly the connection's socket (sock_diag inode +
the uid that made the socket); unreadable processes are IGNORED.

This replaced the model where an unreadable process that could share the socket (by ancestry or cgroup) made
the answer could-not-tell. The change was deliberate (every systemd login carries undumpable processes of the
person's own — ssh-agent, gpg-agent, sd-pam — that made real pairing fail), with the typed pairing code
(BB-LINUX-113) as the real boundary. This takes the agent's side and confirms what the change exposes and
what still holds.

PRIVATE security red-team (2026-12-24); findings reported through Foreman, never a public issue.

In-process tests fake /proc (connection_owner reads only /proc/<pid>/{fd,status}; the socket comes from
_loopback_socket, stubbed). Live tests open real sockets and ask the real kernel — Linux only, REQUIRE flag
BLACKBOX_REQUIRE_SOCK_DIAG=1 turns an early skip into a failure on a bench (LES-257).
"""

from __future__ import annotations

import os
import socket
import sys

import pytest

from plugins.blackbox.agent_hooks.observe.platform import linux
from plugins.blackbox.agent_hooks.observe.platform.linux import connections

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="sock_diag is Linux's")
UID = os.getuid()
INODE = 555


def _proc(root, pid: int, *, holds: bool, uid: int = UID, readable: bool = True, extra_fds: int = 0, parent: int = 1) -> None:
    """A fake /proc/<pid>: its status (real uid), stat (its *parent*) and children list, which the kernel shows for
    every process (the parent/child check of 1980b642bf reads them), and, when *readable*, an fd folder that holds
    the socket or not. An unreadable process has no fd folder (listdir raises -> None). *extra_fds* adds links."""
    folder = root / str(pid)
    folder.mkdir(parents=True)
    (folder / "status").write_text(f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n", encoding="ascii")
    (folder / "stat").write_text(f"{pid} (x) S {parent} {pid} {pid} 0 -1 0\n", encoding="ascii")
    (folder / "task" / str(pid)).mkdir(parents=True)
    (folder / "task" / str(pid) / "children").touch()
    siblings = root / str(parent) / "task" / str(parent) / "children"
    if siblings.exists():
        siblings.write_text(siblings.read_text(encoding="ascii") + f"{pid} ", encoding="ascii")
    if not readable:
        return
    fd = folder / "fd"
    fd.mkdir()
    links = ([f"socket:[{INODE}]"] if holds else []) + [f"socket:[{9000 + i}]" for i in range(extra_fds)] + ["/dev/null"]
    for number, target in enumerate(links):
        os.symlink(target, fd / str(number))


@pytest.fixture
def placed(monkeypatch):
    """connection_owner sees the connection's socket as (INODE, UID) from the kernel."""
    monkeypatch.setattr(connections, "_loopback_socket", lambda client, server: (INODE, UID))
    return lambda root: connections.connection_owner(40001, 9700, proc_root=str(root), uid=UID)


def test_a_readable_holder_is_named_even_when_an_unreadable_sibling_also_holds_it(tmp_path, placed):
    """THE WIDENED RESIDUAL (confirmed): an unreadable process that also holds the socket is ignored, so a
    readable holder is named alone. The agent's real, undumpable process (B) holds a copy of the connection; a
    readable process (A) with no agent in its ancestry also holds it (handed over / a detached inherited fd). A
    is named -> process_asker then sees no agent and the browser pairs as the person. The old model made this
    could-not-tell (B could share); positive placement names A. Exposed to an UNSANDBOXED agent only (a
    sandbox scope survives a double fork and is seen by asker.agent_scope_of); the fix is BB-LINUX-113.
    The accepted residual (DEC-395) while B is neither A's parent nor its child (detached by a double fork, or a
    copy handed over); this test keeps it visible."""
    _proc(tmp_path, 2000, holds=True, readable=True)    # A: a readable holder with no agent ancestry (the decoy/handed-to)
    _proc(tmp_path, 2001, holds=True, readable=False)   # B: the agent's own undumpable process, also holding it — IGNORED
    assert placed(tmp_path) == 2000


@pytest.mark.parametrize("relation", ["parent", "child"])
def test_an_unreadable_parent_or_child_of_the_readable_holder_is_could_not_tell(tmp_path, placed, relation):
    """The inherited copy (review C1, 1980b642bf): when B, the agent's undumpable process, is A's parent (it opened
    the connection and started A, which inherited the socket) or A's child, the answer is could-not-tell."""
    if relation == "parent":
        _proc(tmp_path, 2001, holds=True, readable=False)
        _proc(tmp_path, 2000, holds=True, readable=True, parent=2001)
    else:
        _proc(tmp_path, 2000, holds=True, readable=True)
        _proc(tmp_path, 2001, holds=True, readable=False, parent=2000)
    assert placed(tmp_path) is None, relation


def test_an_unreadable_holder_alone_is_could_not_tell(tmp_path, placed):
    """When the ONLY holder is unreadable, there is no readable holder: could-not-tell (None). v1 then answers
    UNIDENTIFIED with a HIGH finding if the owner key was used — the safe side."""
    _proc(tmp_path, 2001, holds=True, readable=False)
    _proc(tmp_path, 2002, holds=False, readable=True)   # a readable process that does not hold it
    assert placed(tmp_path) is None


def test_two_readable_holders_is_could_not_tell(tmp_path, placed):
    """Two readable holders (a fork, or an agent that adds a second same-uid readable holder) -> None. An agent
    can force could-not-tell this way, but it is a denial, not a wrong attribution."""
    _proc(tmp_path, 2000, holds=True, readable=True)
    _proc(tmp_path, 2003, holds=True, readable=True)
    assert placed(tmp_path) is None


def test_a_socket_made_by_another_uid_is_not_placed(tmp_path, monkeypatch):
    """The kernel names the uid that MADE the socket; when it is not this user's, the connection is not placed
    (None), whoever holds a descriptor to it. A socket an agent running as another uid made can not be pinned
    on the person."""
    monkeypatch.setattr(connections, "_loopback_socket", lambda client, server: (INODE, UID + 1))
    _proc(tmp_path, 2000, holds=True, readable=True)
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=UID) is None


def test_a_holder_of_another_uid_is_ignored(tmp_path, placed):
    """A process of another uid holding the socket is not this user's and is not counted; with no holder of
    this user, could-not-tell."""
    _proc(tmp_path, 2000, holds=True, readable=True, uid=UID + 7)
    assert placed(tmp_path) is None


def test_a_huge_fd_readable_process_no_longer_forces_could_not_tell(tmp_path, placed, monkeypatch):
    """DENIAL (low, BB-LINUX-PENDING-6a354f, fixed in 745764623f): a same-uid readable process with more descriptors
    than the scan reads (and the lookup's re-read budget) is UNREAD; it made the whole lookup could-not-tell, even
    though it does not hold the socket. It is now skipped while it is neither the holder's parent nor its child."""
    monkeypatch.setattr(connections, "REREAD_BUDGET", 1)   # _holders reads this at call time (not a default arg)
    _proc(tmp_path, 2000, holds=True, readable=True)        # the real readable holder
    _proc(tmp_path, 2009, holds=False, readable=True, extra_fds=connections._MAX_FDS + 4)   # > _MAX_FDS fds, budget 1 -> UNREAD
    assert placed(tmp_path) == 2000


# ------------------------------------------------------------------- live, real kernel and real sockets


def _require(flag: str, why: str) -> None:
    if os.environ.get(flag) == "1":
        pytest.fail(f"{flag}=1 but this live check could not run: {why}")
    pytest.skip(why)


def _own_view(root, *pids: int) -> str:
    """A /proc of only *pids*, each process's real fd and status linked to the host's — so the lookup reads the
    real kernel but the test does not depend on unrelated processes of the same user on the machine."""
    for pid in pids:
        folder = root / str(pid)
        folder.mkdir(parents=True)
        for real in ("fd", "status", "stat", "task"):   # stat and task: the parent/child check reads them (1980b642bf)
            os.symlink(f"/proc/{pid}/{real}", folder / real)
    return str(root)


@linux_only
def test_live_an_scm_rights_hand_off_names_the_receiver(tmp_path):
    """LIVE: the agent (this process) opens the connection and passes its client fd to a child over SCM_RIGHTS
    (socket.send_fds / recv_fds), then closes its own copy. connection_owner names the CHILD — the receiver,
    the one readable holder. A child detached from the agent's tree (double fork to init) would then be judged
    with no agent ancestor; this proves the placement follows the socket to the receiver: the accepted residual
    (DEC-395), asserted as stated so it stays visible. The view holds this process too: it is the receiver's
    real parent, readable, which the parent/child check reads."""
    import subprocess
    server = socket.socket(); server.bind(("127.0.0.1", 0)); server.listen(1)
    client = socket.create_connection(server.getsockname())
    accepted, _ = server.accept()
    ports = (client.getsockname()[1], server.getsockname()[1])
    parent_sock, child_sock = socket.socketpair()
    code = ("import socket,sys\n"
            f"s=socket.fromfd({child_sock.fileno()},socket.AF_UNIX,socket.SOCK_STREAM)\n"
            "msg,fds,_,_=socket.recv_fds(s,1,1)\n"
            "sys.stderr.write('got %d\\n'%len(fds)); sys.stderr.flush()\n"
            "sys.stdin.read()\n")
    child = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stderr=subprocess.PIPE,
                             pass_fds=[child_sock.fileno()])
    try:
        socket.send_fds(parent_sock, [b"x"], [client.fileno()])
        line = child.stderr.readline().strip()
        if not line.startswith(b"got 1"):
            _require("BLACKBOX_REQUIRE_SOCK_DIAG", f"the child did not receive the fd ({line!r})")
        client.close()   # the agent drops its own copy; now only the child holds the connection
        if connections._loopback_socket(*ports) is None:
            _require("BLACKBOX_REQUIRE_SOCK_DIAG", "sock_diag could not name the connection here")
        assert linux.connection_owner(*ports, proc_root=_own_view(tmp_path / "v", child.pid, os.getpid())) == child.pid, (
            "the SCM_RIGHTS receiver must be named as the holder (the DEC-395 residual)")
    finally:
        child.communicate(b"", timeout=30)
        for sock in (parent_sock, child_sock, accepted, server):
            sock.close()


@linux_only
def test_live_two_real_holders_is_could_not_tell(tmp_path):
    """LIVE: two children both inherit the connection's fd, so there are two readable holders of this user ->
    could-not-tell (None), as the fork case must be. (The test process is not counted among them: connection_owner
    never names the dashboard's own pid.)"""
    import subprocess
    server = socket.socket(); server.bind(("127.0.0.1", 0)); server.listen(1)
    client = socket.create_connection(server.getsockname())
    accepted, _ = server.accept()
    ports = (client.getsockname()[1], server.getsockname()[1])
    one = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE, pass_fds=[client.fileno()])
    two = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE, pass_fds=[client.fileno()])
    try:
        client.close()   # the two children are the only holders of this user that connection_owner may name
        if connections._loopback_socket(*ports) is None:
            _require("BLACKBOX_REQUIRE_SOCK_DIAG", "sock_diag could not name the connection here")
        assert linux.connection_owner(*ports, proc_root=_own_view(tmp_path / "v", one.pid, two.pid, os.getpid())) is None
    finally:
        for child in (one, two):
            child.communicate(b"", timeout=30)
        for sock in (accepted, server):
            sock.close()
