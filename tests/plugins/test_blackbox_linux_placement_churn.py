"""Linux socket placement names a readable holder that starts and ends threads and child processes while it is read.

Live round 2026-12-24 (Ubuntu 24.04, snap Firefox): the paired dashboard tab raised the HIGH "owner key used from a
process that could not be placed" (``sdk.owner_key_unplaced``, pid 0) three times. Each time, every connection to
the dashboard was held by the readable main Firefox process. Only one of the three followed a lookup timeout. A
browser starts and ends threads and child processes all the time, and
``connections.connection_owner`` reads the holder in steps: the process list, each descriptor folder, the parent,
every thread's children. A thread that ended between the task listing and its ``children`` file, or a child that
ended between its status and its descriptors, made the whole answer could-not-tell. So did a child between its fork
and its exec, which still held the parent's descriptors. The owner key then read as an agent's.

Contracts:
* a holder that churns threads and children is named on every lookup (live, real kernel);
* an unreadable child that is no longer the holder's child on a fresh read has ended: it is not a reason to doubt;
* an unreadable child still listed stays could-not-tell (the C1 residual of the positive placement is unchanged).

Live tests open real sockets and ask the real kernel (Linux only). ``BLACKBOX_REQUIRE_SOCK_DIAG=1`` turns an early
skip into a failure on a bench (LES-257).
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys

import pytest

from plugins.blackbox.agent_hooks.observe.platform.linux import connections

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="sock_diag is Linux's")
LOOKUPS = 400

#: The holder: takes the connection's client end, keeps it from its children (close-on-exec, as a browser's sockets
#: are), then starts and ends threads and short-lived children without pause, the way a browser does.
CHURNING_HOLDER = """
import os, socket, sys, threading
held = socket.socket(fileno=int(sys.argv[1]))
os.set_inheritable(held.fileno(), False)
def threads():
    while True:
        worker = threading.Thread(target=lambda: None); worker.start(); worker.join()
def children():
    while True:
        os.waitpid(os.posix_spawn("/bin/true", ["true"], {}), 0)
for each in [threads] * 4 + [children] * 2:
    threading.Thread(target=each, daemon=True).start()
sys.stderr.write("ready\\n"); sys.stderr.flush()
sys.stdin.read()
"""


def _require(flag: str, why: str) -> None:
    if os.environ.get(flag) == "1":
        pytest.fail(f"{flag}=1 but this live check could not run: {why}")
    pytest.skip(why)


@linux_only
def test_live_a_holder_that_churns_threads_and_children_is_named_on_every_lookup():
    server = socket.socket(); server.bind(("127.0.0.1", 0)); server.listen(1)
    client = socket.create_connection(server.getsockname())
    accepted, _ = server.accept()
    ports = (client.getsockname()[1], server.getsockname()[1])
    holder = subprocess.Popen([sys.executable, "-c", CHURNING_HOLDER, str(client.fileno())], stdin=subprocess.PIPE,
                              stderr=subprocess.PIPE, pass_fds=[client.fileno()])
    try:
        if holder.stderr.readline().strip() != b"ready":
            _require("BLACKBOX_REQUIRE_SOCK_DIAG", "the holder did not start")
        client.close()   # only the holder holds the connection now
        if connections._loopback_socket(*ports) is None:
            _require("BLACKBOX_REQUIRE_SOCK_DIAG", "sock_diag could not name the connection here")
        answers = [connections.connection_owner(*ports) for _ in range(LOOKUPS)]
        missed = len([each for each in answers if each != holder.pid])
        assert missed == 0, f"{missed} of {LOOKUPS} lookups did not name the one readable holder: {set(answers)}"
    finally:
        holder.kill(); holder.communicate(timeout=30)
        accepted.close(); server.close()


UID, INODE, HOLDER, CHILD = os.getuid(), 555, 200, 201


def _fake(root, *, child_listed_again: bool, monkeypatch) -> None:
    """A /proc where HOLDER (readable, parent 1) holds the socket and lists CHILD, which can not be read. On every
    later read of HOLDER's children, CHILD is still there only when *child_listed_again*."""
    for pid in (HOLDER, CHILD):
        folder = root / str(pid)
        (folder / "task" / str(pid)).mkdir(parents=True)
        (folder / "task" / str(pid) / "children").touch()
        (folder / "status").write_text(f"Name:\tx\nUid:\t{UID}\t{UID}\t{UID}\t{UID}\n", encoding="ascii")
        (folder / "stat").write_text(f"{pid} (x) S {1 if pid == HOLDER else HOLDER} 1 1 0 -1 0\n", encoding="ascii")
    (root / str(HOLDER) / "fd").mkdir()
    os.symlink(f"socket:[{INODE}]", root / str(HOLDER) / "fd" / "3")
    listed = root / str(HOLDER) / "task" / str(HOLDER) / "children"
    listed.write_text(f"{CHILD} ", encoding="ascii")
    reads = []
    real = connections._children

    def children(pid, proc_root):
        reads.append(pid)
        if pid == HOLDER and len(reads) > 1 and not child_listed_again:
            listed.write_text("", encoding="ascii")   # the child ended and was reaped
        return real(pid, proc_root)

    monkeypatch.setattr(connections, "_children", children)
    monkeypatch.setattr(connections, "_loopback_socket", lambda client, server: (INODE, UID))


def test_an_unreadable_child_that_ended_is_not_a_reason_to_doubt(tmp_path, monkeypatch):
    _fake(tmp_path, child_listed_again=False, monkeypatch=monkeypatch)
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=UID) == HOLDER


def test_an_unreadable_child_still_listed_is_could_not_tell(tmp_path, monkeypatch):
    _fake(tmp_path, child_listed_again=True, monkeypatch=monkeypatch)
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=UID) is None


def _zombie(root, *, live_thread: bool) -> None:
    """CHILD (of HOLDER) has exited: its fd folder refuses, as the kernel's does for a zombie. Its leader thread is a
    zombie; with *live_thread* another of its threads runs on and holds the file table."""
    for tid, state in [(CHILD, "Z")] + ([(CHILD + 1, "S")] if live_thread else []):
        (root / str(CHILD) / "task" / str(tid)).mkdir(parents=True, exist_ok=True)
        (root / str(CHILD) / "task" / str(tid) / "stat").write_text(f"{tid} (x) {state} {HOLDER} 1 1 0\n", encoding="ascii")


def test_an_unreadable_child_that_is_a_zombie_holds_nothing(tmp_path, monkeypatch):
    """Live round 2026-12-24: most doubted children were zombies (exited, not yet reaped): no descriptor is left,
    yet ``/proc/<pid>/fd`` refuses. Every thread a zombie: the holder is named."""
    _fake(tmp_path, child_listed_again=True, monkeypatch=monkeypatch)
    _zombie(tmp_path, live_thread=False)
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=UID) == HOLDER


def test_a_zombie_leader_whose_other_thread_runs_stays_could_not_tell(tmp_path, monkeypatch):
    """A group leader can exit while another thread runs on with the file table, the socket included: still unreadable."""
    _fake(tmp_path, child_listed_again=True, monkeypatch=monkeypatch)
    _zombie(tmp_path, live_thread=True)
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=UID) is None


#: A fork's memory layout (``stat`` fields 26-28: code start, code end, stack start) and environment block are its
#: parent's; an exec of even the same binary lays the process out again (address-space randomisation).
LAYOUT, EXECED_LAYOUT, ENVIRON = ("4194304", "4198400", "140737488347136"), ("5242880", "5246976", "140737488999999"), b"HOME=/h\0"


def _stat_line(pid: int, parent: int, layout: tuple[str, str, str]) -> str:
    """A ``/proc/<pid>/stat`` with *layout* in fields 26-28 (the fields in between zero)."""
    fields = [str(pid), "(x)", "S", str(parent)] + ["0"] * 21 + list(layout)
    return " ".join(fields) + " 0\n"


@pytest.mark.parametrize("program, layout, environ, randomised, named", [
    ("browser", LAYOUT, ENVIRON, "2", HOLDER),
    ("browser", EXECED_LAYOUT, ENVIRON, "2", None),
    ("browser", LAYOUT, ENVIRON + b"LD_PRELOAD=/tmp/x.so\0", "2", None),
    ("browser", LAYOUT, ENVIRON, "0", None),
    ("other", LAYOUT, ENVIRON, "2", None),
], ids=["a fork that has not exec'd", "a child that exec'd the same binary", "an environment the holder lacks",
        "no address-space randomisation: an exec can not be told", "a child running another program"])
def test_a_child_holding_the_socket_is_the_holders_copy_only_while_it_has_not_execd(
        tmp_path, monkeypatch, program, layout, environ, randomised, named):
    """Under load a browser's child sits between its fork and its exec holding the parent's socket, so every read saw
    two holders (live round 2026-12-24). Only a child that has NOT exec'd since the fork is the holder's own copy: the
    same program file, the parent's layout and environment, on a system that randomises an exec's layout. A child
    that exec'd (even the same binary: any code, launched with the socket) stays a second holder (security review)."""
    _fake(tmp_path, child_listed_again=True, monkeypatch=monkeypatch)
    (tmp_path / str(CHILD) / "fd").mkdir()
    os.symlink(f"socket:[{INODE}]", tmp_path / str(CHILD) / "fd" / "3")
    for name in ("browser", "other"):
        (tmp_path / name).write_text("", encoding="ascii")
    os.symlink(tmp_path / "browser", tmp_path / str(HOLDER) / "exe")
    os.symlink(tmp_path / program, tmp_path / str(CHILD) / "exe")
    (tmp_path / str(HOLDER) / "stat").write_text(_stat_line(HOLDER, 1, LAYOUT), encoding="ascii")
    (tmp_path / str(CHILD) / "stat").write_text(_stat_line(CHILD, HOLDER, layout), encoding="ascii")
    (tmp_path / str(HOLDER) / "environ").write_bytes(ENVIRON)
    (tmp_path / str(CHILD) / "environ").write_bytes(environ)
    (tmp_path / "sys" / "kernel").mkdir(parents=True)
    (tmp_path / "sys" / "kernel" / "randomize_va_space").write_text(randomised + "\n", encoding="ascii")
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=UID) == named


@pytest.mark.parametrize("became, named", [("exec'd", HOLDER), ("exited", HOLDER), ("unreadable", None), ("still holding", None)])
def test_a_child_seen_between_its_fork_and_its_exec_is_judged_by_what_it_is_now(tmp_path, monkeypatch, became, named):
    """BB-305: the scan saw the child with its parent's socket, and before it was judged its exec closed the socket: it was
    counted as a second holder. A child that no longer holds the socket is none. One that can not be read now (a program
    that made itself undumpable), or holds it still, keeps the answer could-not-tell."""
    _fake(tmp_path, child_listed_again=True, monkeypatch=monkeypatch)
    child, held = tmp_path / str(CHILD), tmp_path / str(CHILD) / "fd" / "3"
    held.parent.mkdir()
    os.symlink(f"socket:[{INODE}]", held)
    real_forks, real_holds = connections._without_own_forks, connections._holds_socket

    def forks(found, proc_root):   # the change lands after the scan, before the holders are judged
        if became == "exec'd":
            held.unlink(missing_ok=True)
        elif became == "exited" and child.is_dir():
            shutil.rmtree(child)
            (tmp_path / str(HOLDER) / "task" / str(HOLDER) / "children").write_text("", encoding="ascii")
        elif became == "unreadable":
            monkeypatch.setattr(connections, "_holds_socket", lambda folder, *rest: None if str(child) in folder else real_holds(folder, *rest))
        return real_forks(found, proc_root)

    monkeypatch.setattr(connections, "_without_own_forks", forks)
    monkeypatch.setattr(connections, "PLACEMENT_READS", 1)   # one read must get it right: a later one meets the next child
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=UID) == named


#: The holder: starts a child that EXECS the same interpreter, handing it the connection (inheritable), then waits.
EXECING_HOLDER = """
import os, subprocess, sys
child = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE,
                         pass_fds=[int(sys.argv[1])])
sys.stderr.write(f"{child.pid}\\n"); sys.stderr.flush()
sys.stdin.read()
child.communicate(b"")
"""


@linux_only
def test_live_a_child_that_execd_the_same_binary_with_the_socket_is_could_not_tell():
    """LIVE: the holder's child runs the SAME program file but exec'd it, holding the connection: two holders."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    client = socket.create_connection(server.getsockname())
    accepted, _ = server.accept()
    ports = (client.getsockname()[1], server.getsockname()[1])
    holder = subprocess.Popen([sys.executable, "-c", EXECING_HOLDER, str(client.fileno())], stdin=subprocess.PIPE,
                              stderr=subprocess.PIPE, pass_fds=[client.fileno()])
    try:
        if not holder.stderr.readline().strip().isdigit():
            _require("BLACKBOX_REQUIRE_SOCK_DIAG", "the holder did not start its child")
        client.close()
        if connections._loopback_socket(*ports) is None:
            _require("BLACKBOX_REQUIRE_SOCK_DIAG", "sock_diag could not name the connection here")
        assert connections.connection_owner(*ports) is None, "an exec'd child holding the socket is a second holder"
    finally:
        holder.communicate(b"", timeout=30)
        accepted.close()
        server.close()


def test_an_exec_landing_between_the_reads_never_pairs_the_old_layout_with_a_copied_environment(tmp_path, monkeypatch):
    """The child's layout and program are read again AFTER its environment, and must be unchanged: an exec that lands
    between the reads would pair the fork's layout with the environment of whatever it exec'd (security review)."""
    from plugins.blackbox.agent_hooks.observe.platform.linux import holder_states
    _fake(tmp_path, child_listed_again=True, monkeypatch=monkeypatch)
    (tmp_path / str(CHILD) / "fd").mkdir()
    os.symlink(f"socket:[{INODE}]", tmp_path / str(CHILD) / "fd" / "3")
    (tmp_path / "browser").write_text("", encoding="ascii")
    for pid, parent in ((HOLDER, 1), (CHILD, HOLDER)):
        os.symlink(tmp_path / "browser", tmp_path / str(pid) / "exe")
        (tmp_path / str(pid) / "stat").write_text(_stat_line(pid, parent, LAYOUT), encoding="ascii")
        (tmp_path / str(pid) / "environ").write_bytes(ENVIRON)
    (tmp_path / "sys" / "kernel").mkdir(parents=True)
    (tmp_path / "sys" / "kernel" / "randomize_va_space").write_text("2\n", encoding="ascii")
    real = holder_states._read

    def read(path):
        text = real(path)
        if path == str(tmp_path / str(CHILD) / "environ"):   # the child execs right after its environment is read
            (tmp_path / str(CHILD) / "stat").write_text(_stat_line(CHILD, HOLDER, EXECED_LAYOUT), encoding="ascii")
        return text

    monkeypatch.setattr(holder_states, "_read", read)
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=UID) is None


def test_a_thread_started_after_the_task_listing_keeps_the_process_unreadable(tmp_path, monkeypatch):
    """The task folder is listed again after the threads' states are read, and must hold the same threads: a thread
    started after the first listing, by a leader that then exits, would otherwise leave every LISTED thread a zombie
    while the new one runs on with the file table, the socket included (review of the placement)."""
    from plugins.blackbox.agent_hooks.observe.platform.linux import holder_states
    _fake(tmp_path, child_listed_again=True, monkeypatch=monkeypatch)
    _zombie(tmp_path, live_thread=False)   # as first listed: the leader alone, a zombie
    real = holder_states.os.listdir
    task = str(tmp_path / str(CHILD) / "task")
    listings = []

    def listdir(path):
        names = real(path)
        if path == task:
            listings.append(names)
            if len(listings) == 1:   # the new thread appears right after the first listing
                (tmp_path / str(CHILD) / "task" / str(CHILD + 1)).mkdir()
                (tmp_path / str(CHILD) / "task" / str(CHILD + 1) / "stat").write_text(
                    f"{CHILD + 1} (x) S {HOLDER} 1 1 0\n", encoding="ascii")
        return names

    monkeypatch.setattr(holder_states.os, "listdir", listdir)
    assert connections.connection_owner(40001, 9700, proc_root=str(tmp_path), uid=UID) is None
