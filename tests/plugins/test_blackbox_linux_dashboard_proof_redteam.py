"""Red-team of the dashboard listener proof (identity.prove_dashboard / _by_marks) and confirmations of the
LD_LIBRARY_PATH pairing fix, on eng/linux-pairing-desktop-sessions.

The runner proves that what answers on the dashboard's port is Blackbox's own dashboard — undumpable, so its
pid can not be tied to the port by reading descriptors — by its listening sockets' kernel marks: the set of
(inode, SO_COOKIE) of every loopback LISTEN socket on the port must be exactly the set the dashboard recorded,
and every such socket must be this user's. SO_COOKIE is the kernel's id of a socket, unique for the whole boot
and never set by userspace, so it is the lock. These tests take the agent's side and try to squat or fake a
listener that passes, and confirm the two earlier pairing findings on the fixed code.

PRIVATE security red-team (2026-12-24); findings are reported through Foreman, never a public issue.

The unit tests drive the real logic with injected marks (any OS). The live tests open real sockets and ask the
real kernel (sock_diag) — Linux only; each has a REQUIRE flag so an early skip can be turned into a failure on
a bench (LES-257): BLACKBOX_REQUIRE_SOCK_DIAG=1, BLACKBOX_REQUIRE_USERNS=1.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys

import pytest

from plugins.blackbox.agent_hooks.observe import asker
from plugins.blackbox.agent_hooks.observe.platform.linux import snap_preload
from plugins.blackbox.agent_hooks.protect import identity

linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="sock_diag / user namespaces are Linux's")


def _require(flag: str, why: str) -> None:
    if os.environ.get(flag) == "1":
        pytest.fail(f"{flag}=1 but this live check could not run: {why}")
    pytest.skip(why)


# ===================================================================== CONFIRMATION (a): LD_LIBRARY_PATH refused


def _only_variable(monkeypatch, pid: int, name: str, value: str) -> None:
    monkeypatch.setattr(asker.platform, "process_variable", lambda p, n: value if (p == pid and n == name) else "")
    monkeypatch.setattr(asker.platform, "package_preload", lambda *a, **k: False, raising=False)
    monkeypatch.setattr(asker, "_set_by_login_session", lambda *a, **k: False)


def test_ld_library_path_into_an_agent_folder_is_now_refused(monkeypatch):
    """CONFIRMATION of the fix (43d5552607): the earlier red-team finding — a browser carrying LD_LIBRARY_PATH
    into the agent's own folder was never refused — is closed. LD_LIBRARY_PATH is now in the injection list, so
    a non-snap browser (package_preload answers False) carrying it is refused, like its macOS twin."""
    browser = 6000
    _only_variable(monkeypatch, browser, "LD_LIBRARY_PATH", "/home/agent/drivers")
    assert asker.automation_of([browser], ["/usr/lib/firefox/firefox"]) == "LD_LIBRARY_PATH"
    assert "LD_LIBRARY_PATH" in asker.AUTOMATION_VARIABLES and "LD_LIBRARY_PATH" in asker.INJECTION_VARIABLES


def test_a_non_snap_browser_is_never_rescued_by_the_package_preload_check(tmp_path):
    """The snap carve-out can not save a non-snap browser: package_preload answers False unless the browser's
    exe is under /snap/<name>/<rev>/, so an agent cannot dodge the refusal by pointing LD_LIBRARY_PATH anywhere
    for an ordinary /usr/lib/firefox or /opt/google/chrome browser."""
    pid = 6001
    (tmp_path / str(pid) / "ns").mkdir(parents=True)
    (tmp_path / "self" / "ns").mkdir(parents=True)
    os.symlink("user:[4026531837]", tmp_path / "self" / "ns" / "user")
    os.symlink("user:[4026531837]", tmp_path / str(pid) / "ns" / "user")
    os.symlink("/usr/lib/firefox/firefox", tmp_path / str(pid) / "exe")
    assert snap_preload.package_preload(pid, "LD_LIBRARY_PATH", "/home/agent/drivers", proc_root=str(tmp_path)) is False


def test_an_empty_or_relative_library_path_entry_is_refused(tmp_path, monkeypatch):
    """ld.so reads an empty LD_LIBRARY_PATH entry as the working folder and a relative one against it — both
    agent-controlled — so even for a real snap browser they are refused (the snap's own are absolute)."""
    monkeypatch.setattr(snap_preload, "PACKAGE_OWNER", os.getuid())
    pid = 6002
    exe = "/snap/firefox/x1/usr/lib/firefox/firefox"
    (tmp_path / str(pid) / "ns").mkdir(parents=True)
    (tmp_path / "self" / "ns").mkdir(parents=True)
    os.symlink("user:[4026531837]", tmp_path / "self" / "ns" / "user")
    os.symlink("user:[4026531837]", tmp_path / str(pid) / "ns" / "user")
    os.symlink(exe, tmp_path / str(pid) / "exe")
    (tmp_path / str(pid)).joinpath("mountinfo").write_text("40 1 0:40 / /snap/firefox/x1 ro - squashfs none ro\n", encoding="utf-8")
    for value in (":/snap/firefox/x1/lib", "relative/lib", "/snap/firefox/x1/../etc", "/snap/firefox/x1/${EVIL}"):
        assert snap_preload.package_preload(pid, "LD_LIBRARY_PATH", value, proc_root=str(tmp_path)) is False, value


# ===================================================================== CONFIRMATION (b): manager cap check, closed
#
# Was open until the init-namespace change (1980b642bf): the capability condition alone was satisfied by a
# self-chosen mask. The capability is now read against the init user namespace (the process's uid_map).

UID = 1000


def _manager(tmp_path, monkeypatch, *, start: int, capprm: str, began_us: int, boot: int):
    from plugins.blackbox.agent_hooks.observe.platform.linux import login_processes as L
    monkeypatch.setattr(L, "RECORD_OWNER", os.getuid())
    (tmp_path / "run" / "systemd" / "users").mkdir(parents=True)
    monkeypatch.setattr(L, "USERS_ROOT", str(tmp_path / "run" / "systemd" / "users"))
    scope = L._MANAGER_SCOPE.format(uid=UID)
    folder = tmp_path / "4321"
    folder.mkdir()
    parts = ["S", "1"] + ["0"] * 17 + [str(start)]
    (folder / "stat").write_text("4321 (systemd) " + " ".join(parts) + "\n", encoding="ascii")
    (folder / "cgroup").write_text(f"0::{scope}\n", encoding="ascii")
    (folder / "status").write_text(f"Name:\tsystemd\nUid:\t{UID}\t{UID}\t{UID}\t{UID}\nCapPrm:\t{capprm}\n", encoding="ascii")
    (tmp_path / "self").mkdir()
    (tmp_path / "self" / "status").write_text(f"Name:\tpy\nUid:\t{UID}\t{UID}\t{UID}\t{UID}\nCapPrm:\t0000000000000000\n", encoding="ascii")
    (tmp_path / "stat").write_text(f"cpu 0 0\nbtime {boot}\n", encoding="ascii")
    (tmp_path / "run" / "systemd" / "users" / str(UID)).write_text(f"REALTIME={began_us}\n", encoding="utf-8")
    return L


def test_manager_capability_condition_is_no_longer_met_by_a_self_chosen_mask(tmp_path, monkeypatch):
    """HARDENING (closed in 1980b642bf): a full CapPrm — what a user-namespace process shows — satisfied the capability
    condition. The capability is now read against the init user namespace: with init.scope and the login window
    satisfied, a process whose uid_map is a namespace of its own (``unshare -r`` maps one id) is refused, and the same
    mask from the init namespace (as the real manager's) is accepted. The live test below shows the kernel fact."""
    clk = os.sysconf("SC_CLK_TCK")
    boot, start = 100000, 500 * os.sysconf("SC_CLK_TCK")
    began = int((boot + start / clk) * 1_000_000)
    L = _manager(tmp_path, monkeypatch, start=start, capprm="000001ffffffffff", began_us=began, boot=boot)
    (tmp_path / "self" / "uid_map").write_text("         0          0 4294967295\n", encoding="ascii")
    (tmp_path / "4321" / "uid_map").write_text("         0       1000          1\n", encoding="ascii")
    assert L.users_own_manager(4321, UID, proc_root=str(tmp_path)) is False, "a user namespace's mask passed"
    (tmp_path / "4321" / "uid_map").write_text("         0          0 4294967295\n", encoding="ascii")
    assert L.users_own_manager(4321, UID, proc_root=str(tmp_path)) is True


@linux_only
def test_a_user_namespace_process_really_shows_an_inflated_capprm():
    """LIVE: an unprivileged ``unshare -r`` child shows a FULL CapPrm in /proc/<pid>/status — more than this
    process holds — so the capability a userns gives is what the rule reads. Confirms the hardening finding's
    kernel fact. Skips where unprivileged user namespaces are disabled (sysctl / container policy)."""
    def capprm(pid: str) -> int:
        with open(f"/proc/{pid}/status", encoding="ascii") as status:
            return next(int(line.split()[1], 16) for line in status if line.startswith("CapPrm:"))
    from tests.waiting import wait_until
    ours = capprm("self")
    try:
        child = subprocess.Popen(["unshare", "-r", "sleep", "30"], stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as exc:
        _require("BLACKBOX_REQUIRE_USERNS", f"unshare could not start: {exc}")

    def _settled():
        """The child has either exited (unshare refused) or its CapPrm is readable."""
        if child.poll() is not None:
            return ("exited", None)
        try:
            return ("alive", capprm(str(child.pid)))
        except (OSError, StopIteration, ValueError):
            return None

    try:
        state, theirs = wait_until(_settled, timeout=5, what="the unshare child to settle")
        # unshare -r refused (common in containers: Docker/seccomp blocks CLONE_NEWUSER), or no inflation:
        # either way userns is not effective here, so this live confirmation can not run.
        if state == "exited":
            _require("BLACKBOX_REQUIRE_USERNS", "unprivileged user namespaces are disabled here (unshare -r refused)")
        if theirs & ~ours == 0:
            _require("BLACKBOX_REQUIRE_USERNS", f"no CapPrm inflation ({theirs:#x} vs {ours:#x}): userns not effective here")
        assert theirs & ~ours != 0, f"userns child CapPrm {theirs:#x} holds no capability we ({ours:#x}) lack"
    finally:
        child.terminate()
        child.wait(timeout=10)


# ===================================================================== DASHBOARD LISTENER PROOF (the new target)


def test_the_recorded_sockets_made_by_this_user_are_proven(monkeypatch):
    """The honest case: the listeners the kernel shows are exactly the recorded (inode, cookie), all this user's."""
    monkeypatch.setattr(os, "getuid", lambda: 1000)
    recorded = frozenset({(111, 7001), (112, 7002)})
    marks = lambda port: {(111, 7001, 1000), (112, 7002, 1000)}
    assert identity._by_marks(9700, recorded, marks) is None


def test_a_squatter_with_another_cookie_is_rejected(monkeypatch):
    """ATTACK (rejected): after the dashboard stops, an agent binds the port. SO_COOKIE is unique for the boot
    and can not be set, so the squatter's socket has a different cookie even if the inode is reused — not ours."""
    monkeypatch.setattr(os, "getuid", lambda: 1000)
    recorded = frozenset({(111, 7001)})
    for squatter in ({(111, 9999, 1000)}, {(222, 7001, 1000)}, {(222, 9999, 1000)}):   # new cookie, reused inode, both new
        assert identity._by_marks(9700, recorded, lambda port, s=squatter: s) == identity.NOT_OURS


def test_a_second_listener_beside_the_dashboard_makes_it_not_ours(monkeypatch):
    """ATTACK (rejected, and a note): an agent that binds a second loopback form of the port (``::1`` beside the
    dashboard's ``127.0.0.1``) makes the listener set differ from the record — not ours. The dashboard is then
    unproven and every hook judges locally (the safe fallback); an agent can force that, which is a low-severity
    way to push hooks off the dashboard path, though verdicts still happen. (BB-LINUX-PENDING-f57164: this exact-set
    rule now holds only for a record without addresses, as here; a record with them is proven by its sockets being
    present and the hook reaching a recorded address: test_blackbox_hook_runner_dashboard_marks.)"""
    monkeypatch.setattr(os, "getuid", lambda: 1000)
    recorded = frozenset({(111, 7001)})
    both = {(111, 7001, 1000), (222, 8002, 1000)}   # the dashboard's, plus the agent's own second listener
    assert identity._by_marks(9700, recorded, lambda port: both) == identity.NOT_OURS


def test_another_users_listener_in_the_set_is_not_ours(monkeypatch):
    """ATTACK (rejected): a listener on the port made by another uid in the set fails the all-this-user check."""
    monkeypatch.setattr(os, "getuid", lambda: 1000)
    recorded = frozenset({(111, 7001)})
    assert identity._by_marks(9700, recorded, lambda port: {(111, 7001, 0)}) == identity.NOT_OURS


def test_no_listener_is_could_not_tell(monkeypatch):
    """No listener on the port (the kernel shows none, or the dump could not be read): could-not-tell, never ours."""
    monkeypatch.setattr(os, "getuid", lambda: 1000)
    recorded = frozenset({(111, 7001)})
    assert identity._by_marks(9700, recorded, lambda port: set()) == identity.COULD_NOT_TELL
    assert identity._by_marks(9700, recorded, lambda port: None) == identity.COULD_NOT_TELL


# --------------------------------------------------------------------- live, with the real kernel and real sockets


def _marks_lookup():
    from plugins.blackbox.agent_hooks.protect.platform import linux as runner_linux
    return runner_linux.listening_marks


def _record_of(sock) -> frozenset:
    from plugins.blackbox.dashboard.platform import linux as dash_linux
    return frozenset((m["inode"], m["cookie"]) for m in dash_linux.listener_marks([sock]))


@linux_only
def test_live_a_real_recorded_listener_is_proven_and_a_squatter_is_not():
    """LIVE: a real listener's (inode, cookie) recorded the dashboard's way (``listener_marks``) is proven by the
    runner's way (``listening_marks`` over sock_diag); after it closes, a NEW listener on the same port has a
    different kernel cookie and is rejected as a squatter — the SO_COOKIE lock, end to end."""
    marks = _marks_lookup()
    first = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    first.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    first.bind(("127.0.0.1", 0))
    first.listen(8)
    port = first.getsockname()[1]
    try:
        recorded = _record_of(first)
        if not recorded or marks(port) is None:
            _require("BLACKBOX_REQUIRE_SOCK_DIAG", "sock_diag or SO_COOKIE not available here")
        assert identity._by_marks(port, recorded, marks) is None, "the real recorded listener must be proven"
    finally:
        first.close()
    squatter = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    squatter.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        squatter.bind(("127.0.0.1", port))
        squatter.listen(8)
        assert identity._by_marks(port, recorded, marks) == identity.NOT_OURS, (
            "a squatter that bound the port after the dashboard stopped must be rejected by its cookie")
    finally:
        squatter.close()


@linux_only
def test_live_a_second_loopback_listener_makes_the_set_not_ours():
    """LIVE: with the dashboard's 127.0.0.1 listener recorded, binding a second listener on ::1 for the same
    port makes the kernel's set differ — not ours (the documented ``::1 beside 127.0.0.1`` case)."""
    marks = _marks_lookup()
    v4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    v4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    v4.bind(("127.0.0.1", 0))
    v4.listen(8)
    port = v4.getsockname()[1]
    v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    v6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    try:
        recorded = _record_of(v4)
        if not recorded or marks(port) is None:
            _require("BLACKBOX_REQUIRE_SOCK_DIAG", "sock_diag or SO_COOKIE not available here")
        assert identity._by_marks(port, recorded, marks) is None
        try:
            v6.bind(("::1", port))
            v6.listen(8)
        except OSError as exc:
            _require("BLACKBOX_REQUIRE_SOCK_DIAG", f"could not bind ::1:{port}: {exc}")
        assert identity._by_marks(port, recorded, marks) == identity.NOT_OURS
    finally:
        v4.close()
        v6.close()
