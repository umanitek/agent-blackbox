"""Red-team of the Linux-pairing acceptance rules on eng/linux-pairing-desktop-sessions: a snap browser's own preload
(:func:`snap_preload.package_preload`) and the one caller that refuses a driven browser (:func:`asker.automation_of`).

The red-team also covered the login's own ssh-agent and the person's service manager rules (``login_processes``):
those rules are gone, together with their tests here, since positive socket placement ignores every unreadable
process instead of telling some of them apart (DEC-393; test_blackbox_linux_pairing_placement holds its contracts).
Its hardening note on the manager rule (a capability mask read inside the process's own user namespace) is answered
by that removal.

Each rule decides a browser connection belongs to the PERSON, not to an agent, so a wrong accept lets an
agent-driven browser pair as the person's. These tests take the agent's side — sandboxed or not, as the person's
uid — and try to make a process the agent controls pass a rule.

PRIVATE security finding (red-team 2026-12-24). The findings are reported through Foreman, never in a public
issue; the test asserts the behaviour, not the payload.

Fake trees: the rules take ``proc_root`` / ``cgroup_root`` and read only files, so a temp tree stands in for
``/proc``, ``/sys/fs/cgroup`` and ``/run/systemd`` — the same shape the Linux sender test uses. A record the
real system has root write (``/run/systemd/sessions/<id>``, ``/run/systemd/users/<uid>``, a snap's squashfs
files) is owned by the test's own uid, and the test names that uid through the module's ``RECORD_OWNER`` /
``PACKAGE_OWNER`` seam, exactly as their docs invite ("a test that builds a fake record names its own uid").
What an attacker can and cannot make root write is the finding, argued in each test's docstring; the live-kernel
confirmations run on a Linux bench (see ``misc/bb-tests`` and the hand-off) and are not these in-process tests.
"""

from __future__ import annotations

import os

import pytest

from plugins.blackbox.agent_hooks.observe import asker
from plugins.blackbox.agent_hooks.observe.platform.linux import snap_preload



# --------------------------------------------------------------------------- FINDING 1: LD_LIBRARY_PATH
#
# ``asker.automation_of`` refuses a browser that carries a library-injection variable, because a preloaded
# or injected library can drive it. Its list (AUTOMATION_VARIABLES / INJECTION_VARIABLES) holds LD_PRELOAD,
# LD_AUDIT and the three macOS DYLD_* variables — including DYLD_LIBRARY_PATH, added in the 1.10 sweep
# because "a library found first in a folder the caller names is loaded as surely as one DYLD_INSERT_LIBRARIES
# names". LD_LIBRARY_PATH is DYLD_LIBRARY_PATH's exact Linux twin, and ld.so honours it for any browser that
# is not setuid (every .deb / tarball Chrome, Chromium, Brave, Firefox). It is NOT in the list, so an agent
# that starts a browser with LD_LIBRARY_PATH=<its own folder> injects its driver and the browser is never
# refused: ``automation_of`` returns "". LD_LIBRARY_PATH was flagged as an open gap in review; this proves it.


def _only_variable(monkeypatch, pid: int, name: str, value: str) -> None:
    """``asker.automation_of`` sees exactly *name*=*value* on *pid* and nothing else; a preload is never a
    package's own and no login session sets it (so the only thing deciding the verdict is the variable list)."""
    monkeypatch.setattr(asker.platform, "process_variable", lambda p, n: value if (p == pid and n == name) else "")
    monkeypatch.setattr(asker.platform, "package_preload", lambda *a, **k: False, raising=False)
    monkeypatch.setattr(asker, "_set_by_login_session", lambda *a, **k: False)


def test_ld_library_path_injection_is_refused_so_a_driven_browser_does_not_pair(monkeypatch):
    """FINDING (release-blocking, fixed in 43d5552607): a browser carrying LD_LIBRARY_PATH into an attacker
    folder was not refused; it is now, as its macOS twin DYLD_LIBRARY_PATH is. (It was a strict xfail on
    c97f20b171.)"""
    browser = 5000
    _only_variable(monkeypatch, browser, "LD_LIBRARY_PATH", "/tmp/agent-drivers")
    assert asker.automation_of([browser], ["/usr/lib/firefox/firefox"]) == "LD_LIBRARY_PATH", (
        "a browser the agent can inject a library into through LD_LIBRARY_PATH must be refused, as its macOS "
        "twin DYLD_LIBRARY_PATH is")


def test_the_macos_twin_dyld_library_path_is_refused_and_both_twins_are_listed(monkeypatch):
    """The same shape with DYLD_LIBRARY_PATH is refused, and the two twins now sit in the same lists (the gap
    was that LD_LIBRARY_PATH was left off the Linux side)."""
    browser = 5001
    _only_variable(monkeypatch, browser, "DYLD_LIBRARY_PATH", "/tmp/agent-drivers")
    assert asker.automation_of([browser], ["/usr/lib/firefox/firefox"]) == "DYLD_LIBRARY_PATH"
    assert {"LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"} <= set(asker.AUTOMATION_VARIABLES) & asker.INJECTION_VARIABLES


def test_ld_preload_outside_a_package_is_still_refused(monkeypatch):
    """A control: the variables that ARE listed still refuse — LD_PRELOAD that is not a snap's own."""
    browser = 5002
    _only_variable(monkeypatch, browser, "LD_PRELOAD", "/tmp/evil.so")
    assert asker.automation_of([browser], ["/usr/lib/firefox/firefox"]) == "LD_PRELOAD"


# --------------------------------------------------------------------------- the snap-preload rule


def _snap_tree(tmp_path, *, same_userns: bool, exe: str, preload: str, make_file: bool = True,
               file_uid: int = 0, ro_squashfs: bool = True):
    root = tmp_path
    pid = 7000
    (root / str(pid) / "ns").mkdir(parents=True)
    (root / "self" / "ns").mkdir(parents=True)
    os.symlink("user:[4026531837]", root / "self" / "ns" / "user")
    os.symlink("user:[4026531837]" if same_userns else "user:[4026532999]", root / str(pid) / "ns" / "user")
    os.symlink(exe, root / str(pid) / "exe")
    proc_mount_root = root / str(pid) / "root"
    if make_file:
        target = proc_mount_root / preload.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"\x7fELF")
    options = "ro" if ro_squashfs else "rw"
    fs = snap_preload.SNAP_FILESYSTEM if ro_squashfs else "ext4"
    mount_point = "/" + preload.split("/")[1] + "/" + preload.split("/")[2] + "/" + preload.split("/")[3]  # /snap/<name>/<rev>
    (root / str(pid)).joinpath("mountinfo").write_text(
        f"40 1 0:40 / {mount_point} {options} - {fs} none {options}\n", encoding="utf-8")
    return pid, str(root)


@pytest.fixture
def own_package(monkeypatch):
    monkeypatch.setattr(snap_preload, "PACKAGE_OWNER", os.getuid())


def test_the_snap_firefox_own_preload_is_accepted(tmp_path, own_package):
    """The shape the fix is for: the real snap launcher's LD_PRELOAD into a root-owned file on the snap's
    read-only squashfs, the process in the dashboard's own user namespace. Accepted."""
    exe = "/snap/firefox/x1/usr/lib/firefox/firefox"
    preload = "/snap/firefox/x1/gnome-platform/usr/lib/bindtextdomain.so"
    pid, root = _snap_tree(tmp_path, same_userns=True, exe=exe, preload=preload, file_uid=os.getuid())
    assert snap_preload.package_preload(pid, "LD_PRELOAD", preload, proc_root=root) is True


def test_a_private_user_namespace_bind_mount_attack_is_refused(tmp_path, own_package):
    """ATTACK (refused): to bind the attacker's own library over a snap path unprivileged, the attacker needs a
    private mount namespace, which needs a new USER namespace (unshare -rm). The rule requires the process to
    share the dashboard's user namespace, so a browser in the attacker's own namespace is refused — its
    /proc/<pid>/root and mounts are not the ones the dashboard would check."""
    exe = "/snap/firefox/x1/usr/lib/firefox/firefox"
    preload = "/snap/firefox/x1/evil.so"
    pid, root = _snap_tree(tmp_path, same_userns=False, exe=exe, preload=preload)
    assert snap_preload.package_preload(pid, "LD_PRELOAD", preload, proc_root=root) is False


def test_a_writable_or_non_squashfs_mount_is_refused(tmp_path, own_package):
    """ATTACK (refused): a file the attacker can write — on a rw mount, or not squashfs — under a snap-looking
    path is refused even in the shared namespace; only a read-only squashfs file (snapd's) is a package's own."""
    exe = "/snap/firefox/x1/usr/lib/firefox/firefox"
    preload = "/snap/firefox/x1/evil.so"
    pid, root = _snap_tree(tmp_path, same_userns=True, exe=exe, preload=preload, file_uid=os.getuid(), ro_squashfs=False)
    assert snap_preload.package_preload(pid, "LD_PRELOAD", preload, proc_root=root) is False


def test_a_bare_library_name_is_refused(tmp_path, own_package):
    """ATTACK (refused): a bare name is looked up on a path the caller can set, so it is never a package's own."""
    exe = "/snap/firefox/x1/usr/lib/firefox/firefox"
    pid, root = _snap_tree(tmp_path, same_userns=True, exe=exe, preload="/snap/firefox/x1/x.so", make_file=False)
    assert snap_preload.package_preload(pid, "LD_PRELOAD", "libevil.so", proc_root=root) is False
