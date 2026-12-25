"""Browser pairing on a default Linux desktop (live round 2026-12-24, fresh Ubuntu 24.04.5, Blackbox 1.10.0).

Two High findings, both already so in 1.9.0 to 1.9.2:

* BB-LINUX-PENDING-51acca: on Xfce (X11), Debian's Xsession script starts ``ssh-agent`` (undumpable by
  design) in the login's ``session-c1.scope``, and Xfce starts every program in that scope too. The
  connection-owner lookup counted the unreadable ssh-agent as able to share the browser's connection
  (same cgroup), so every pairing answered "could not tell which program asked", even Firefox's.
* BB-LINUX-131: Ubuntu's Firefox is a snap whose launcher always sets
  ``LD_PRELOAD=:/snap/firefox/<rev>/gnome-platform/usr/$LIB/bindtextdomain.so``, so pairing answered
  "runs in automation mode (LD_PRELOAD)".

Contracts:
* the login's unreadable processes (Xfce's ssh-agent, gpg-agent, (sd-pam)) and GNOME's systemd --user (unreadable
  on Ubuntu 24.04: it holds CAP_WAKE_ALARM, and it is an ancestor of every GNOME program) never hide the browser:
  the one readable holder of the connection's socket is named and unreadable processes are ignored (positive
  placement; its own contracts are in test_blackbox_linux_pairing_placement); the dashboard itself is never named;
* a snap browser's own preload does not refuse pairing; a preload anywhere else, a bare name, another
  variable, another snap, a link, a writable or non-squashfs mount, or a browser in another user
  namespace still does (``package_preload``).
"""

from __future__ import annotations

import os
import shutil

import pytest

from plugins.blackbox.agent_hooks.observe import asker
from plugins.blackbox.agent_hooks.observe.platform.linux import connections, snap_preload as preload

UID = os.getuid()
SCOPE = f"/user.slice/user-{UID}.slice/session-c1.scope"
CGROUP = "_cgroup"
TICKS = os.sysconf("SC_CLK_TCK")
LOGIN = 10_000                      # the session leader's start tick
AGENT = 1233                        # the session's ssh-agent (the round's pid)


def _process(root, pid: int, parent: int, name: str, started: int, cgroup: str = SCOPE, uid: int = UID,
             links: list[str] | None = None, environ: dict[str, str] | None = None, capabilities: int = 0) -> None:
    """A process as the kernel shows it to this user: stat, status and cgroup always; descriptors,
    children and environment only when *links* is given (readable); an undumpable one has none."""
    folder = root / str(pid)
    folder.mkdir(parents=True)
    fields = ["S", str(parent), str(pid), str(pid)] + ["0"] * 15 + [str(started)] + ["0"] * 10
    (folder / "stat").write_text(f"{pid} ({name}) {' '.join(fields)}\n", encoding="ascii")
    (folder / "status").write_text(f"Name:\t{name}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nCapPrm:\t{capabilities:016x}\n", encoding="ascii")
    (folder / "cgroup").write_text(f"0::{cgroup}\n", encoding="ascii")
    if links is not None:
        (folder / "fd").mkdir()
        for number, target in enumerate(links):
            os.symlink(target, folder / "fd" / str(number))
        (folder / "task" / str(pid)).mkdir(parents=True)
        (folder / "task" / str(pid) / "children").touch()
        (folder / "environ").write_bytes(b"".join(f"{key}={value}\0".encode() for key, value in (environ or {}).items()))
    siblings = root / str(parent) / "task" / str(parent) / "children"
    if siblings.exists():
        siblings.write_text(siblings.read_text(encoding="ascii") + f"{pid} ", encoding="ascii")
    members = root / CGROUP / cgroup.lstrip("/") / "cgroup.procs"
    members.parent.mkdir(parents=True, exist_ok=True)
    with members.open("a", encoding="ascii") as listed:
        listed.write(f"{pid}\n")


def _xfce_login(root, agent_named: int = AGENT, agent_started: int = LOGIN + 49, first_started: int = LOGIN + 5,
                agent_name: str = "ssh-agent", named_by: str = "panel", panel_started: int = LOGIN + 237) -> None:
    """Xfce under LightDM, as on the round's guest (bb-linux-1224) and on a test droplet (start ticks from the droplet): the
    leader (lightdm's session child, root's), the desktop's first program (xfce4-session), the ssh-agent it
    started with ``-s`` (parent 1, undumpable), the panel it started next, whose environment names the
    agent, and Firefox started from the desktop's terminal. *named_by* "first" is Debian's Xsession
    wrapper instead: the first program's own environment names the agent."""
    root.mkdir(exist_ok=True)
    named = {"SSH_AUTH_SOCK": "/tmp/ssh-GSsOgzEW5Xje/agent.1232", "SSH_AGENT_PID": str(agent_named)}
    _process(root, 900, 1, "systemd", 500, cgroup=f"/user.slice/user-{UID}.slice/user@{UID}.service/init.scope", links=["socket:[1]"])
    _process(root, 901, 900, "(sd-pam)", 501, cgroup=f"/user.slice/user-{UID}.slice/user@{UID}.service/init.scope")
    _process(root, 960, 900, "gpg-agent", 9000, cgroup=f"/user.slice/user-{UID}.slice/user@{UID}.service/app.slice/gpg-agent.service")
    _process(root, 1100, 1, "lightdm", LOGIN, uid=0, links=[])
    _process(root, 1180, 1100, "xfce4-session", first_started, links=["socket:[2]"],
             environ={"DISPLAY": ":0", **(named if named_by == "first" else {})})
    _process(root, AGENT, 1, agent_name, agent_started)
    _process(root, 1300, 1180, "xfce4-panel", panel_started, links=["socket:[4]"], environ={"DISPLAY": ":0", **(named if named_by == "panel" else {})})
    _process(root, 1500, 1, "xfce4-terminal", LOGIN + 6000, links=["socket:[3]"], environ=named)
    _process(root, 1510, 1500, "bash", LOGIN + 6010, links=[], environ=named)
    _process(root, 1600, 1510, "firefox", LOGIN + 9000, links=["/dev/null", "socket:[555]"], environ=named)


@pytest.fixture
def lookup(tmp_path, monkeypatch):
    monkeypatch.setattr(connections, "_connection_socket", lambda client, server: (555, UID))
    root = tmp_path / "proc"
    return root, lambda: connections.connection_owner(40001, 9700, proc_root=str(root))


@pytest.mark.parametrize("named_by", ["panel", "first"])
def test_the_logins_unreadable_processes_never_hide_firefox_on_xfce(lookup, named_by):
    """BB-LINUX-PENDING-51acca, red on 1.10.0: Firefox is named beside the login's undumpable ssh-agent (Xfce's own,
    or Debian's Xsession wrapper's), (sd-pam) and gpg-agent: unreadable processes are ignored (positive placement)."""
    root, owner = lookup
    _xfce_login(root, named_by=named_by)
    assert owner() == 1600


# --- GNOME: the person's service manager, an ancestor of every program -------------------------------------

MANAGER_TICK = 3807040               # systemd --user's start tick there
WAKE_ALARM = 1 << 35                 # what systemd 255 gives a user manager
USER_SERVICE = f"/user.slice/user-{UID}.slice/user@{UID}.service"


def _gnome_login(tmp_path, root, name: str = "systemd", parent: int = 1, capabilities: int = WAKE_ALARM,
                 started: int = MANAGER_TICK, cgroup: str = f"{USER_SERVICE}/init.scope") -> None:
    """GNOME on Ubuntu 24.04 (the test droplet's layout and start ticks): systemd --user (unreadable: it
    holds CAP_WAKE_ALARM), (sd-pam), GNOME Terminal's server, the shell it spawned, and the snap Firefox
    started from that shell in a snap scope of its own."""
    _process(root, 900, parent, name, started, cgroup=cgroup, capabilities=capabilities)
    _process(root, 901, 900, "(sd-pam)", started + 1, cgroup=f"{USER_SERVICE}/init.scope")
    _process(root, 1000, 900, "gnome-terminal-", started + 900_000, cgroup=f"{USER_SERVICE}/app.slice/app-org.gnome.Terminal.slice/gnome-terminal-server.service",
             links=["socket:[4]"])
    _process(root, 1010, 1000, "bash", started + 900_100, cgroup=f"{USER_SERVICE}/app.slice/app-org.gnome.Terminal.slice/vte-spawn-1.scope", links=[])
    _process(root, 1600, 1010, "firefox", started + 900_200, cgroup=f"{USER_SERVICE}/app.slice/snap.firefox.firefox-1.scope",
             links=["/dev/null", "socket:[555]"])


def test_the_persons_service_manager_does_not_hide_firefox_on_gnome(tmp_path, lookup):
    """Red on 1.10.0: on GNOME every program descends from systemd --user, which systemd 255 starts with
    CAP_WAKE_ALARM, so its descriptors can not be read; it is ignored like every unreadable process."""
    root, owner = lookup
    _gnome_login(tmp_path, root)
    assert owner() == 1600


# --- BB-LINUX-131: the snap's own preload ------------------------------------------------------------

REVISION = "/snap/firefox/9383"
#: The round's value, verbatim (firefox 162.0.2, snap revision 9383, Ubuntu 24.04.5 arm64).
SNAP_PRELOAD = ":/snap/firefox/9383/gnome-platform/usr/$LIB/bindtextdomain.so"
LIBRARY = "/snap/firefox/9383/gnome-platform/usr/lib/aarch64-linux-gnu/bindtextdomain.so"
MOUNTS = (f"830 29 7:5 / {REVISION} ro,nodev,relatime shared:500 - squashfs /dev/loop5 ro,errors=continue,threads=single\n"
          f"912 830 7:9 / {REVISION}/gnome-platform ro,nodev,relatime master:310 - squashfs /dev/loop9 ro,errors=continue,threads=single\n")


@pytest.fixture
def browser(tmp_path, monkeypatch):
    """Firefox's main process as the dashboard sees it: its program, user namespace, mount table and root."""
    monkeypatch.setattr(preload, "_LIB_FOLDERS", ("lib/aarch64-linux-gnu", "lib64", "lib"))   # the round's guest is arm64
    monkeypatch.setattr(preload, "PACKAGE_OWNER", UID)   # the built files are this user's; snapd's are root's
    proc = tmp_path / "proc"
    for pid in ("self", "1600"):
        (proc / pid / "ns").mkdir(parents=True)
        os.symlink("user:[4026531837]", proc / pid / "ns" / "user")
    os.symlink(f"{REVISION}/usr/lib/firefox/firefox", proc / "1600" / "exe")
    (proc / "1600" / "mountinfo").write_text(f"25 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n{MOUNTS}", encoding="ascii")
    library = proc / "1600" / "root" / LIBRARY.lstrip("/")
    library.parent.mkdir(parents=True)
    library.write_bytes(b"\x7fELF")
    return proc


def _judged(proc, value: str, name: str = "LD_PRELOAD") -> bool:
    return preload.package_preload(1600, name, value, proc_root=str(proc))


def test_the_snaps_own_preload_is_the_packages(browser):
    """BB-LINUX-131, red on 1.10.0: the round's exact value is the package's own."""
    assert _judged(browser, SNAP_PRELOAD)
    assert _judged(browser, LIBRARY + " " + SNAP_PRELOAD.replace("$LIB", "${LIB}"))


@pytest.mark.parametrize("value", [
    "/home/person/.local/lib/inject.so",                                  # the person's home
    SNAP_PRELOAD + ":/tmp/inject.so",                                    # the snap's, plus one of an agent's
    "/snap/firefox/9383/gnome-platform/usr/$LIB/../../../../home/person/x.so",
    "/snap/firefox/9383/gnome-platform/usr/$PLATFORM/bindtextdomain.so",  # another variable
    "/snap/chromium/3000/usr/lib/libx.so",                               # another snap
    "/snap/firefox/9000/gnome-platform/usr/$LIB/bindtextdomain.so",      # another revision
    "libmozsandbox.so",                                                  # a bare name: found along paths the caller sets
    "/snap/firefox/9383/gnome-platform/usr/lib/aarch64-linux-gnu/none.so",   # nothing there to load
    ":",
])
def test_any_other_preload_still_refuses(browser, value):
    assert not _judged(browser, value), value


def _replace_link(link, target: str) -> None:
    link.unlink()
    os.symlink(target, link)


def _add_text(path, text: str = "", old: str = "", new: str = "") -> None:
    path.write_text(path.read_text(encoding="ascii").replace(old, new) + text, encoding="ascii")


#: Each way an agent can reach a snap path without the snap's guarantees: (browser's /proc, monkeypatch) -> None.
WITHOUT_THE_SNAPS_GUARANTEES = {
    "writable mount": lambda proc, patch: _add_text(proc / "1600" / "mountinfo", f"990 912 0:50 /x {LIBRARY} rw,relatime - ext4 /dev/vda1 rw\n"),
    "not squashfs": lambda proc, patch: _add_text(proc / "1600" / "mountinfo", old="- squashfs /dev/loop9", new="- fuse.squashfuse squashfuse"),
    "a link": lambda proc, patch: _replace_link(proc / "1600" / "root" / LIBRARY.lstrip("/"), "/home/person/x.so"),
    "the person's file": lambda proc, patch: patch.setattr(preload, "PACKAGE_OWNER", UID + 1),
    "another user namespace": lambda proc, patch: _replace_link(proc / "1600" / "ns" / "user", "user:[4026532999]"),
    "not a snap's program": lambda proc, patch: _replace_link(proc / "1600" / "exe", "/home/person/.cache/firefox"),
}


@pytest.mark.parametrize("change", sorted(WITHOUT_THE_SNAPS_GUARANTEES))
def test_the_snaps_path_without_the_snaps_guarantees_still_refuses(browser, monkeypatch, change):
    """An agent can reach a snap path its own way: a user namespace of its own (``unshare -rm`` and a bind
    mount), a link, a writable or FUSE mount, or a program of its own carrying the snap's value."""
    WITHOUT_THE_SNAPS_GUARANTEES[change](browser, monkeypatch)
    assert not _judged(browser, SNAP_PRELOAD), change


def test_ld_audit_is_never_a_packages_own(browser):
    assert not _judged(browser, SNAP_PRELOAD, "LD_AUDIT")


def test_pairing_reads_the_packages_preload_as_no_automation(browser, monkeypatch):
    """BB-LINUX-131, red on 1.10.0, through the asker's own check: Firefox carrying the snap's preload is not in
    automation mode; carrying a preload from the person's home it still is."""
    carried = {"value": SNAP_PRELOAD}
    monkeypatch.setattr(asker.platform, "process_variable", lambda pid, name: carried["value"] if name == "LD_PRELOAD" else "")
    monkeypatch.setattr(asker, "_set_by_login_session", lambda pid, name, value: False)
    monkeypatch.setattr(asker.platform, "package_preload", lambda pid, name, value: preload.package_preload(pid, name, value, proc_root=str(browser)),
                        raising=False)
    command = [f"{REVISION}/usr/lib/firefox/firefox"]
    assert asker.automation_of([1600], command) == ""
    carried["value"] = "/home/person/.local/lib/inject.so"
    assert asker.automation_of([1600], command) == "LD_PRELOAD"


# --- The dashboard itself, a setuid program, a parent chain that loops (follow-ups A1, A2, b) ---------------


def test_the_dashboard_is_never_named_the_client_of_a_connection(lookup):
    """A1: the dashboard holds the server end of every connection it judges; when it also holds the client end
    (its own call to itself), it is not a program asking: never named, could-not-tell instead."""
    root, owner = lookup
    _xfce_login(root)
    (root / "1600" / "fd" / "1").unlink()                                # Firefox no longer holds it
    _process(root, os.getpid(), 900, "hermes", 9500, cgroup=f"/user.slice/user-{UID}.slice/user@{UID}.service/app.slice/blackbox-dashboard.service",
             links=["socket:[555]", "socket:[556]"])
    assert owner() is None


# --- LD_LIBRARY_PATH: injection, but the snap's own is the package's (follow-up a) ---------------------------

#: The snap launcher's value on the test droplet (firefox rev 9387, x86_64), renumbered to the fixture's revision.
SNAP_LIBRARY_PATH = ("/var/lib/snapd/lib/gl:/var/lib/snapd/lib/gl32:/snap/firefox/9387/usr/lib:/snap/firefox/9387/usr/lib/x86_64-linux-gnu:"
                     "/snap/firefox/9387/gpu-2604/mesa-2604/usr/lib/x86_64-linux-gnu:/snap/firefox/9387/gpu-2604/mesa-2604/usr/lib/x86_64-linux-gnu/dri:"
                     "/snap/firefox/9387/gnome-platform/usr/lib/x86_64-linux-gnu:/snap/firefox/9387/gnome-platform/usr/lib").replace("9387", "9383")


@pytest.fixture
def library_folders(browser):
    """The folders the snap's LD_LIBRARY_PATH names, as the browser sees them: snapd's (root's, 0755) and the snap's."""
    root = browser / "1600" / "root"
    for entry in SNAP_LIBRARY_PATH.split(":"):
        (root / entry.lstrip("/")).mkdir(parents=True, exist_ok=True)
    for folder in ("var", "var/lib", "var/lib/snapd", "var/lib/snapd/lib", "var/lib/snapd/lib/gl", "var/lib/snapd/lib/gl32"):
        os.chmod(root / folder, 0o755)
    return browser


def test_the_snaps_own_library_path_is_the_packages(library_folders):
    assert _judged(library_folders, SNAP_LIBRARY_PATH, "LD_LIBRARY_PATH")
    assert _judged(library_folders, "/snap/firefox/9383/usr/lib/aarch64-linux-gnu/vdpau", "LD_LIBRARY_PATH"), "a missing library folder on read-only squashfs"


@pytest.mark.parametrize("value", [
    "/home/person/.local/lib",                                   # the person's home
    SNAP_LIBRARY_PATH + ":/tmp/x",                              # the snap's, plus one of an agent's
    SNAP_LIBRARY_PATH + "::",                                   # an empty entry: the working folder
    "usr/lib",                                                   # relative
    "/snap/firefox/9383/usr/lib/../../../../home/person",
    "$ORIGIN/lib",
    "/snap/chromium/3000/usr/lib",                              # another snap
])
def test_any_other_library_path_still_refuses(library_folders, value):
    assert not _judged(library_folders, value, "LD_LIBRARY_PATH"), value


#: Each way snapd's own graphics folder can stop being root's alone: (browser's /proc) -> None.
SNAPD_FOLDER_NOT_ROOTS = {
    "writable by its group": lambda proc: os.chmod(proc / "1600" / "root" / "var/lib/snapd/lib/gl", 0o775),
    "a link": lambda proc: (shutil.rmtree(proc / "1600" / "root" / "var/lib/snapd/lib/gl"),
                            os.symlink("/home/person/gl", proc / "1600" / "root" / "var/lib/snapd/lib/gl")),
    "a writable folder above it": lambda proc: os.chmod(proc / "1600" / "root" / "var/lib", 0o777),
}


@pytest.mark.parametrize("change", sorted(SNAPD_FOLDER_NOT_ROOTS))
def test_snapds_folder_that_someone_else_can_change_refuses(library_folders, change):
    SNAPD_FOLDER_NOT_ROOTS[change](library_folders)
    assert not _judged(library_folders, SNAP_LIBRARY_PATH, "LD_LIBRARY_PATH"), change


def test_a_library_path_on_a_program_that_is_no_snap_refuses(library_folders):
    _replace_link(library_folders / "1600" / "exe", "/usr/lib/firefox/firefox")
    assert not _judged(library_folders, SNAP_LIBRARY_PATH, "LD_LIBRARY_PATH")


def test_pairing_reads_a_library_path_as_injection_but_not_the_snaps_own(library_folders, monkeypatch):
    """(a), red on the base: a browser started with LD_LIBRARY_PATH naming the person's home folder paired; the
    snap's own value with its own preload still pairs."""
    carried = {"LD_PRELOAD": SNAP_PRELOAD, "LD_LIBRARY_PATH": SNAP_LIBRARY_PATH}
    monkeypatch.setattr(asker.platform, "process_variable", lambda pid, name: carried.get(name, ""))
    monkeypatch.setattr(asker, "_set_by_login_session", lambda pid, name, value: False)
    monkeypatch.setattr(asker.platform, "package_preload",
                        lambda pid, name, value: preload.package_preload(pid, name, value, proc_root=str(library_folders)), raising=False)
    command = [f"{REVISION}/usr/lib/firefox/firefox"]
    assert asker.automation_of([1600], command) == ""
    carried["LD_LIBRARY_PATH"] = "/home/person/.local/lib"
    assert asker.automation_of([1600], command) == "LD_LIBRARY_PATH"


# --- Only what snap launchers set (review: a known-safe list, LES-238) -----------------------------------------


def test_another_library_of_the_snap_as_a_preload_refuses(browser):
    """Any root-owned library in the package is not what its launcher preloads: only the names snap launchers set
    (bindtextdomain.so) are the package's own."""
    other = browser / "1600" / "root" / "snap/firefox/9383/usr/lib/firefox/libxul.so"
    other.parent.mkdir(parents=True)
    other.write_bytes(b"\x7fELF")
    assert not _judged(browser, "/snap/firefox/9383/usr/lib/firefox/libxul.so")
    assert not _judged(browser, SNAP_PRELOAD + ":/snap/firefox/9383/usr/lib/firefox/libxul.so")


@pytest.mark.parametrize("entry", ["/snap/firefox/9383/usr/share", "/snap/firefox/9383/usr/lib/firefox", "/snap/firefox/9383/bin",
                                   "/snap/firefox/9383/gnome-platform/usr/share/x86_64-linux-gnu"])
def test_a_snap_folder_that_is_no_library_folder_refuses(library_folders, entry):
    """Only the library folders snap launchers name (usr/lib, its multiarch folder and the few under it, in the
    snap or a content snap mounted in it) are the package's own."""
    (library_folders / "1600" / "root" / entry.lstrip("/")).mkdir(parents=True, exist_ok=True)
    assert not _judged(library_folders, SNAP_LIBRARY_PATH + ":" + entry, "LD_LIBRARY_PATH"), entry
