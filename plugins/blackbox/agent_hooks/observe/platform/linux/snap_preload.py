"""A library the browser's own snap package preloads, told apart from one an agent adds (BB-LINUX-131, live
round 2026-12-24, Ubuntu 24.04's default Firefox).

WHY: Ubuntu's Firefox is a snap, and the snap's launcher sets, on every start,
``LD_PRELOAD=:/snap/firefox/<revision>/gnome-platform/usr/$LIB/bindtextdomain.so`` (the GNOME platform the
snap is built on). Pairing refuses a browser that carries LD_PRELOAD (``asker.automation_of``: a preload
can drive it), so on Ubuntu the person's default browser could never pair.

A preload is taken for the package's own only when every entry in it can only load a file of that package,
and each condition is held by root or the kernel:

* the process runs in this program's own user namespace, so no mount it sees was made by the person
  (an agent's ``unshare -rm`` could bind its own library over a snap path; it would run in another one);
* the program it runs is ``/snap/<name>/<revision>/…``, and every entry is a path under exactly that
  folder: no ``..``, no other variable than ``$LIB`` (which ld.so fills in with its own library folder),
  naming a library snap launchers set (:data:`SNAP_LAUNCHER_PRELOADS`: a known-safe list, never "any root-owned
  library of the package", LES-238);
* every file an entry can name, looked up in the process's own root, is a regular file owned by root,
  reached with no symbolic link, on a mount the process sees as a read-only squashfs (snapd's packages,
  and the content snaps snapd mounts under a snap's folder);
* at least one entry names a file that exists.

A bare name (``libmozsandbox.so``, which Firefox's content processes add) is looked up along library paths
the caller can set, so it is never accepted; nor is ``LD_AUDIT``.

``LD_LIBRARY_PATH`` (follow-up (a)): it makes a program load a library from the folders it names before the
system's, so it is injection too, and the snap's launcher sets it on every start (the snap's own library
folders, and snapd's ``/var/lib/snapd/lib/gl`` and kin for the host's graphics drivers). It is the package's
own only when the browser is a snap in this user namespace (as above) and every entry is a folder either
one of the library folders snap launchers name under the snap's own folder (``usr/lib`` and its multiarch
folders, in the snap or a content snap mounted in it: :data:`_SNAP_LIBRARY_FOLDER`) on a read-only squashfs mount, or one of :data:`SNAPD_LIBRARY_FOLDERS` reached
through folders that are all root's and writable by no one else; an empty entry (ld.so reads it as the
working folder), a relative one, ``..`` or any ``$`` refuses. A folder that is not there can not be made by
the person in either place, so it is no way in.
"""

from __future__ import annotations

import os
import platform as host
import re
import stat

PROC_ROOT = "/proc"
#: The variables a snap's launcher sets; LD_AUDIT is never accepted.
PRELOAD = "LD_PRELOAD"
LIBRARY_PATH = "LD_LIBRARY_PATH"
#: snapd's own folders of the host's graphics libraries, which a snap's launcher puts first in LD_LIBRARY_PATH.
SNAPD_LIBRARY_FOLDERS = ("/var/lib/snapd/lib/gl", "/var/lib/snapd/lib/gl32", "/var/lib/snapd/lib/glvnd", "/var/lib/snapd/lib/vulkan")
#: A snap's program: ``/snap/<name>/<revision>/…`` (a store revision, or ``x<n>`` for one installed by hand).
_SNAP_PROGRAM = re.compile(r"^(/snap/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:_[a-z0-9]{1,10})?/x?\d+)/")
#: The only variable ld.so fills in that an accepted entry may hold.
_LIB_TOKENS = ("${LIB}", "$LIB")
#: ld.so's ``$LIB`` on Debian and Ubuntu (``lib/<multiarch>``), and the plain forms other builds use.
_MULTIARCH = {"x86_64": "x86_64-linux-gnu", "aarch64": "aarch64-linux-gnu", "armv7l": "arm-linux-gnueabihf",
              "ppc64le": "powerpc64le-linux-gnu", "s390x": "s390x-linux-gnu", "riscv64": "riscv64-linux-gnu"}
_LIB_FOLDERS = tuple(folder for folder in (f"lib/{_MULTIARCH.get(host.machine(), '')}", "lib64", "lib") if not folder.endswith("/"))
#: Who owns a package's files (root: snapd). A test that builds a fake package names its own uid.
PACKAGE_OWNER = 0
#: The only libraries a snap's launcher preloads (seen live: Firefox's snap, revisions 9383 and 9387, through its
#: GNOME platform). WHY a list of names (review, LES-238): every root-owned library in a package is root's, but
#: only these are what a launcher sets; any other preloaded library of the package refuses, as it would anywhere.
SNAP_LAUNCHER_PRELOADS = frozenset({"bindtextdomain.so"})
#: The library folders a snap's launcher puts in LD_LIBRARY_PATH, relative to the snap's folder (seen live, rev
#: 9387): ``usr/lib`` of the snap itself, of a content snap mounted in it (``gnome-platform``) or of its graphics
#: one (``gpu-2604/mesa-2604``), then optionally a multiarch folder and one of a few folders under it.
_SNAP_LIBRARY_FOLDER = re.compile(r"^(?:(?:gnome-platform|gpu-\d+/mesa-\d+)/)?usr/lib"
                                  r"(?:/(?:x86_64|aarch64|i386|arm|powerpc64le|s390x|riscv64)-linux-gnu[a-z]*"
                                  r"(?:/(?:dri|vdpau|libunity|pulseaudio|libproxy))?)?/?$")
#: The filesystem snapd's packages are mounted from.
SNAP_FILESYSTEM = "squashfs"
#: The most bytes of one process's mount table read (a desktop's is tens of KiB).
_MAX_MOUNTINFO = 1024 * 1024


def _link(path: str) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return ""


def _mounts(pid: int, proc_root: str) -> list[tuple[str, str, set[str]]]:
    """(mount point, filesystem, mount options) of each mount *pid* sees, in the kernel's order."""
    try:
        with open(os.path.join(proc_root, str(pid), "mountinfo"), encoding="utf-8-sig", errors="replace") as table:
            lines = table.read(_MAX_MOUNTINFO).splitlines()
    except OSError:
        return []
    found = []
    for line in lines:
        mine, separator, theirs = line.partition(" - ")
        fields, rest = mine.split(), theirs.split()
        if separator and len(fields) >= 6 and rest:
            found.append((fields[4].replace("\\040", " "), rest[0], set(fields[5].split(","))))
    return found


def _read_only_package(path: str, mounts: list[tuple[str, str, set[str]]]) -> bool:
    """Whether the mount *path* is on (the last, so topmost, of the longest mount points above it) is a
    read-only squashfs."""
    above = [mount for mount in mounts if path == mount[0] or path.startswith(mount[0].rstrip("/") + "/")]
    if not above:
        return False
    longest = max(len(mount[0]) for mount in above)
    _, filesystem, options = [mount for mount in above if len(mount[0]) == longest][-1]
    return filesystem == SNAP_FILESYSTEM and "ro" in options


def _root_file(root: str, path: str) -> bool | None:
    """Whether *path*, looked up under the process's *root* component by component, is a regular file owned by
    root reached with no symbolic link; None when it is not there."""
    current = root
    parts = [part for part in path.split("/") if part]
    for index, part in enumerate(parts):
        current = os.path.join(current, part)
        try:
            found = os.lstat(current)
        except FileNotFoundError:
            return None
        except OSError:
            return False
        if stat.S_ISLNK(found.st_mode):
            return False
        if index == len(parts) - 1:
            return stat.S_ISREG(found.st_mode) and found.st_uid == PACKAGE_OWNER
    return False


def _expansions(entry: str) -> list[str]:
    """The paths *entry* can name: itself, or each form of ``$LIB``; [] when it holds another variable."""
    if "$" not in entry:
        return [entry]
    token = next((token for token in _LIB_TOKENS if token in entry), "")
    if not token or "$" in entry.replace(token, ""):
        return []
    return [entry.replace(token, folder) for folder in _LIB_FOLDERS]


def _held_by_root(root: str, path: str) -> bool:
    """Whether every folder of *path* that exists, looked up under the process's *root*, is a folder owned by root
    that no one else may write, reached with no symbolic link (the first one missing ends the walk: under a
    folder like that, no one else can make it)."""
    current = root
    for part in [part for part in path.split("/") if part]:
        current = os.path.join(current, part)
        try:
            found = os.lstat(current)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        if not stat.S_ISDIR(found.st_mode) or found.st_uid != PACKAGE_OWNER or found.st_mode & 0o022:
            return False
    return True


def _library_path(value: str, folder: str, mounts: list[tuple[str, str, set[str]]], root: str) -> bool:
    """Whether every entry of LD_LIBRARY_PATH *value* is the snap's own (module doc)."""
    for entry in re.split(r"[:;]", value):
        if not entry.startswith("/") or "$" in entry or ".." in entry.split("/"):
            return False
        if entry.rstrip("/") in SNAPD_LIBRARY_FOLDERS:
            owned = _held_by_root(root, entry)
        else:
            in_the_snap = entry.startswith(folder) and bool(_SNAP_LIBRARY_FOLDER.match(entry[len(folder):]))
            owned = in_the_snap and _read_only_package(entry.rstrip("/"), mounts) and _root_folder(root, entry) is not False
        if not owned:
            return False
    return True


def _root_folder(root: str, path: str) -> bool | None:
    """Whether *path* under the process's *root* is a folder reached with no symbolic link; None when it is not there."""
    current = root
    for part in [part for part in path.split("/") if part]:
        current = os.path.join(current, part)
        try:
            found = os.lstat(current)
        except FileNotFoundError:
            return None
        except OSError:
            return False
        if stat.S_ISLNK(found.st_mode):
            return False
    return stat.S_ISDIR(found.st_mode)


def package_preload(pid: int, name: str, value: str, proc_root: str = PROC_ROOT) -> bool:
    """Whether *value* of loader variable *name* (LD_PRELOAD or LD_LIBRARY_PATH) in process *pid* is what its own
    snap package set (module doc)."""
    if name not in (PRELOAD, LIBRARY_PATH) or not value:
        return False
    own_users = _link(os.path.join(proc_root, "self", "ns", "user"))
    if not own_users or _link(os.path.join(proc_root, str(pid), "ns", "user")) != own_users:
        return False
    package = _SNAP_PROGRAM.match(_link(os.path.join(proc_root, str(pid), "exe")))
    if not package:
        return False
    folder, mounts, root = package.group(1) + "/", _mounts(pid, proc_root), os.path.join(proc_root, str(pid), "root")
    if name == LIBRARY_PATH:
        return _library_path(value, folder, mounts, root)
    entries = [entry for entry in re.split(r"[:\s]+", value) if entry]
    if not entries:
        return False
    present = False
    for entry in entries:
        paths = _expansions(entry)
        if not paths or not entry.startswith(folder) or ".." in entry.split("/") or os.path.basename(entry) not in SNAP_LAUNCHER_PRELOADS:
            return False
        for path in paths:
            found = _root_file(root, path)
            if found is False or (found and not _read_only_package(path, mounts)):
                return False
            present = present or bool(found)
    return present


__all__ = ["LIBRARY_PATH", "PACKAGE_OWNER", "PRELOAD", "SNAPD_LIBRARY_FOLDERS", "SNAP_FILESYSTEM", "SNAP_LAUNCHER_PRELOADS", "package_preload"]
