"""The person's own service manager (``systemd --user``), told apart from an agent's look-alike by what only root
and the kernel write: the one unreadable process the pairing lookup accepts as a parent of the asker.

WHY (GNOME on Ubuntu 24.04, live round 2026-12-24; security review C1 of the positive placement): systemd 255
starts each person's ``systemd --user`` holding CAP_WAKE_ALARM, a capability the person's other programs lack, so
the kernel refuses them its descriptors; and it is the parent of every program GNOME starts (an app launched from
the dock or the overview is reparented to it, the subreaper). The lookup treats an unreadable parent or child of
the one readable holder as one that could hold an inherited copy of the connection (an agent's undumpable
process that opened it and started the real browser as its child), so without this the GNOME browser could not
pair. It is the person's own manager only when ALL of these hold, each written by root or the kernel:

* it is in ``user@<uid>.service``'s ``init.scope``, its parent is pid 1 and its name ``systemd``;
* it holds capabilities this program does not, read against the INIT user namespace: its ``uid_map`` is the
  whole id range the init namespace has, as this program's is (review of the first rule: in a user namespace of
  its own, ``unshare -r``, a process shows a full CapPrm that means nothing outside it; such a process's
  ``uid_map`` maps one id). Only root (pid 1 starting it) or a root-installed file's capabilities then give a
  person's process those, and that program ignores LD_PRELOAD and refuses ptrace: not an agent's code;
* it started within :data:`MANAGER_SECONDS` of logind's root-owned record of the person's first login
  (``/run/systemd/users/<uid>``, ``REALTIME``): systemd starts the manager at that moment, and no program can
  start in the past.

The login's ssh-agent, a process in the holder's cgroup and setuid programs are NOT told apart any more: under
positive placement only an unreadable parent or child of the holder counts at all (``connections._holders``).
"""

from __future__ import annotations

import os

#: Who must own logind's record of the person (root). A test that builds a fake record names its own uid.
RECORD_OWNER = 0
#: Where logind keeps one root-owned file per person (``REALTIME=``: when their first login began, in µs).
USERS_ROOT = "/run/systemd/users"
#: How far the service manager's start may be from logind's record of the person (systemd starts it then).
MANAGER_SECONDS = 10
MANAGER_NAME = "systemd"
_MANAGER_SCOPE = "/user.slice/user-{uid}.slice/user@{uid}.service/init.scope"
#: ``stat``'s fields after ``(comm)``: index 0 is field 3, so field N is index N - 3.
_PPID_INDEX, _STARTTIME_INDEX = 4 - 3, 22 - 3


def _stat(pid: int, proc_root: str) -> tuple[str, int, int] | None:
    """(program name, parent, start tick) from *pid*'s ``stat``, readable for an undumpable process too."""
    try:
        with open(os.path.join(proc_root, str(pid), "stat"), encoding="ascii", errors="replace") as stat:
            text = stat.read()
        head, _, rest = text.rpartition(")")
        fields = rest.split()
        return head.partition("(")[2], int(fields[_PPID_INDEX]), int(fields[_STARTTIME_INDEX])
    except (OSError, ValueError, IndexError):
        return None


def _small(path: str) -> str | None:
    """The file's text as the kernel wrote it. Its lines end at ``\\n`` only: ``splitlines()`` would also cut inside a name."""
    try:
        with open(path, encoding="ascii", errors="replace", newline="") as handle:
            return handle.read(65536)
    except OSError:
        return None


def _cgroup(pid: int, proc_root: str) -> str:
    text = _small(os.path.join(proc_root, str(pid), "cgroup")) or ""
    return next((line[3:] for line in text.split("\n") if line.startswith("0::")), "")


def _capabilities(status_path: str) -> int | None:
    """The permitted capabilities (``CapPrm``) a ``status`` file names; None unreadable."""
    text = _small(status_path)
    try:
        return next((int(line.split()[1], 16) for line in (text or "").split("\n") if line.startswith("CapPrm:")), None)
    except (ValueError, IndexError):
        return None


def _id_map(path: str) -> tuple[tuple[str, ...], ...] | None:
    """A ``uid_map``'s rows as words (readable for an undumpable process); None unreadable or empty."""
    text = _small(path)
    rows = tuple(tuple(line.split()) for line in (text or "").splitlines() if line.strip())
    return rows or None


#: The init user namespace's own ``uid_map``: every id, mapped to itself.
INIT_ID_MAP = (("0", "0", "4294967295"),)


def _login_began(uid: int) -> float | None:
    """When the person's first login began (seconds since the epoch), from logind's root-owned record."""
    path = os.path.join(USERS_ROOT, str(uid))
    try:
        if os.stat(path).st_uid != RECORD_OWNER:
            return None
        with open(path, encoding="utf-8-sig", errors="replace") as record:
            fields = dict(line.split("=", 1) for line in record.read(65536).splitlines() if "=" in line)
        return int(fields["REALTIME"]) / 1_000_000
    except (OSError, ValueError, KeyError):
        return None


def _boot_time(proc_root: str) -> float | None:
    text = _small(os.path.join(proc_root, "stat")) or ""
    try:
        return next((float(line.split()[1]) for line in text.splitlines() if line.startswith("btime ")), None)
    except (ValueError, IndexError):
        return None


def users_own_manager(hidden: int, uid: int, proc_root: str) -> bool:
    """Whether unreadable process *hidden* is the person's own service manager (``systemd --user``), by the rules
    in the module doc. Anything that can not be read answers False (still could-not-tell)."""
    if _cgroup(hidden, proc_root) != _MANAGER_SCOPE.format(uid=uid):
        return False
    found = _stat(hidden, proc_root)
    if found is None or found[0] != MANAGER_NAME or found[1] != 1:
        return False
    if _id_map(os.path.join(proc_root, str(hidden), "uid_map")) != INIT_ID_MAP or _id_map(os.path.join(proc_root, "self", "uid_map")) != INIT_ID_MAP:
        return False   # its capabilities are some other user namespace's (or ours are), never root's grant
    theirs, ours = _capabilities(os.path.join(proc_root, str(hidden), "status")), _capabilities(os.path.join(proc_root, "self", "status"))
    if not theirs or ours is None or theirs & ~ours == 0:
        return False
    began, boot = _login_began(uid), _boot_time(proc_root)
    if began is None or boot is None:
        return False
    return abs(boot + found[2] / os.sysconf("SC_CLK_TCK") - began) <= MANAGER_SECONDS


__all__ = ["INIT_ID_MAP", "MANAGER_SECONDS", "RECORD_OWNER", "USERS_ROOT", "users_own_manager"]
