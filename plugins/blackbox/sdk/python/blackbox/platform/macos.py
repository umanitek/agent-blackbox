"""macOS: who listens on a port and when it started, asked of the hook runner's own lookup, as the TypeScript client's
``src/platform/macos.ts`` does: one lookup for every client, not a second one here.

Usage (inside :mod:`blackbox.listener` only)::

    lookup_installed(home)       # whether <home>/agent-hooks has the lookup and an interpreter recorded to run it
    listener_of(9700, home)      # {"pid": 4242, "start": 1766400000} as a ListenerFound, or None

It runs ``<home>/agent-hooks/dashboard_lookup.py`` (the runner's ``agent_hooks/protect/platform/macos.py``, copied
beside it) with the interpreter Blackbox recorded for the hooks (``<home>/agent-hooks/judge-here.json``), isolated
(``-I -S``), with no environment of ours. WHY not this process's own Python: it is the caller's (an agent's), and
never ``/usr/bin/python3`` (on a Mac without the developer tools that one opens an install dialog). None means could
not tell (no answer in time, or an answer that is not the shape): the caller trusts nothing.

WHY only files this user or root owns and nobody else can write (the security review's AV1): the lookup is a program
this process runs, chosen by files on disk; if another user could change the folder, the script, the record naming
the interpreter or the interpreter itself (its target, through a venv's link), they could make the proof say what
they like. Such a lookup is not run, and the proof can not tell. The same holds for every folder ABOVE them (a
folder others can write lets them swap what is inside), for a venv's ``pyvenv.cfg`` (``-I -S`` does not stop Python
reading it), and for the interpreter's binary itself: it must hash as the install recorded it
(``interpreter_hashes``, the hook runner's own record). A root-owned sticky folder (``/tmp``) is the one shared
folder allowed above them: nobody else can replace what is in it.
A group write counts as nobody else's only when the group is this user's own private group (``owner_group``);
on a Mac a person's primary group is the shared ``staff``, so there it never does.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
from functools import lru_cache
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from . import owner_group

#: How long one lookup may take (it lists this user's processes' sockets: a few milliseconds, plus Python's start).
LOOKUP_TIMEOUT_SECONDS = 2.0
RECORD_FILE = "judge-here.json"
LOOKUP_FILE = "dashboard_lookup.py"
#: The most of the record and the answer read.
MAX_BYTES = 64 * 1024
#: The record's key for the interpreters' SHA-256s (``kernel.agent_hosts.runner_record.HASHES_KEY``).
HASHES_KEY = "interpreter_hashes"
#: The most bytes hashed of one binary (a standalone Python is tens of MB).
MAX_HASH_BYTES = 256 * 1024 * 1024


@dataclass(frozen=True)
class ListenerFound:
    """The one process listening on a port, and when it started (unix seconds)."""

    pid: int
    start: int


def _record(folder: Path) -> dict:
    try:
        with open(folder / RECORD_FILE, "rb") as handle:
            record = json.loads(handle.read(MAX_BYTES).decode("utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return record if isinstance(record, dict) else {}


def _recorded_interpreter(folder: Path) -> str:
    listed = _record(folder).get("interpreters")
    return next((each for each in listed or () if isinstance(each, str) and os.path.isabs(each)), "")


def _recorded_hash(folder: Path, interpreter: str) -> str:
    found = _record(folder).get(HASHES_KEY)
    digest = found.get(interpreter) if isinstance(found, dict) else None
    return digest if isinstance(digest, str) else ""


@lru_cache(maxsize=8)
def _digest(path: str, _identity: tuple) -> str:
    """*path*'s SHA-256, cached on what a change can not keep (inode, size, change and modification times)."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
            if handle.tell() > MAX_HASH_BYTES:
                return ""
    return digest.hexdigest()


def _hash_matches(interpreter: str, want: str) -> bool:
    try:
        found = os.stat(interpreter)
        return bool(want) and _digest(os.path.realpath(interpreter), (found.st_ino, found.st_size, found.st_ctime_ns,
                                                                      found.st_mtime_ns)) == want
    except OSError:
        return False


def _safe_folder(path: str) -> bool:
    """A folder above a trusted file: this user's or root's and nobody else may write it, or root's sticky one."""
    try:
        found = os.stat(path)
    except OSError:
        return False
    mine = os.getuid()   # windows-footgun: ok — this module is macOS's alone (listener.py calls it on darwin only)
    return found.st_uid in (mine, 0) and (_writable_only_by_owner(found) or (found.st_uid == 0 and bool(found.st_mode & stat.S_ISVTX)))


def _writable_only_by_owner(found: os.stat_result) -> bool:
    """Whether only its owner may write what *found* describes: no group or other write, or a group write by this user's
    own private group on a file of theirs (``owner_group``: a umask of 002)."""
    if not found.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return True
    mine = os.getuid()   # windows-footgun: ok — macOS's alone
    return not found.st_mode & stat.S_IWOTH and found.st_uid == mine and owner_group.personal_group(found.st_gid)


def _chain_safe(path: str) -> bool:
    """Every folder above *path*, up to the root, is a safe one."""
    folder = os.path.dirname(os.path.abspath(path))
    while True:
        if not _safe_folder(folder):
            return False
        parent = os.path.dirname(folder)
        if parent == folder:
            return True
        folder = parent


def _interpreter_trusted(interpreter: str, want: str) -> bool:
    """The interpreter, its link's folders and its binary's folders, a venv's pyvenv.cfg, and its binary's hash."""
    real = os.path.realpath(interpreter)
    configs = [os.path.join(folder, "pyvenv.cfg") for folder in (os.path.dirname(interpreter),
                                                                  os.path.dirname(os.path.dirname(interpreter)))]
    return (_only_ours(Path(interpreter)) and _chain_safe(interpreter) and _chain_safe(real)
            and all(_only_ours(Path(config)) for config in configs if os.path.lexists(config))
            and _hash_matches(interpreter, want))


def _only_ours(path: Path) -> bool:
    """Whether *path* (followed through links) belongs to this user or root and no group or other may write it."""
    try:
        found = os.stat(path)
    except OSError:
        return False
    mine = os.getuid()   # windows-footgun: ok — this module is macOS's alone (listener.py calls it on darwin only)
    return found.st_uid in (mine, 0) and _writable_only_by_owner(found)


def lookup_installed(home: Path) -> bool:
    """Whether *home* has the hook runner's lookup and an interpreter recorded to run it, all of them files only this
    user or root can change (module doc)."""
    folder = Path(home) / "agent-hooks"
    interpreter = _recorded_interpreter(folder)
    return (bool(interpreter) and (folder / LOOKUP_FILE).is_file()
            and all(_only_ours(path) for path in (folder, folder / LOOKUP_FILE, folder / RECORD_FILE))
            and _chain_safe(str(folder / LOOKUP_FILE))
            and _interpreter_trusted(interpreter, _recorded_hash(folder, interpreter)))


def listener_of(port: int, home: Path) -> Optional[ListenerFound]:
    folder = Path(home) / "agent-hooks"
    interpreter, lookup = _recorded_interpreter(folder), folder / LOOKUP_FILE
    if not lookup_installed(home):
        return None
    try:
        out = subprocess.run([interpreter, "-I", "-S", str(lookup), str(int(port))], stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=LOOKUP_TIMEOUT_SECONDS,
                             env={"PATH": "/usr/bin:/bin"}, check=False).stdout[:MAX_BYTES]
        lines = out.decode("utf-8", "replace").strip().split("\n")
        answer = json.loads(lines[-1] or "{}")
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    pid, start = (answer.get("pid"), answer.get("start")) if isinstance(answer, dict) else (None, None)
    if type(pid) is int and type(start) is int:   # WHY type(): a JSON true is an int to isinstance
        return ListenerFound(pid, start)
    return None


__all__ = ["LOOKUP_FILE", "LOOKUP_TIMEOUT_SECONDS", "RECORD_FILE", "ListenerFound", "listener_of", "lookup_installed"]
