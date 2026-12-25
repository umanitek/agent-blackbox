"""Whether a group is the person's own user-private group: the one group a file of theirs may be writable by and still
be theirs alone (a live round on a fresh Ubuntu desktop, 2026-12-24).

Usage::

    personal_group(found.st_gid)   # True only for this user's primary group, named after them, with no one else in it

WHY: Ubuntu (and Debian, Fedora) give every account its own group and a umask of 002, so the folders a person makes are
group-writable by that group, which holds only them. A group-writable file is still the person's alone when its group is
THEIR private group: their primary group, named after them, with no members listed, and no other account whose primary
group it is. Any shared group (``users``, ``staff``, a project's) still refuses.

What it reads: ``/etc/group`` and ``/etc/passwd``, fixed paths, never chosen by an environment variable (this code runs
in an agent's own process). A group or account that lives only in a directory service (LDAP, sssd) is not listed there:
it is not proven private, and refuses. The TypeScript client's ``platform/owner_group.ts`` reads the same files by the
same rule.

The system's own group lookup is asked too (``grp.getgrgid``, through NSS: a directory service included), and the
group is refused when that answer lists members or another name than ``/etc/group`` does (security review of
09410ff75b): a directory-service group with the same number and other members is never taken for the private one.
"""

from __future__ import annotations

import os
import re
from typing import NamedTuple, Optional


class AccountFiles(NamedTuple):
    """Where the accounts are listed; tests pass their own."""

    group: str = "/etc/group"
    passwd: str = "/etc/passwd"


ACCOUNT_FILES = AccountFiles()
#: The most of one account file read (a machine's are a few KiB).
MAX_ACCOUNT_BYTES = 4 * 1024 * 1024
#: A number as the account files write it: ASCII digits only, the whole field. WHY not ``\d``: in Python it matches the
#: digits of every script and ``int()`` reads them, so a line numbered in another script would name the same group.
_NUMBER = re.compile(r"[0-9]+")


def _entries(path: str) -> Optional[list[list[str]]]:
    try:
        if os.stat(path).st_size > MAX_ACCOUNT_BYTES:
            return None
        with open(path, encoding="utf-8-sig", errors="replace") as listed:
            return [line.split(":") for line in listed.read().splitlines() if line and not line.startswith("#")]
    except OSError:
        return None


def personal_group(gid: int, files: Optional[AccountFiles] = None) -> bool:
    """Whether *gid* is this user's own private group (module doc); False when the account files can not be read.
    *files*: :data:`ACCOUNT_FILES` when None (read at the call, so a test can stand its own in)."""
    import pwd   # lazy: POSIX only, and this module is imported on every OS's install of the client
    files = ACCOUNT_FILES if files is None else files
    uid = os.getuid()   # windows-footgun: ok — POSIX only (the macOS and Linux lookups' checks call it)
    if gid != os.getgid():   # windows-footgun: ok — POSIX only
        return False
    groups, users = _entries(files.group), _entries(files.passwd)
    if groups is None or users is None:
        return False
    listed = [fields for fields in groups if len(fields) >= 4 and _NUMBER.fullmatch(fields[2]) and int(fields[2]) == gid]
    if len(listed) != 1 or listed[0][0] != pwd.getpwuid(uid).pw_name or listed[0][3].strip():
        return False
    primary = [fields for fields in users if len(fields) >= 4 and _NUMBER.fullmatch(fields[3]) and int(fields[3]) == gid]
    if not (len(primary) == 1 and bool(_NUMBER.fullmatch(primary[0][2])) and int(primary[0][2]) == uid):
        return False
    return _system_agrees(gid, listed[0][0])


def _system_agrees(gid: int, name: str) -> bool:
    """Whether the system's own group lookup (NSS) names group *gid* *name* with no members; False when it can not
    answer."""
    import grp   # lazy: POSIX only
    try:
        found = grp.getgrgid(gid)
    except (KeyError, OSError):
        return False
    return found.gr_name == name and not found.gr_mem


__all__ = ["ACCOUNT_FILES", "AccountFiles", "personal_group"]
