"""Whether a group is the person's own user-private group: the one group a file of theirs may be writable by and still
be theirs alone (a live round on a fresh Ubuntu desktop, 2026-12-24).

Usage::

    personal_group(found.st_gid)   # True only for this user's primary group, named after them, with no one else in it

WHY: Ubuntu (and Debian, Fedora) give every account its own group and a umask of 002, so the folders a person makes are
group-writable by that group, which holds only them. A group-writable file is still the person's alone when its group is
THEIR private group: their primary group, named after them, with no members, and no other account whose primary group
it is. Any shared group (``users``, ``staff``, a project's) still refuses.

What it asks: the system's own account lookups (the standard library's ``grp`` and ``pwd``, through NSS), never the
account files themselves: the catalogue's security scan refuses a plugin that reads them, and the lookups see a
directory service (LDAP, sssd) too. ``grp.getgrall`` and ``pwd.getpwall`` list every group and account the system
enumerates (one group of that number, one account whose primary group it is); ``grp.getgrgid`` is the system's own
answer for the number (it must name the same group with no members). A lookup that can not answer refuses. A
directory that does not enumerate its accounts is not seen by the listing: what it serves under the same number is
refused only when the number's own answer shows it. The TypeScript client's ``platform/owner_group.ts`` asks the same
lookups (through ``getent``) by the same rule.

Pattern: Strategy. :class:`AccountLookups` is the source the rule reads; the system's is the default, and a test sets
:data:`ACCOUNT_LOOKUPS` to its own.
"""

from __future__ import annotations

import os
from typing import Any, Callable, NamedTuple, Optional


class AccountLookups(NamedTuple):
    """The account lookups the rule reads, shaped as the standard library's: ``groups()`` every group (``gr_name``,
    ``gr_gid``, ``gr_mem``), ``users()`` every account (``pw_name``, ``pw_uid``, ``pw_gid``), ``group(gid)`` the system's
    answer for one number and ``user(uid)`` for one account; a lookup that can not answer raises KeyError or OSError."""

    groups: Callable[[], list[Any]]
    users: Callable[[], list[Any]]
    group: Callable[[int], Any]
    user: Callable[[int], Any]


#: The lookups :func:`personal_group` reads when none is given: None means the system's (read at the call, so a test
#: can set its own).
ACCOUNT_LOOKUPS: Optional[AccountLookups] = None


def system_lookups() -> AccountLookups:
    """The system's own lookups (``grp``, ``pwd``)."""
    import grp   # lazy: POSIX only, and this module is imported on every OS's install of the client
    import pwd
    return AccountLookups(groups=grp.getgrall, users=pwd.getpwall, group=grp.getgrgid, user=pwd.getpwuid)


def personal_group(gid: int, lookups: Optional[AccountLookups] = None) -> bool:
    """Whether *gid* is this user's own private group (module doc); False when a lookup can not answer.
    *lookups*: :data:`ACCOUNT_LOOKUPS`, else the system's, when None."""
    lookups = lookups or ACCOUNT_LOOKUPS or system_lookups()
    uid = os.getuid()   # windows-footgun: ok — POSIX only (the macOS and Linux lookups' checks call it)
    if gid != os.getgid():   # windows-footgun: ok — POSIX only
        return False
    try:
        me = lookups.user(uid).pw_name
        listed = [group for group in lookups.groups() if group.gr_gid == gid]
        primary = [user for user in lookups.users() if user.pw_gid == gid]
        system = lookups.group(gid)
    except (KeyError, OSError):
        return False
    if len(listed) != 1 or listed[0].gr_name != me or listed[0].gr_mem:
        return False
    if len(primary) != 1 or primary[0].pw_uid != uid:
        return False
    return system.gr_gid == gid and system.gr_name == me and not system.gr_mem


__all__ = ["ACCOUNT_LOOKUPS", "AccountLookups", "personal_group", "system_lookups"]
