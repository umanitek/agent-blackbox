"""The persistence places as the system resolves them, and the hooks' reading of them kept until
something it read from the disk changes (BB-147).

:func:`with_real_spellings` puts each place beside the path the system resolves it to. Resolving
every OS's ~240 places costs 60-140 ms, too slow for the hook's hot path, so :class:`KeptReading`
keeps one reading per key (Memo pattern) with a :class:`Consulted` record of what it read from the
disk, each stamped BEFORE it is read: every entry looked up on the way to every place, through every
link (so a link in a folder on neither the place's path nor its real path — ``~/.config`` ->
``hop/link`` -> ``first`` — is recorded too), every folder it listed and every file it read. A later
call stamps the record again (about 0.1 ms) and answers the kept reading while every stamp is the
same; a rename, a replaced or new entry, a link pointed elsewhere, a mount, a new listed entry or an
edited file changes one, and the reading is worked out again. No time window. A change time can
not be set back by the person or an agent (``touch`` sets only the other times).

Usage::

    with_real_spellings(["/etc/crontab"])   # ("/etc/crontab", "/private/etc/crontab") on macOS
    kept = KeptReading()
    value = kept.get(key, lambda seen: work_out(seen))   # work_out records what it reads: seen.folder(path), seen.file(path)
"""

from __future__ import annotations

import contextvars
import fnmatch
import glob
import os
import stat
import sys
import threading
from contextlib import contextmanager
from typing import Callable, Generic, Hashable, Iterable, Iterator, Optional, TypeVar

from .. import agent_hosts, constants
from .xdg_homes import DEFAULTS, OWN_ENVIRONMENT_D, SYSTEM_ENVIRONMENT_D

Value = TypeVar("Value")
#: The most links followed on one path (the system's own limit is 32-40) and the most stamps one record holds.
MAX_LINKS, MAX_RECORDED = 40, 4096
#: What one stamp says (see :class:`Consulted`); None = not there.
Stamp = Optional[tuple[object, ...]]
#: The kinds of read a record holds: an entry looked up on a path, a folder's list of entries, a file's content.
ENTRY, LISTING, CONTENT = "entry", "listing", "content"


#: One action's snapshot (:func:`one_snapshot`): each stamp taken once, each kept reading checked once; None outside one.
_SNAPSHOT: contextvars.ContextVar[Optional[dict[tuple[object, ...], object]]] = contextvars.ContextVar("blackbox_places_snapshot", default=None)


@contextmanager
def one_snapshot() -> Iterator[None]:
    """Within the block — one action's judgement — every stamp is taken once and every kept reading is checked
    once: the action is judged against one consistent reading of the disk, and the next action checks again.
    WHY: a check asks about every word of a command, and checking ~200 stamps per word would cost milliseconds
    per call; once per action it is ~0.4 ms. A block inside another shares the outer snapshot."""
    if _SNAPSHOT.get() is not None:
        yield
        return
    token = _SNAPSHOT.set({})
    try:
        yield
    finally:
        _SNAPSHOT.reset(token)


def _stamp_now(kind: str, path: str) -> Stamp:
    memo = _SNAPSHOT.get()
    if memo is None:
        return _stamp(kind, path)
    key = ("stamp", kind, path)
    if key not in memo:
        memo[key] = _stamp(kind, path)
    return memo[key]   # type: ignore[return-value]


def _matching(pattern: str) -> tuple[str, ...]:
    """The names in *pattern*'s folder that its last part matches, sorted (() when the folder can not be listed)."""
    folder, part = os.path.split(pattern)
    try:
        return tuple(sorted(name for name in os.listdir(folder) if fnmatch.fnmatchcase(name, part)))
    except (OSError, ValueError):
        return ()


def _stamp(kind: str, path: str) -> Stamp:
    if kind == LISTING:   # *path* is a folder's pattern: the folder's times, and the names that match
        return _stamp(CONTENT, os.path.dirname(path)), _matching(path)
    try:
        facts = os.lstat(path) if kind == ENTRY else os.stat(path)
        if kind == ENTRY:   # what a lookup of this name gives: which inode, of which type, a link's target
            return facts.st_dev, facts.st_ino, stat.S_IFMT(facts.st_mode), os.readlink(path) if stat.S_ISLNK(facts.st_mode) else ""
    except (OSError, ValueError):
        return None
    return facts.st_dev, facts.st_ino, facts.st_size, facts.st_mtime_ns, facts.st_ctime_ns


class Consulted:
    """What one reading read from the disk, each stamped BEFORE it is read: every ENTRY looked up on the way to a
    path (``lstat``: device, inode, type, a link's target — a rename, a replacement, a link pointed elsewhere or a
    mount changes it, and a missing entry recorded as missing stamps once it is made), every folder whose
    LISTING was read and every file whose CONTENT was read (``stat``: inode, size, modify and change times). An
    entry beside one on the path changes nothing (a busy ``/tmp``). Usage: :meth:`folder`, :meth:`listing`, :meth:`file`."""

    def __init__(self) -> None:
        self.stamps: dict[tuple[str, str], Stamp] = {}
        self.parts: list[Consulted] = []   # the records of the readings this one is built on (:meth:`include`)
        self.whole = True   # False once a path could not be followed to its end: the reading is never kept
        self.homes: list[str] = []   # the homes this reading is keyed on (walked even inside the automounted map)

    def _keep(self, kind: str, path: str) -> Stamp:
        key = (kind, path)
        if key not in self.stamps:
            if len(self.stamps) >= MAX_RECORDED:
                self.whole = False
                return None
            self.stamps[key] = _stamp(kind, path)
        return self.stamps[key]

    def folder(self, path: str) -> None:
        """Record every entry the system looks up to resolve absolute *path*, through every link."""
        self._follow(os.path.normpath(path), 0)

    def listing(self, path: str, part: str = "*") -> None:
        """:meth:`folder` for *path*, and the names in it that *part* matches: it is listed (a glob)."""
        self.folder(path)
        self._keep(LISTING, os.path.join(os.path.normpath(path), part))

    def include(self, other: Consulted) -> None:
        """Hold *other*'s record too: a reading built on another (the guard's on the hooks') changes when it does.
        Held by reference: within one snapshot the shared record is checked once, whichever readings hold it."""
        if all(part is not other for part in self.parts):
            self.parts.append(other)

    def glob(self, pattern: str, limit: int) -> list[str]:
        """The paths absolute *pattern* matches (``*?[`` wildcards, hidden names too, as ``glob.iglob(…,
        include_hidden=True)``), at most *limit*, with every entry looked up and every folder listed on the way."""
        found = [os.sep]
        for part in (part for part in os.path.normpath(pattern).split(os.sep) if part):
            following = []
            for folder in found:
                if glob.has_magic(part):
                    self.listing(folder, part)
                    try:
                        names = sorted(os.listdir(folder))
                    except OSError:
                        continue
                    following += [os.path.join(folder, name) for name in names if fnmatch.fnmatchcase(name, part)]
                else:
                    step = os.path.join(folder, part)
                    if automounted(step, self.homes):   # /*/.codex/… meets /home: never a lookup there (see AUTOMOUNTED)
                        continue
                    self.folder(step)
                    following += [step] if os.path.lexists(step) else []
            if len(following) > MAX_RECORDED:
                self.whole = False
            found = following[:MAX_RECORDED]
        return found[:limit]

    def file(self, path: str) -> None:
        """:meth:`folder` for *path*, and its content: it is read."""
        self.folder(path)
        self._keep(CONTENT, os.path.normpath(path))

    def _follow(self, path: str, links: int) -> None:
        if not path.startswith(os.sep):
            self.whole = False
            return
        current, parts = os.sep, [part for part in path.split(os.sep) if part]
        for at, part in enumerate(parts):
            step = os.path.join(current, part)
            if automounted(step, self.homes):   # a name in macOS's automounted home map, not a home (BB-151: 25 ms each)
                return
            found = self._keep(ENTRY, step)
            if found is None:
                return   # missing: the system looks no further
            if found[2] == stat.S_IFLNK:
                if links >= MAX_LINKS:
                    self.whole = False
                    return
                self._follow(os.path.normpath(os.path.join(current, str(found[3]), *parts[at + 1:])), links + 1)
                return
            if found[2] != stat.S_IFDIR:
                return   # a file: nothing below it
            current = step

    def unchanged(self) -> bool:
        """True while every recorded entry, listing and file stamps as it did. A listed folder whose times moved
        but whose matching names did not (``~/Library/Preferences``, rewritten by apps all day) takes the new
        times and stays unchanged: only a new or gone matching name counts."""
        memo, mine = _SNAPSHOT.get(), ("record", id(self))
        if memo is not None and mine in memo:
            return bool(memo[mine])
        same = (self.whole and all(self._same(kind, path, stamp) for (kind, path), stamp in list(self.stamps.items()))
                and all(part.unchanged() for part in self.parts))
        if memo is not None:
            memo[mine] = same
        return same

    def _same(self, kind: str, path: str, stamp: Stamp) -> bool:
        if kind != LISTING:
            return _stamp_now(kind, path) == stamp
        times, names = stamp if stamp is not None else (None, ())
        now = _stamp_now(CONTENT, os.path.dirname(path))
        if now == times:
            return True
        if _matching(path) != names:
            return False
        self.stamps[(kind, path)] = (now, names)
        return True


class KeptReading(Generic[Value]):
    """One reading per key, worked out again only when its :class:`Consulted` record changed (one lock)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._kept: dict[Hashable, tuple[Value, Consulted]] = {}

    def get(self, key: Hashable, work_out: Callable[[Consulted], Value]) -> Value:
        """The reading for *key*: the kept one while its record is unchanged, else ``work_out(record)`` kept anew."""
        return self.get_with_record(key, work_out)[0]

    def get_with_record(self, key: Hashable, work_out: Callable[[Consulted], Value]) -> tuple[Value, Consulted]:
        """:meth:`get`, with the reading's record (for a reading built on this one: ``Consulted.include``)."""
        memo, checked = _SNAPSHOT.get(), ("kept", id(self), key)
        with self._lock:
            kept = self._kept.get(key)
            if kept is not None and ((memo is not None and checked in memo) or kept[1].unchanged()):
                if memo is not None:
                    memo[checked] = True
                return kept
            seen = Consulted()
            value = work_out(seen)
            if len(self._kept) >= MAX_KEYS:
                self._kept.clear()   # a home per test, or a changing environment: never grows without end
            self._kept[key] = (value, seen)
            if memo is not None:
                memo[checked] = True
            return value, seen


#: The most keys (homes, prefix lists, environments) kept at once.
MAX_KEYS = 16


#: macOS's automounted home map (``auto_home`` on ``/home``): a lookup of a name that is not there waits on
#: automountd (86 ms measured, every time), and nothing is there unless root changes the system's map. WHY
#: skipped: Linuxbrew's ``/home/linuxbrew`` prefix is looked up on every OS, which alone cost most of a reading.
AUTOMOUNTED = ("/home/", "/System/Volumes/Data/home/") if sys.platform == "darwin" else ()


def automounted(path: str, homes: Iterable[str] = ()) -> bool:
    """True for a path inside macOS's automounted home map (:data:`AUTOMOUNTED`) that is never looked up: any name there
    but the person's own home and the way to it. WHY the home is not (review AM1): a network home at ``/home/<name>``
    lives in that map, and skipping it left every reading of the person's own places with no record. *homes*: the
    homes the reading is keyed on, besides this process's (``$HOME``, as given and resolved)."""
    place = os.path.normpath(path)
    if not any(place.startswith(folder) for folder in AUTOMOUNTED):
        return False
    return not any(place == home or place.startswith(home + os.sep) or home.startswith(place + os.sep)
                   for home in {*_own_homes(), *(os.path.normpath(str(home)) for home in homes if home)})


def _own_homes() -> tuple[str, ...]:
    """The homes this process's places live in, each as given and as resolved (a link into the map, or the map's own
    spelling): the person's (``$HOME``), the Hermes root and the Hermes home in use, and Blackbox's. WHY all four
    (review Low on AM1): a shared ``/home/<team>/hermes`` inside the map but outside ``$HOME`` was skipped too."""
    homes = (os.path.expanduser("~"), str(constants.hermes_root()), str(constants.hermes_home()), str(constants.blackbox_home()))
    return tuple({spelling for home in homes if home for spelling in (os.path.normpath(home), os.path.realpath(home))})


def hook_key(home: str, prefixes: tuple[str, ...]) -> tuple[Hashable, ...]:
    """What else the hooks' reading of *home* depends on: the homes and the variables that move them."""
    names = ("HOME", "USER", "LOGNAME", *(variable for _default, variable in DEFAULTS))
    return (home, prefixes, str(constants.hermes_root()), str(constants.hermes_home()),
            *(os.environ.get(name, "") for name in names), getattr(os, "getuid", lambda: 0)())


def record_hook_inputs(home: str, prefixes: tuple[str, ...], seen: Consulted) -> None:
    """Record, BEFORE the hooks' reading is worked out, every folder and file it reads beyond its places' own paths:
    each Homebrew prefix's marks, each agent's code folder (whose parent decides it), the Hermes profiles'
    plugin folders and environment.d's folders and files (which move ``$XDG_CONFIG_HOME`` / ``$XDG_DATA_HOME``).
    WHY each: :func:`..homebrew_folders`, :func:`..agent_code_folders`, ``hermes_plugins.folders`` and
    ``xdg_homes.moved`` look there, and a change there changes the places (a drift test holds the list)."""
    seen.homes += [home, os.path.realpath(home)] if home else []   # its own home is walked, in the map or not
    root = home.rstrip("/")
    for template in prefixes:
        prefix = template.replace("{home}", root)
        if ("{home}" not in template or home) and not automounted(prefix, (home,)):
            seen.folder(os.path.join(prefix, "Homebrew"))
            seen.folder(os.path.join(prefix, "bin", "brew"))
    for host in agent_hosts.HOSTS:
        for folder in host.code_folders:
            seen.folder(os.path.join(root, folder))
    hermes = {str(constants.hermes_root()), str(constants.hermes_home())}
    for folder in sorted(hermes):
        seen.folder(os.path.join(folder, "plugins"))
        seen.listing(os.path.join(folder, "profiles"))   # every name: a profile folder of any name
        for profile in sorted(glob.glob(os.path.join(glob.escape(folder), "profiles", "*"))):
            seen.folder(os.path.join(profile, "plugins"))
    own = os.path.normpath(os.path.expanduser("~"))
    for folder in (*SYSTEM_ENVIRONMENT_D, OWN_ENVIRONMENT_D.replace("{home}", own)):
        seen.listing(folder, "*.conf")
        for path in sorted(glob.glob(os.path.join(glob.escape(folder), "*.conf"))):
            seen.file(path)


def with_real_spellings(places: list[str] | tuple[str, ...], seen: Optional[Consulted] = None) -> tuple[str, ...]:
    """*places* and, beside each, the path the system resolves it to (``/etc/crontab`` is
    ``/private/etc/crontab`` on macOS): an agent may write either spelling. *seen* records the
    folders each place resolves through (before it is resolved)."""
    out = []
    for place in places:
        out.append(place)
        if "*" not in place:
            if seen is not None:
                seen.folder(place)
            out.append(os.path.realpath(place))
    return tuple(dict.fromkeys(out))


__all__ = ["AUTOMOUNTED", "CONTENT", "ENTRY", "LISTING", "MAX_KEYS", "MAX_LINKS", "MAX_RECORDED", "Consulted", "KeptReading", "automounted", "hook_key", "one_snapshot", "record_hook_inputs", "with_real_spellings"]
