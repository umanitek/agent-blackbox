"""OpenSSH's files in a person's home that an agent may read and never change: the login files, the settings, every file
the settings ``Include``, and the public keys.

WHY the included files: ssh reads them as it reads ``~/.ssh/config``, and a setting in any of them can name a command ssh
runs the next time the person connects. So the place list follows the person's own ``Include`` lines, wherever they point,
beside the usual names (:data:`FOLDERS`, :data:`FILES`), which are closed before anything includes them. WHY the public
keys: the person copies a ``.pub`` file to a server to let its key in.

Usage::

    found = included("/Users/me")          # SshPlaces(folders=("/Users/me/.ssh/config.d",), files=(…), globs=(…))
    included(home, seen)                   # the same; *seen* (real_places.Consulted) records each file and folder read
    holders("/Users/me")                   # the folders above them, which must not be swapped for another

An ``Include`` of ``folder/*`` closes the folder; of any other wildcard, the files that match now and the pattern itself.
A settings file that is not read (past the limits below, or too large) may include files nobody here knows of, most often
beside it: the whole folder it stands in is closed. In ``~/.ssh``, where ssh keeps ``known_hosts``, that is each file there now;
the home itself is never closed. What an unread file includes in another folder stays unknown, and is logged.
"""

from __future__ import annotations

import glob
import logging
import os
import re
from dataclasses import dataclass
from typing import Optional

from ..bounded_files import read_small_text
from .real_places import Consulted

logger = logging.getLogger(__name__)

SETTINGS = "{home}/.ssh/config"
#: What OpenSSH runs or trusts at a login into this machine, and the settings ssh reads.
LOGIN_FILES = ("{home}/.ssh/rc", "{home}/.ssh/environment", "{home}/.ssh/authorized_keys", "{home}/.ssh/authorized_keys2", SETTINGS)
#: The usual folder of included settings, and the files OrbStack and Colima (Lima) write for the person's settings to include.
FOLDERS = ("{home}/.ssh/config.d",)
FILES = ("{home}/.orbstack/ssh/config", "{home}/.colima/ssh_config")
#: The public keys in the person's ``~/.ssh``: each one there now is closed, a new one may be made (``ssh-keygen`` writes it
#: beside the private key, and stopped half way it would leave that one alone).
PUBLIC_KEYS = "{home}/.ssh/*.pub"
#: The most text read of one settings file, files read in all, and paths kept of one pattern (ssh itself nests 16 deep).
MAX_BYTES, MAX_FILES, MAX_MATCHES = 1024 * 1024, 64, 200
#: The most files of ``~/.ssh`` closed by name: its public keys, and every file when a settings file there is not read.
MAX_BESIDE = 1000
#: The names in ``~/.ssh`` that ssh itself writes when it connects.
_WRITTEN_BY_SSH = "known_hosts"

_INCLUDE = re.compile(r"^\s*include(?:\s*=|\s)(.*)$", re.IGNORECASE)
_WORD = re.compile(r'"([^"]*)"|(\S+)')
_VARIABLE = re.compile(r"\$\{(\w+)\}")
_WILD = re.compile(r"[*?\[]")


@dataclass(frozen=True)
class SshPlaces:
    """Absolute paths: whole ``folders``, single ``files`` (there or not) and ``globs`` (``*`` and ``?`` only)."""

    folders: tuple[str, ...] = ()
    files: tuple[str, ...] = ()
    globs: tuple[str, ...] = ()


def include_patterns(text: str, home: str) -> list[str]:
    """The absolute patterns the ``Include`` lines of *text* name, as ssh reads them: quotes, ``~``, ``%d`` and
    ``${NAME}`` resolved, a relative one from ``~/.ssh``. The ONE reader of ``Include`` (``kernel.remote_hosts`` asks it too)."""
    found = []
    for line in text.splitlines():
        include = _INCLUDE.match(line)
        for quoted, bare in _WORD.findall(include.group(1)) if include else ():
            if bare.startswith("#"):
                break
            name = _VARIABLE.sub(lambda variable: os.environ.get(variable.group(1), ""), quoted or bare).replace("%d", home)
            if name == "~" or name.startswith("~/"):
                name = home + name[1:]
            name = os.path.expanduser(name)   # another account's home (``~name/…``)
            if name and not name.startswith("~"):
                found.append(os.path.normpath(os.path.join(home, ".ssh", name)))
    return found


def _may_close(folder: str, root: str) -> bool:
    """True when *folder* may be closed whole: it is neither ``~/.ssh`` nor a folder above it."""
    return not (root + "/.ssh/").startswith(folder.rstrip("/") + "/")


def _around(unread: list[str], root: str, seen: Consulted) -> tuple[list[str], list[str]]:
    """``(folders, files)`` closed because the settings at *unread* (paths, or patterns with more matches than are kept)
    were not read, so what they include is not known: the folder of each, down to its first wildcard."""
    folders, files = [], []
    for path in unread:
        folder = os.path.dirname(path)
        while _WILD.search(folder):
            folder = os.path.dirname(folder)
        if _may_close(folder, root):
            folders.append(folder)
        elif folder == root + "/.ssh" and not files:
            files = [beside for beside in seen.glob(glob.escape(folder) + "/*", MAX_BESIDE)
                     if os.path.isfile(beside) and not os.path.basename(beside).startswith(_WRITTEN_BY_SSH)]
    if unread:
        logger.warning("blackbox: %d ssh settings files or patterns were not read (too many, or too large); their folders are "
                       "closed to agents, and what they include elsewhere is not", len(unread))
    return folders, files


def included(home: str, seen: Optional[Consulted] = None) -> SshPlaces:
    """What the settings of the person at *home* include now, followed through the included files too, and the public keys
    there now (each by name as well: one may be a link, and the file it leads to is closed with it)."""
    root = home.rstrip("/")
    seen = Consulted() if seen is None else seen
    folders: list[str] = []
    files = seen.glob(PUBLIC_KEYS.replace("{home}", glob.escape(root)), MAX_BESIDE)
    globs: list[str] = []
    unread: list[str] = []

    def matching(pattern: str) -> list[str]:
        found = seen.glob(pattern, MAX_MATCHES + 1)
        unread.extend([pattern] if len(found) > MAX_MATCHES else [])
        return found[:MAX_MATCHES]

    waiting, read = [SETTINGS.replace("{home}", root)], set()
    waiting += matching(glob.escape(FOLDERS[0].replace("{home}", root)) + "/*")
    files += waiting[1:]
    while waiting:
        path = waiting.pop(0)
        if path in read:
            continue
        if len(read) >= MAX_FILES:
            unread += dict.fromkeys(left for left in (path, *waiting) if left not in read)
            break
        read.add(path)
        seen.file(path)
        text = read_small_text(path, MAX_BYTES)
        if text is None:
            unread += [path] if os.path.isfile(path) else []
            continue
        for pattern in include_patterns(text, root):
            matches = [pattern]
            if _WILD.search(pattern):
                matches = matching(pattern)
                folder, last = os.path.split(pattern)
                whole = last == "*" and not _WILD.search(folder) and _may_close(folder, root)
                (folders if whole else globs).append(folder if whole else re.sub(r"\[[^\[\]/]*\]", "?", pattern))
            files += matches
            waiting += matches
    beside = _around(unread, root, seen)
    return SshPlaces(*(tuple(dict.fromkeys(paths)) for paths in (folders + beside[0], files + beside[1], globs)))


def holders(home: str) -> list[str]:
    """The folders of *home* that hold a settings file ssh reads, up to the home itself. WHY: a folder moved away and another
    put in its place changes the file without writing it. A missing one counts only when the person's settings include it:
    otherwise a tool that makes its own folder (``~/.colima``) could not."""
    root, places = home.rstrip("/"), included(home)
    named = [*places.folders, *places.files, *places.globs]
    usual = [place.replace("{home}", root) for place in (*FOLDERS, *FILES)]
    out = []
    for place in named + [path for path in usual if os.path.isdir(os.path.dirname(path))]:
        parent = os.path.dirname(place)
        while parent.startswith(root + "/"):
            if not _WILD.search(parent):
                out.append(parent)
            parent = os.path.dirname(parent)
    return list(dict.fromkeys(out))


__all__ = ["FILES", "FOLDERS", "LOGIN_FILES", "PUBLIC_KEYS", "SETTINGS", "SshPlaces", "holders", "include_patterns", "included"]
