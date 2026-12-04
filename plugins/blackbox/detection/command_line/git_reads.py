"""The files a ``git`` command reads out of the repository's HISTORY — so printing a protected
file from an old commit is judged like reading it from disk.

Security review 2026-12-03: ``git show HEAD:.env`` and ``git cat-file -p HEAD:.env`` printed a
committed secret file. A path written as its own word (``git diff -- .env``) was already judged;
a path inside a ``REV:path`` word was not read as a path at all.

A ``REV:path`` word is ``HEAD:.env``, ``origin/main:config/.env``, ``HEAD@{1}:.env``, or the
index's ``:.env`` / ``:0:.env``. A remote is not one (``git@host:repo``, ``https://…``), and
neither is a refspec: only the subcommands that print content are read (``push origin
HEAD:refs/heads/main`` and ``fetch origin main:main`` name no file).

Usage::

    history_paths(["show", "HEAD:.env"])                    # [".env"]
    history_paths(["-C", "/srv/app", "cat-file", "-p", "v1:conf/key.pem"])   # ["conf/key.pem"]
    history_paths(["push", "origin", "HEAD:refs/heads/main"])               # []
"""

from __future__ import annotations

import re

_REV_PATH = re.compile(r"^(?![-+])(?![A-Za-z][A-Za-z0-9+.-]*://)(?:[^\s:@]|@\{)*:(?:[0-3]:)?(?P<path>[^:/\s][^:\s]*)$")
#: The subcommands that print a file's content from a revision.
_PRINTS = frozenset({"show", "cat-file", "diff", "difftool", "grep", "archive", "blame", "annotate", "log"})
#: Options git takes before its subcommand whose next word is their value (``git -C dir show …``).
_VALUED_BEFORE = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"})


def history_paths(arguments: list[str]) -> list[str]:
    """The paths ``git`` + *arguments* (the words after ``git``) reads out of a revision."""
    at = 0
    while at < len(arguments) and arguments[at].startswith("-"):
        at += 2 if arguments[at] in _VALUED_BEFORE else 1
    if at >= len(arguments) or arguments[at] not in _PRINTS:
        return []
    found = (_REV_PATH.match(word) for word in arguments[at + 1:])
    return [match.group("path") for match in found if match]
