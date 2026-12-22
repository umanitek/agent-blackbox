"""One spelling of a path, whatever way an agent wrote it: the ONE canonicaliser the place checks share.

WHY (security finding, LOOP-002; "other spellings of Hermes' config path"; CWE-41, CWE-22):
self-protection and the protected-place check compared paths as TEXT, so the same file written
another way passed in Block mode — ``/System/Volumes/Data`` + the home path (macOS' APFS data-volume
firmlink), a leading ``//``, a path relative to the working folder. One function answers for all of
them (LES-137), fed by the generic argument reader (``detection.action_parsing``).

Usage::

    absolute("../../.hermes/config.yaml", "/Users/me/camp/m72")   # "/Users/me/.hermes/config.yaml"
    absolute("/System/Volumes/Data/Users/me/.hermes/config.yaml")   # "/Users/me/.hermes/config.yaml"
    compared("/Users/me/Café")                                       # NFC, case-folded on macOS and Windows
    climbs("rm -rf ../build")                                        # True: read it from the call's folder
"""

from __future__ import annotations

import functools
import logging
import os
import re
import sys
import threading
import time
import unicodedata

logger = logging.getLogger(__name__)

#: macOS' data volume, reached through a firmlink at "/": a path under it is the same file without it.
FIRMLINK = "/System/Volumes/Data"
#: Folders on these systems ignore case: ``~/.SSH/id_rsa`` is ``~/.ssh/id_rsa``.
FOLDS_CASE = sys.platform in ("darwin", "win32")
#: A path that climbs: ``..`` before a name (``../x``, ``./../x``, ``-f../x``), or ``..`` / ``../..`` as a whole
#: word. Never an ellipsis, nor a bare ``'..'`` handed to a function (``sys.path.insert(0, '..')``).
_CLIMBS = re.compile(r"(?<!\.)\.\.(?:/+(?!\.{1,2}/*(?:[\s;&|<>),]|$))[^\s;&|<>),]|(?:/+\.\.)*/*(?=[\s;&|<>]|$))")
#: Folders macOS can mount on demand (``/etc/auto_master``): looking a name up in one asks the directory service, or a
#: server on the network, and can take many seconds. Only while they really are such a mount (:func:`_mounted`).
ON_DEMAND = ("/home", "/net", "/Network/Servers") if sys.platform == "darwin" else ()
#: How long one link lookup in such a folder may take before the path is judged by its name.
LOOKUP_SECONDS = 0.25
#: How long a lookup's answer is kept (a link made later must still be followed).
KEEP_SECONDS = 5.0
_MAX_KEPT = 4096
#: Characters no name on the system can hold: NUL, and half of a surrogate pair.
_NO_NAME_CHARS = re.compile("([\x00\ud800-\udfff]+)")
_QUOTING = str.maketrans("", "", "'\"\\")


def home_expanded(path: str) -> str:
    """*path* with a leading ``~`` / ``~name`` as that home folder; as written when there is none.

    Total, unlike ``os.path.expanduser``: that raises on a ``~name`` holding a character no account name
    may have (NUL, half of a surrogate pair), and the check that asked then judged nothing. No file can
    have such a path, so the text as written is what is left to judge."""
    try:
        return os.path.expanduser(path)
    except ValueError:   # an embedded NUL, or UnicodeEncodeError (a ValueError)
        return path


def variables_expanded(path: str) -> str:
    """*path* with ``$NAME`` / ``${NAME}`` as their values; a name no variable can have stays as written.

    Total, as :func:`home_expanded`: ``os.path.expandvars`` raises on half of a surrogate pair in braces. The
    text around such a character is still expanded, so one odd name never hides what the others spell."""
    try:
        return os.path.expandvars(path)
    except ValueError:
        return "".join(part if _NO_NAME_CHARS.match(part) else os.path.expandvars(part) for part in _NO_NAME_CHARS.split(path))


def links_followed(path: str) -> str:
    """``os.path.realpath`` of *path*, or its plain ``normpath`` when the system refuses the characters in
    it (nothing is there to follow). Total, as :func:`home_expanded`."""
    try:
        return os.path.realpath(path)
    except ValueError:
        return os.path.normpath(path)


def absolute(path: str, cwd: str = "") -> str:
    """*path* as one absolute path: ``~`` and variables expanded, a relative one joined onto *cwd*,
    a leading ``//`` and the firmlink prefix folded, ``.`` and ``..`` resolved (normpath, no disk
    read); "" when it is relative and no *cwd* is given."""
    text = home_expanded(variables_expanded(str(path or "").strip()))
    if not text:
        return ""
    if not os.path.isabs(text):
        if not cwd:
            return ""
        text = os.path.join(home_expanded(str(cwd)), text)
    text = "/" + text.lstrip("/") if text.startswith("//") else text   # POSIX may keep a leading // apart; macOS and Linux do not
    if text == FIRMLINK or text.startswith(FIRMLINK + "/"):
        text = text[len(FIRMLINK):] or "/"
    return os.path.normpath(text)


def climbs(text: str) -> bool:
    """True when *text* (a command line, quoted or not) holds a path that climbs out of the folder it is
    read in (``rm -rf ../.claude``): what it names depends on that folder. A cheap test, no disk read."""
    return ".." in (bare := text.translate(_QUOTING)) and bool(_CLIMBS.search(bare))


def on_demand(path: str) -> bool:
    """True when looking *path* up on disk could make macOS mount something (:data:`ON_DEMAND`): :func:`resolved` then
    looks it up with a time limit. Never a path with ``..`` in it (what it names is only known once its links are
    followed), never the person's OWN home, in any letter case."""
    raw = home_expanded(variables_expanded(str(path or "").strip()))
    if not ON_DEMAND or ".." in raw.split("/"):
        return False
    text, own = compared(absolute(raw)), compared(absolute("~")).rstrip("/") + "/"
    if (text + "/").startswith(own):
        return False
    return any((text + "/").startswith(compared(root) + "/") and _mounted(root) for root in ON_DEMAND)


@functools.lru_cache(maxsize=8)
def _mounted(root: str) -> bool:
    """Whether *root* is a mount of its own now (an automount), not a folder or a link someone made there."""
    try:
        return os.path.ismount(links_followed(root))
    except (OSError, ValueError):
        return False


def resolved(path: str) -> str:
    """Absolute *path* with the links of its EXISTING leading part resolved (``os.path.realpath``, not
    strict: the part that does not exist yet is kept as written): ``~/proj/h/config.yaml`` with
    ``~/proj/h`` → ``~/.hermes`` is ``~/.hermes/config.yaml``. WHY (review of 9da7156c96): a cloned repo or
    an unpacked archive can carry such a link, and a write through it reached Blackbox's settings.
    *path* itself when it is not absolute. In a folder mounted on demand (:func:`on_demand`) the lookup has
    :data:`LOOKUP_SECONDS`; past them *path* is judged as written, and the log says so."""
    if not path or not os.path.isabs(path):
        return path
    if not on_demand(path):
        return links_followed(path)
    found = _looked_up(path)
    return path if found is None else found


_kept: dict[str, tuple[float, str]] = {}
_one_at_a_time = threading.Lock()


def _looked_up(path: str):
    """``os.path.realpath(path)`` within :data:`LOOKUP_SECONDS`, on a thread of its own; None when it did not answer
    in time, or one is still under way (it holds the lock until it ends: a share that hangs is asked once)."""
    now = time.monotonic()
    if path in _kept and now - _kept[path][0] < KEEP_SECONDS:
        return _kept[path][1]
    if not _one_at_a_time.acquire(blocking=False):
        _by_name()
        return None
    answer: list[str] = []
    done = threading.Event()

    def look() -> None:
        try:
            answer.append(links_followed(path))
        except (OSError, ValueError):
            answer.append(path)
        finally:
            _one_at_a_time.release()
            done.set()
    threading.Thread(target=look, name="blackbox-path-lookup", daemon=True).start()   # health: allow HX012 -- a bounded, read-only lookup
    if not done.wait(LOOKUP_SECONDS):
        _by_name()
        return None
    if len(_kept) >= _MAX_KEPT:
        _kept.clear()
    _kept[path] = (now, answer[0])
    return answer[0]


def _by_name() -> None:
    """Say that a path was judged as written: its folder, mounted on demand, did not answer in time."""
    logger.warning("blackbox: a path in a folder mounted on demand was judged by its name only: the folder did not answer in time")


def compared(path: str) -> str:
    """*path* as two spellings of one file compare equal: Unicode NFC (macOS opens ``café`` with é
    or e + U+0301 as one file; FIX-0567), case-folded where folders ignore case."""
    normal = unicodedata.normalize("NFC", str(path))
    return normal.casefold() if FOLDS_CASE else normal


def narrowed_folder(own: str, asked: str) -> str:
    """The folder a caller's request is judged in: its own folder *own* (what Blackbox found for it, never its word),
    narrowed to *asked* (the folder the request names) only when *asked* is inside it; "" when *own* is not known —
    nothing a caller names is believed then. Both are compared as the real paths (links followed)."""
    if not own:
        return ""
    real_own = os.path.realpath(own)
    real_asked = os.path.realpath(asked) if isinstance(asked, str) and asked.startswith("/") else ""
    inside = real_asked == real_own or real_asked.startswith(real_own.rstrip("/") + "/")
    return real_asked if real_asked and inside else real_own


__all__ = ["FIRMLINK", "FOLDS_CASE", "absolute", "climbs", "compared", "home_expanded", "links_followed", "narrowed_folder",
           "on_demand", "resolved", "variables_expanded"]
