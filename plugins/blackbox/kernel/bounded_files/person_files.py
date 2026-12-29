"""Change a file that belongs to the PERSON (an agent's settings, a shell's start file) without ever losing it.

Another program writes these files too, and many write in place: the file is empty, then half there, then whole. Read in
that moment it looks like a file without Blackbox's part, and Blackbox's copy of it, renamed over it, took the rest away
(2026-12-27: an upgrade lost the person's mode, protected folders and rules that way). So a writer says what it read, and:

* a file changed less than :data:`STILL_SECONDS` ago is waited for: its writer may not be done;
* a file that no longer holds what was read is left as it is (:class:`ChangedMeanwhile`): read it again, or try later;
* an EMPTY file Blackbox was in before is left for a later look (:func:`maybe_unfinished`): its writer may be slower than that;
* the write is one rename, onto the file a link points to, and keeps the file's permission bits.

Usage::

    seen = read_bytes(path)                   # None: not there
    replace_as_read(path, new_text, seen)     # raises ChangedMeanwhile (an OSError): nothing was written
"""

from __future__ import annotations

import errno
import os
import stat
import time
from pathlib import Path
from typing import Optional

from ..upgrade_window import changed_at
from .atomic_write import atomic_write

#: How long a file must have been left alone before it counts as whole. WHY this much: an in-place writer hands its text
#: over in pieces, milliseconds apart (a 2,400-line config: under 0.2 s between two on a busy machine).
STILL_SECONDS = 0.5
#: The longest a write waits for a file that keeps changing.
WAIT_SECONDS = 5.0
#: How long an emptied file must have been left alone to count as empty (:func:`maybe_unfinished`), and the longest it is
#: waited for when it is emptied again and again: emptying a file must be no way to keep Blackbox out of it.
EMPTY_COUNTS_SECONDS, EMPTY_AT_MOST_SECONDS = 5.0, 30.0
#: Since when each file was empty at every look of this process.
_empty_since: dict[str, float] = {}
#: The files this process renamed into place itself, as they were then: whole by construction, never waited for.
_written_here: dict[str, tuple[int, ...]] = {}


def _now() -> float:
    return time.time()


_changed_at = changed_at


def maybe_unfinished(path: Path) -> bool:
    """Whether *path* is empty, and perhaps only because the program that writes it is not done. For a file Blackbox was in:
    leave it, and ask again at the next look. A program can empty a file and go on seconds later, on the file it holds open;
    one renamed into its place meanwhile loses all it writes."""
    try:
        facts = os.stat(path)
    except OSError:
        facts = None
    if facts is None or facts.st_size:
        _empty_since.pop(str(path), None)
        return False
    now = _now()
    since = min(_empty_since.setdefault(str(path), now), now)
    return now - _changed_at(facts) < EMPTY_COUNTS_SECONDS and now - since < EMPTY_AT_MOST_SECONDS


class ChangedMeanwhile(OSError):
    """The person's file is not what was read any more: nothing was written."""


def read_bytes(path: Path) -> Optional[bytes]:
    """What *path* holds now; None when it is not there. Raises OSError when that can not be told."""
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _stamp(path: Path) -> Optional[tuple[int, ...]]:
    try:
        facts = os.stat(path)
    except FileNotFoundError:
        return None
    return facts.st_dev, facts.st_ino, facts.st_size, facts.st_mtime_ns


def _wait_until_still(path: Path) -> None:
    """Return once *path* was left alone for :data:`STILL_SECONDS` (at once for an older or a missing file)."""
    until, stamp = time.monotonic() + WAIT_SECONDS, _stamp(path)
    while stamp is not None and stamp != _written_here.get(str(path)):
        left = STILL_SECONDS - max(0.0, time.time() - stamp[-1] / 1e9)
        if left <= 0:
            return
        if time.monotonic() > until:
            raise ChangedMeanwhile(errno.EBUSY, "another program keeps changing it, so it was not changed", str(path))
        time.sleep(left)
        now = _stamp(path)
        if now == stamp:
            return
        stamp = now


def check_as_read(path: Path, seen: Optional[bytes]) -> None:
    """Raise :class:`ChangedMeanwhile` unless *path* is still, and holds what was read (*seen*; None: it was not there)."""
    _wait_until_still(path)
    if read_bytes(path) != seen:
        raise ChangedMeanwhile(errno.EBUSY, "another program changed it meanwhile, so it was not changed", str(path))


def replace_as_read(path: Path, text: str | bytes, seen: Optional[bytes], *, follow: bool = True) -> None:
    """Put *text* in the person's file *path*, which held *seen* when it was read (None: it was not there).
    *follow*: write the file a link points to (the link stays); False refuses a link."""
    if not follow and path.is_symlink():
        raise ChangedMeanwhile(errno.ELOOP, "it is a link now, so it was not changed", str(path))
    target = Path(os.path.realpath(path))
    check_as_read(target, seen)
    mode = None if seen is None else stat.S_IMODE(os.stat(target).st_mode)
    atomic_write(target, text, mode=mode, check=lambda: _same(target, seen))
    if mode is not None and stat.S_IMODE(os.stat(target).st_mode) != mode:
        os.chmod(target, mode)   # the umask cut it
    _written_here[str(target)] = _stamp(target) or ()


def _same(target: Path, seen: Optional[bytes]) -> None:
    if read_bytes(target) != seen:   # the last look, right before the rename
        raise ChangedMeanwhile(errno.EBUSY, "another program changed it meanwhile, so it was not changed", str(target))
