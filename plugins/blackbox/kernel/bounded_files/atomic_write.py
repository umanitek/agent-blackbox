"""Write a small file so a reader never sees a torn one — the one implementation.

``os.replace`` is atomic on the same filesystem: the text goes to a sibling temp
file (unique per process and call) and is renamed over *path*, so a concurrent
reader — another agent process, the dashboard — sees either the old or the new
complete file, never a half-written one. 31 files carried their own copy of this
(three spellings, one with 0600) before 2026-10-22; now they share this one.

Usage::

    atomic_write(path, json.dumps(state))              # a plain file
    atomic_write(path, text, mode=0o600)               # a secret: created 0600, never world-readable
    atomic_write(path, text, mode=0o600, durable=True) # …and on the disk before the rename (fsync)
    if not create_once(key_path, pem):                 # a key: written whole, never over an existing one
        ...                                            # another process made it first: read theirs
    narrow_mode(path, 0o644)                           # at most 0644, whatever the umask was (never widened)
"""

from __future__ import annotations

import contextlib
import errno
import os
import secrets
import stat
from pathlib import Path
from typing import Callable, Optional

#: What ``open(path, "w")`` asks for; the process umask still applies.
_DEFAULT_MODE = 0o666


def atomic_write(path: Path, text: str | bytes, *, mode: Optional[int] = None, durable: bool = False,
                 check: Optional[Callable[[], None]] = None) -> None:
    """Write *text* (UTF-8; or bytes, written as they are) to *path* via temp file + rename;
    parent folders are created.

    *mode* — the permission bits the file is created with from the start (``0o600`` for a
    secret); None keeps the process default. *durable* — also flush the bytes to the disk
    before the rename, for a record that must survive a power cut (a key, a signing counter).
    *check* — called right before the rename; what it raises stops the write (:mod:`.person_files`).
    The temp file is new every call (``O_EXCL``) and is removed when the write fails.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}")
    try:
        descriptor = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, _DEFAULT_MODE if mode is None else mode)
        opened = os.fdopen(descriptor, "wb") if isinstance(text, bytes) else os.fdopen(descriptor, "w", encoding="utf-8")
        with opened as handle:
            handle.write(text)
            if durable:
                handle.flush()
                os.fsync(handle.fileno())
        if check is not None:
            check()
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def create_once(path: Path, data: bytes, *, mode: int = 0o600) -> bool:
    """Create *path* holding *data* — whole, on the disk, and only if it does not exist yet.

    For a secret made on first use (a signing key, an index key). The bytes go to a private
    temp file (*mode* from the first byte, fsynced), which is then hard-linked to *path*: the
    link refuses to replace an existing file, and a crash at any point leaves either no file or
    the complete one — never an empty key. Returns False when *path* already exists (it is
    left as it is: the caller reads it). Parent folders are created.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    # Unique per creator (process AND thread), so concurrent first uses never collide.
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}.{secrets.token_hex(8)}")
    descriptor = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        try:
            os.write(descriptor, data)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.link(tmp, path)   # refuses to overwrite an existing file
    except FileExistsError:
        return False
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
    return True


def narrow_mode(path: Path, mode: int, *, make: bool = False) -> None:
    """Take from *path*'s permission bits every one *mode* does not grant, and never add one: whatever the umask was when
    it was made, it is then at most *mode* (under umask 002 a 0664 file becomes 0644 for ``mode=0o644``; a 0600 stays
    0600). WHY a separate step: a mode given to ``open`` is cut by the umask but never by a file already there.
    *make*: create *path* as a folder (and its parents) first when it is not there. Raises OSError when it can not, and
    for a symlink (its mode is never what is narrowed: the file it points to may be anyone's)."""
    if make:
        path.mkdir(parents=True, exist_ok=True)
    found = os.lstat(path)
    if stat.S_ISLNK(found.st_mode):
        raise OSError(errno.ELOOP, "a symlink is never narrowed", str(path))
    now = stat.S_IMODE(found.st_mode)
    if now & ~mode:
        os.chmod(path, now & mode)
