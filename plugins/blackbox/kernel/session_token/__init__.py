"""The dashboard's change token, where Blackbox's OWN programs read it — never through the dashboard — and the
read-only view's key beside it.

The running dashboard writes it here (``dashboard.session_gate``), owner-only, as a key file in
Blackbox's home: both layers refuse it to agents (``*.key``: the hooks refuse a read, the sandbox
denies it). Blackbox's CLI (``blackbox approve``, ``blackbox stop``), the companion link and the root
helper read it; ``/api/session`` gives it only to a browser the person paired (M-A7 / X1).

The viewer key (``engine.viewer_token(token)``, derived one way: it reads only the routes listed for the
dashboard's read-only view, never the owner's; DEC-332) is written beside it in the same step, owner-only, for the
view's proxy to read. It is refused to agents by the same ``*.key`` place list as the change key (one list, LES-137),
and no CLI prints it.

Usage::

    write(token)           # the dashboard, once its port is bound ...
    write_viewer(viewer)   # ... and in the same step, the read-only view's key (each file written whole)
    read()                 # "" when no dashboard has written one
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from .. import constants, key_files
from ..bounded_files import atomic_write

#: The files, in Blackbox's home: the change token's and the read-only view's key's.
FILE, VIEWER_FILE = key_files.DASHBOARD_CHANGE, key_files.DASHBOARD_VIEWER


def path() -> Path:
    return constants.blackbox_home() / FILE


def write(token: str) -> None:
    atomic_write(path(), token + "\n", mode=0o600)


def write_viewer(viewer: str) -> None:
    """The read-only view's key, owner-only, replaced whole (a reader never sees half a key)."""
    atomic_write(constants.blackbox_home() / VIEWER_FILE, viewer + "\n", mode=0o600)


def read() -> str:
    try:
        return path().read_text(encoding="utf-8-sig").strip()
    except OSError:
        return ""


#: The secret that keys the read-only view's opaque ids (``engine.viewer.opaque``), in Blackbox's home.
OPAQUE_FILE = key_files.VIEWER_OPAQUE


def opaque_secret() -> bytes:
    """The read-only view's opaque-id secret: made once (32 random bytes, hex, owner-only) and the same ever after, so
    an opaque id is stable across restarts. WHY a secret: a plain hash of a local rule's id (``watch:host:<host>``)
    lets a guest test candidate hosts; keyed, it names nothing. It is a ``*.key`` file in Blackbox's home, refused to
    agents as every key file is. Made with an exclusive create, so two processes starting at once never keep two."""
    secret_path = constants.blackbox_home() / OPAQUE_FILE
    for _attempt in range(2):
        try:
            kept = secret_path.read_text(encoding="utf-8-sig").strip()
        except FileNotFoundError:
            kept = ""
        if kept:
            return kept.encode("utf-8")
        secret_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            handle = os.open(secret_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue   # another process made it first: read theirs
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(secrets.token_hex(32) + "\n")
    return secret_path.read_text(encoding="utf-8-sig").strip().encode("utf-8")


__all__ = ["FILE", "OPAQUE_FILE", "VIEWER_FILE", "opaque_secret", "path", "read", "write", "write_viewer"]
