"""Where the engine is: its home folder, its record, and the owner key in it (design §3.1, §3.4).

Usage::

    home = home_from(explicit=None, environ=os.environ)   # None: ask the port (the client does)
    record = read_record(home)                             # EngineRecord, or EngineNotRunning
    key = read_owner_key(home)                             # "" when there is none this program may use

The engine writes ``engine.json`` (no secret) and ``dashboard-change.key`` (owner-only) in its home after
it holds its port. More than one home can exist for one person (a core install, a companion app's own
engine), so the home is chosen explicitly, from ``BLACKBOX_HOME``, or by asking the engine on the port —
and an answer from the port is only believed once the record in that home names the same port.

WHY a key file other users can read is never used: the key is the owner's whole change right; a file
with group or other bits set was not written by the engine (it writes 0600), so it is not trusted.
"""

from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional

from . import errors

RECORD_FILE = "engine.json"
KEY_FILE = "dashboard-change.key"
HOME_ENV, PORT_ENV, HERMES_HOME_ENV = "BLACKBOX_HOME", "BLACKBOX_PORT", "HERMES_HOME"
#: The folder a Hermes root keeps its named profiles in: a profile runs with ``HERMES_HOME=<root>/profiles/<name>``.
PROFILES_FOLDER = "profiles"
#: Whether this system can tell an owner-only key file (POSIX modes and owners). Not on Windows: owner access is
#: then not supported, and the client says so (``owner_unavailable``) instead of trusting a file it can not judge.
KEY_PERMISSIONS_CHECKABLE = os.name != "nt"
NOT_SUPPORTED = ("owner access is not supported on this system yet: the key file's owner-only permissions can "
                 "not be checked here; this client holds no secret (agent scope)")
DEFAULT_PORT = 9700
#: The most bytes read of either file (both are one short line).
MAX_FILE_BYTES = 4096


@dataclass(frozen=True)
class EngineRecord:
    """What the running engine wrote about itself in its home (``engine.json``)."""

    home: Path
    api: str
    engine_version: str
    port: int
    pid: int
    started_at: int
    instance_id: str


def home_from(explicit: Optional[os.PathLike] = None, environ: Mapping[str, str] = os.environ) -> Optional[Path]:
    """The engine home given explicitly or by ``BLACKBOX_HOME``; None when neither names one."""
    chosen = explicit if explicit is not None else environ.get(HOME_ENV, "").strip()
    return Path(chosen).expanduser() if chosen else None


def port_from(explicit: Optional[int] = None, environ: Mapping[str, str] = os.environ) -> int:
    """The port to ask when no home is known: explicit, else ``BLACKBOX_PORT``, else 9700."""
    if explicit is not None:
        return int(explicit)
    named = environ.get(PORT_ENV, "").strip()
    return int(named) if named.isdigit() else DEFAULT_PORT


def _read_small(path: Path) -> str:
    with open(path, "rb") as handle:
        return handle.read(MAX_FILE_BYTES).decode("utf-8-sig")


def read_record(home: Path) -> EngineRecord:
    """The record of the engine running from *home*; :class:`errors.EngineNotRunning` when there is none
    or it is not a record."""
    try:
        data = json.loads(_read_small(home / RECORD_FILE))
        return EngineRecord(home=home, api=str(data["api"]), engine_version=str(data["engine_version"]),
                            port=int(data["port"]), pid=int(data["pid"]), started_at=int(data["started_at"]),
                            instance_id=str(data["instance_id"]))
    except (OSError, ValueError, KeyError, TypeError) as failure:
        raise errors.EngineNotRunning(f"no running engine is recorded in {home}") from failure


def expected_homes(environ: Mapping[str, str] = os.environ) -> list[Path]:
    """The homes an owner client believes when it found the engine by asking the port (J14): the engine home of
    the Hermes root in use, ``<root>/blackbox``, by default ``~/.hermes/blackbox``. The root is ``HERMES_HOME``,
    or for a named profile (``HERMES_HOME=<root>/profiles/<name>``) the root it belongs to: every profile shares
    the root's one engine, as the plugin keeps it (Hermes' ``get_default_hermes_root``). A listener naming any
    other home could be a program that set up a home and a key of its own; give ``home=`` to use one."""
    hermes = environ.get(HERMES_HOME_ENV, "").strip()
    base = Path(hermes).expanduser() if hermes else Path.home() / ".hermes"   # health: allow HX001 -- the standalone client can not import hermes_constants; HERMES_HOME wins when set
    if base.parent.name == PROFILES_FOLDER:
        base = base.parent.parent
    return [base / "blackbox"]


def read_owner_key(home: Path) -> str:
    """The owner key in *home*, or "" when there is none this program may use: missing, refused (an agent's
    sandbox), a link, not a regular file, not this user's, or readable by others. The checks and the read are
    made on ONE descriptor (never the path twice), so the file can not be swapped between them."""
    if not KEY_PERMISSIONS_CHECKABLE:
        return ""
    try:
        descriptor = os.open(home / KEY_FILE, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return ""
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():  # windows-footgun: ok (not reached on Windows: KEY_PERMISSIONS_CHECKABLE)
            return ""
        return os.read(descriptor, MAX_FILE_BYTES).decode("utf-8-sig").strip()
    except (OSError, UnicodeDecodeError):
        return ""
    finally:
        os.close(descriptor)


__all__ = [
    "DEFAULT_PORT",
    "KEY_FILE",
    "KEY_PERMISSIONS_CHECKABLE",
    "NOT_SUPPORTED",
    "PROFILES_FOLDER",
    "RECORD_FILE",
    "EngineRecord",
    "expected_homes",
    "home_from",
    "port_from",
    "read_owner_key",
    "read_record",
]
