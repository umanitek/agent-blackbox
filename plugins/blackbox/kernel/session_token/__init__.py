"""The dashboard's change token, where Blackbox's OWN programs read it — never through the dashboard.

The running dashboard writes it here (``dashboard.session_gate``), owner-only, as a key file in
Blackbox's home: both layers refuse it to agents (``*.key``: the hooks refuse a read, the sandbox
denies it). Blackbox's CLI (``blackbox approve``, ``blackbox stop``), the companion link and the root
helper read it; ``/api/session`` gives it only to a browser the person paired (M-A7 / X1).

Usage::

    write(token)    # the dashboard, at start
    read()          # "" when no dashboard has written one
"""

from __future__ import annotations

from pathlib import Path

from .. import constants
from ..bounded_files import atomic_write

#: The file, in Blackbox's home.
FILE = "dashboard-change.key"


def path() -> Path:
    return constants.blackbox_home() / FILE


def write(token: str) -> None:
    atomic_write(path(), token + "\n", mode=0o600)


def read() -> str:
    try:
        return path().read_text(encoding="utf-8-sig").strip()
    except OSError:
        return ""


__all__ = ["FILE", "path", "read", "write"]
