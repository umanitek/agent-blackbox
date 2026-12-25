"""Every OS without its own module: the caller starts the dashboard, and that is said (LES-160)."""

from __future__ import annotations

import sys


def start_through_service(port: int) -> str:
    return f"run-here: no dashboard service on {sys.platform}"


__all__ = ["start_through_service"]


def listener_marks(sockets: list) -> list[dict]:
    """No socket marks on this system: [] (the record names the pid alone, which this OS's runner proves)."""
    return []
